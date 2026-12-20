//! Typed, monomorphic, first-order Core IR waist (`core_ir.rs`).
//!
//! Mirrors `bedrock/compiler/core-ir.rkt` cleanly in Rust:
//! - Structured ANF / expression control flow (`Let`, `LetValues`, `Begin`, `If`, `Switch`,
//!   `Loop`, `LabeledLoop`, `Continue`/`Break`/`Return`, `Trap`, `Unreachable`, `Assume`).
//! - Explicit scalar and SIMD types, stack slots (`StackSlot` & `ScopedSlot` for
//!   `llvm.lifetime.start`/`end`), byte-offset `PtrAdd` (wrapping, NO `inbounds`) vs
//!   proved `ElemAddr` (`mul nuw nsw` + `getelementptr inbounds`), explicit alignments,
//!   atomic memory orderings, and constant scalar lookup tables (`TableRef`).
//! - Structural verifier (`verify_core_prog`) catching unbound vars, arity mismatches,
//!   and invalid widths/alignments BEFORE LLVM text emission.
//! - Sound post-lowering fixed-point `annotate_core_memory_attrs`, `annotate_core_nocapture`,
//!   and `check_target_feature_abi` passes (where every load, store, drop, and call is explicit!).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::kernel::ast::{CallConv, ImportCAttrs, InlineAttr};
use crate::kernel::runtime::is_runtime_symbol;
use crate::sexpr::Loc;

// ============================================================================
// Core IR Types
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CoreType {
    I1,
    I8,
    I16,
    I32,
    I64,
    F64,
    Ptr,
    Void,
    // 128-bit SIMD value vectors
    V16I8,
    V8I16,
    V4I32,
    V2I64,
    V2F64,
    // 256-bit SIMD value vectors
    V32I8,
    V16I16,
    V8I32,
    V4I64,
    V4F64,
    // Register-only SIMD mask vectors
    V2I1,
    V4I1,
    V8I1,
    V16I1,
    V32I1,
}

impl CoreType {
    pub fn is_int(self) -> bool {
        matches!(
            self,
            CoreType::I1 | CoreType::I8 | CoreType::I16 | CoreType::I32 | CoreType::I64
        )
    }

    pub fn is_vec(self) -> bool {
        self.vec_info().is_some()
    }

    pub fn is_mask_vec(self) -> bool {
        matches!(self.vec_info(), Some((CoreType::I1, _)))
    }

    pub fn vec_info(self) -> Option<(CoreType, usize)> {
        match self {
            CoreType::V16I8 => Some((CoreType::I8, 16)),
            CoreType::V8I16 => Some((CoreType::I16, 8)),
            CoreType::V4I32 => Some((CoreType::I32, 4)),
            CoreType::V2I64 => Some((CoreType::I64, 2)),
            CoreType::V2F64 => Some((CoreType::F64, 2)),
            CoreType::V32I8 => Some((CoreType::I8, 32)),
            CoreType::V16I16 => Some((CoreType::I16, 16)),
            CoreType::V8I32 => Some((CoreType::I32, 8)),
            CoreType::V4I64 => Some((CoreType::I64, 4)),
            CoreType::V4F64 => Some((CoreType::F64, 4)),
            CoreType::V2I1 => Some((CoreType::I1, 2)),
            CoreType::V4I1 => Some((CoreType::I1, 4)),
            CoreType::V8I1 => Some((CoreType::I1, 8)),
            CoreType::V16I1 => Some((CoreType::I1, 16)),
            CoreType::V32I1 => Some((CoreType::I1, 32)),
            _ => None,
        }
    }

    pub fn make_vec(elem: CoreType, lanes: usize) -> Result<CoreType, String> {
        match (elem, lanes) {
            (CoreType::I8, 16) => Ok(CoreType::V16I8),
            (CoreType::I16, 8) => Ok(CoreType::V8I16),
            (CoreType::I32, 4) => Ok(CoreType::V4I32),
            (CoreType::I64, 2) => Ok(CoreType::V2I64),
            (CoreType::F64, 2) => Ok(CoreType::V2F64),
            (CoreType::I8, 32) => Ok(CoreType::V32I8),
            (CoreType::I16, 16) => Ok(CoreType::V16I16),
            (CoreType::I32, 8) => Ok(CoreType::V8I32),
            (CoreType::I64, 4) => Ok(CoreType::V4I64),
            (CoreType::F64, 4) => Ok(CoreType::V4F64),
            (CoreType::I1, 2) => Ok(CoreType::V2I1),
            (CoreType::I1, 4) => Ok(CoreType::V4I1),
            (CoreType::I1, 8) => Ok(CoreType::V8I1),
            (CoreType::I1, 16) => Ok(CoreType::V16I1),
            (CoreType::I1, 32) => Ok(CoreType::V32I1),
            _ => Err(format!(
                "unsupported Core IR vector type: {:?} x {}",
                elem, lanes
            )),
        }
    }

    pub fn int_bits(self) -> Option<u32> {
        match self {
            CoreType::I1 => Some(1),
            CoreType::I8 => Some(8),
            CoreType::I16 => Some(16),
            CoreType::I32 => Some(32),
            CoreType::I64 => Some(64),
            _ => None,
        }
    }

    pub fn byte_size(self, ptr_size: usize) -> Result<usize, String> {
        if let Some((elem, lanes)) = self.vec_info() {
            if elem == CoreType::I1 {
                return Err(format!("SIMD mask type {:?} has no memory byte size", self));
            }
            return Ok(elem.byte_size(ptr_size)? * lanes);
        }
        Ok(match self {
            CoreType::I1 | CoreType::I8 => 1,
            CoreType::I16 => 2,
            CoreType::I32 => 4,
            CoreType::I64 | CoreType::F64 => 8,
            CoreType::Ptr => ptr_size,
            CoreType::Void => 0,
            _ => unreachable!(),
        })
    }

    pub fn llvm_name(self) -> &'static str {
        match self {
            CoreType::I1 => "i1",
            CoreType::I8 => "i8",
            CoreType::I16 => "i16",
            CoreType::I32 => "i32",
            CoreType::I64 => "i64",
            CoreType::F64 => "double",
            CoreType::Ptr => "ptr",
            CoreType::Void => "void",
            CoreType::V16I8 => "<16 x i8>",
            CoreType::V8I16 => "<8 x i16>",
            CoreType::V4I32 => "<4 x i32>",
            CoreType::V2I64 => "<2 x i64>",
            CoreType::V2F64 => "<2 x double>",
            CoreType::V32I8 => "<32 x i8>",
            CoreType::V16I16 => "<16 x i16>",
            CoreType::V8I32 => "<8 x i32>",
            CoreType::V4I64 => "<4 x i64>",
            CoreType::V4F64 => "<4 x double>",
            CoreType::V2I1 => "<2 x i1>",
            CoreType::V4I1 => "<4 x i1>",
            CoreType::V8I1 => "<8 x i1>",
            CoreType::V16I1 => "<16 x i1>",
            CoreType::V32I1 => "<32 x i1>",
        }
    }
}

// ============================================================================
// Core IR Program, Functions, Imports & Attributes
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MemoryAttr {
    None,
    Read,
    ArgMemRead,
    ArgMemRw,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CExtAttr {
    ZeroExt,
    SignExt,
}

#[derive(Clone, Debug, Default)]
pub struct CoreFnAttrs {
    pub inline: Option<InlineAttr>,
    pub cold: bool,
    pub cc: CallConv,
    pub target_features: Vec<String>,
    pub noalias: BTreeSet<String>,
    pub readonly: BTreeSet<String>,
    pub writeonly: BTreeSet<String>,
    pub nocapture: BTreeSet<String>,
    /// `param_name -> (dereferenceable_bytes, optional_align)`
    pub param_deref: BTreeMap<String, (usize, Option<usize>)>,
    pub memory: Option<MemoryAttr>,
    /// C ABI small-integer extension (`zeroext`/`signext`) for `export-c` functions.
    pub c_ret_ext: Option<CExtAttr>,
    pub c_param_ext: BTreeMap<usize, CExtAttr>,
}

#[derive(Clone, Debug)]
pub struct CoreImport {
    pub name: String,
    pub params: Vec<(String, CoreType)>,
    pub ret_type: CoreType,
    pub attrs: ImportCAttrs,
    pub c_ret_ext: Option<CExtAttr>,
    pub c_param_ext: BTreeMap<usize, CExtAttr>,
}

#[derive(Clone, Debug)]
pub struct CoreFn {
    pub name: String,
    pub export: bool,
    pub params: Vec<(String, CoreType)>,
    /// Empty = void, 1 = scalar, >= 2 = multi-value tuple (e.g. abort tag + value)
    pub ret_types: Vec<CoreType>,
    pub body: CoreExpr,
    pub loc: Loc,
    pub attrs: CoreFnAttrs,
}

#[derive(Clone, Debug)]
pub struct CoreDispatchTable {
    pub name: String,
    pub cc: CallConv,
    pub entries: Vec<String>,
    pub param_types: Vec<CoreType>,
    pub ret_types: Vec<CoreType>,
}

#[derive(Clone, Debug)]
pub struct CoreProg {
    pub imports: Vec<CoreImport>,
    pub fns: Vec<CoreFn>,
    pub dispatch_tables: Vec<CoreDispatchTable>,
}

// ============================================================================
// Atoms, Ops, Table Data & Expressions
// ============================================================================

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub enum CoreAtom {
    Var(String, CoreType),
    Int(i128, CoreType),
    Float(f64),
    Null,
    Undef(CoreType),
    Poison(CoreType),
    FnPtr(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CoreBinOp {
    // Integer / vector integer arithmetic
    Add,
    Sub,
    Mul,
    AddNuw,
    AddNsw,
    SubNuw,
    SubNsw,
    MulNuw,
    MulNsw,
    UDiv,
    SDiv,
    URem,
    SRem,
    And,
    Or,
    Xor,
    Shl,
    LShr,
    AShr,
    Rotl,
    Rotr,
    UMulHi,
    SMulHi,
    Crc32B,
    Crc32H,
    Crc32W,
    Crc32X,
    Clmul32,
    Clmul64,
    UAddSat,
    SAddSat,
    USubSat,
    SSubSat,
    UMin,
    SMin,
    UMax,
    SMax,
    // Integer / vector / ptr comparisons (result i1 or vNi1)
    Eq,
    Ne,
    ULt,
    ULe,
    UGt,
    UGe,
    SLt,
    SLe,
    SGt,
    SGe,
    // Float / vector float arithmetic
    FAdd,
    FSub,
    FMul,
    FDiv,
    // Float / vector float comparisons
    FEq,
    FNe,
    FLt,
    FLe,
    FGt,
    FGe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CoreUnOp {
    Zext,
    Sext,
    Trunc,
    FNeg,
    SiToFp,
    UiToFp,
    FpToSi,
    FpToUi,
    BitcastF64I64,
    BitcastI64F64,
    PtrToInt,
    IntToPtr,
    Ctz,
    Clz,
    CtzNz,
    ClzNz,
    Popcnt,
    Bswap,
    ExpectTrue,
    ExpectFalse,
    Bitcast,
    VSplat,
    VMovemask,
    VAny,
    VAll,
    VMaskCount,
    VReduceAdd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CoreAtomicOrder {
    Relaxed,
    Acquire,
    Release,
    AcqRel,
    SeqCst,
}

impl CoreAtomicOrder {
    pub fn llvm_str(self) -> &'static str {
        match self {
            CoreAtomicOrder::Relaxed => "monotonic",
            CoreAtomicOrder::Acquire => "acquire",
            CoreAtomicOrder::Release => "release",
            CoreAtomicOrder::AcqRel => "acq_rel",
            CoreAtomicOrder::SeqCst => "seq_cst",
        }
    }

    pub fn from_str_opt(s: Option<&str>, default: CoreAtomicOrder) -> CoreAtomicOrder {
        match s {
            Some("relaxed") => CoreAtomicOrder::Relaxed,
            Some("acquire") => CoreAtomicOrder::Acquire,
            Some("release") => CoreAtomicOrder::Release,
            Some("acq-rel") | Some("acq_rel") => CoreAtomicOrder::AcqRel,
            Some("seq-cst") | Some("seq_cst") => CoreAtomicOrder::SeqCst,
            _ => default,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CoreAtomicRmwOp {
    Add,
    Sub,
    Or,
    And,
    Xor,
}

#[derive(Clone, Debug)]
pub enum CoreTableData {
    Ints(Vec<i128>),
    Floats(Vec<f64>),
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub enum CoreStorageScope {
    Static,
    ThreadLocal,
    Global,
}

#[derive(Clone, Debug)]
pub enum CoreExpr {
    Atom(CoreAtom),
    Let {
        name: String,
        ty: CoreType,
        rhs: Box<CoreExpr>,
        body: Box<CoreExpr>,
        loc: Loc,
    },
    LetValues {
        names: Vec<String>,
        tys: Vec<CoreType>,
        rhs: Box<CoreExpr>,
        body: Box<CoreExpr>,
        loc: Loc,
    },
    Begin {
        exprs: Vec<CoreExpr>,
        loc: Loc,
    },
    If {
        cond: Box<CoreExpr>,
        then_br: Box<CoreExpr>,
        else_br: Box<CoreExpr>,
        tys: Vec<CoreType>, // empty = void, 1 = scalar, >= 2 = multi-value
        loc: Loc,
    },
    Switch {
        ty: CoreType,
        val: Box<CoreExpr>,
        cases: Vec<(Vec<i128>, CoreExpr)>,
        default: Box<CoreExpr>,
        res_tys: Vec<CoreType>,
        loc: Loc,
    },
    Loop {
        label: Option<String>,
        bindings: Vec<(String, CoreType, CoreExpr)>,
        body: Box<CoreExpr>,
        res_tys: Vec<CoreType>,
        loc: Loc,
    },
    Continue {
        label: Option<String>,
        args: Vec<CoreExpr>,
        loc: Loc,
    },
    Break {
        label: Option<String>,
        vals: Vec<CoreExpr>,
        loc: Loc,
    },
    Return {
        vals: Vec<CoreExpr>,
        loc: Loc,
    },
    Trap {
        msg: String,
        loc: Loc,
    },
    Unreachable {
        loc: Loc,
    },
    Assume {
        cond: Box<CoreExpr>,
        loc: Loc,
    },
    BinOp {
        op: CoreBinOp,
        ty: CoreType,
        lhs: Box<CoreExpr>,
        rhs: Box<CoreExpr>,
        loc: Loc,
    },
    UnOp {
        op: CoreUnOp,
        from_ty: CoreType,
        to_ty: CoreType,
        arg: Box<CoreExpr>,
        loc: Loc,
    },
    VSelect {
        mask_ty: CoreType,
        val_ty: CoreType,
        mask: Box<CoreExpr>,
        a: Box<CoreExpr>,
        b: Box<CoreExpr>,
        loc: Loc,
    },
    VExtract {
        vec_ty: CoreType,
        vec: Box<CoreExpr>,
        idx: Box<CoreExpr>,
        loc: Loc,
    },
    VInsert {
        vec_ty: CoreType,
        vec: Box<CoreExpr>,
        idx: Box<CoreExpr>,
        val: Box<CoreExpr>,
        loc: Loc,
    },
    VShuffle {
        in_ty: CoreType,
        out_ty: CoreType,
        v1: Box<CoreExpr>,
        v2: Box<CoreExpr>,
        indices: Vec<u32>,
        loc: Loc,
    },
    StackSlot {
        size: usize,
        align: usize,
        loc: Loc,
    },
    ScopedSlot {
        name: String,
        size: usize,
        align: usize,
        body: Box<CoreExpr>,
        loc: Loc,
    },
    /// Constant / global raw byte storage (`Static` -> private constant in `.rodata`).
    Storage {
        scope: CoreStorageScope,
        name: Option<String>,
        bytes: Vec<u8>,
        align: usize,
        loc: Loc,
    },
    /// Byte-offset pointer arithmetic WITHOUT `inbounds` (wrapping `mul` / plain `gep i8`).
    PtrAdd {
        base: Box<CoreExpr>,
        offset: Box<CoreExpr>,
        loc: Loc,
    },
    /// Proved/checked element address: `base + idx * stride` (`mul nuw nsw` + `gep inbounds`).
    ElemAddr {
        base: Box<CoreExpr>,
        idx: Box<CoreExpr>,
        stride: usize,
        loc: Loc,
    },
    Load {
        ty: CoreType,
        addr: Box<CoreExpr>,
        align: usize,
        loc: Loc,
    },
    LoadRange {
        ty: CoreType,
        addr: Box<CoreExpr>,
        align: usize,
        lo: i128,
        hi: i128,
        loc: Loc,
    },
    Store {
        ty: CoreType,
        addr: Box<CoreExpr>,
        val: Box<CoreExpr>,
        align: usize,
        loc: Loc,
    },
    Memcpy {
        dst: Box<CoreExpr>,
        src: Box<CoreExpr>,
        nbytes: Box<CoreExpr>,
        align: usize,
        loc: Loc,
    },
    Memmove {
        dst: Box<CoreExpr>,
        src: Box<CoreExpr>,
        nbytes: Box<CoreExpr>,
        align: usize,
        loc: Loc,
    },
    Memset {
        dst: Box<CoreExpr>,
        val: Box<CoreExpr>,
        nbytes: Box<CoreExpr>,
        align: usize,
        loc: Loc,
    },
    Memcmp {
        a: Box<CoreExpr>,
        b: Box<CoreExpr>,
        nbytes: Box<CoreExpr>,
        loc: Loc,
    },
    TableRef {
        ty: CoreType,
        data: CoreTableData,
        idx: Box<CoreExpr>,
        loc: Loc,
    },
    Prefetch {
        addr: Box<CoreExpr>,
        write: bool,
        loc: Loc,
    },
    AtomicLoad {
        ty: CoreType,
        addr: Box<CoreExpr>,
        order: CoreAtomicOrder,
        loc: Loc,
    },
    AtomicStore {
        ty: CoreType,
        addr: Box<CoreExpr>,
        val: Box<CoreExpr>,
        order: CoreAtomicOrder,
        loc: Loc,
    },
    AtomicRmw {
        op: CoreAtomicRmwOp,
        ty: CoreType,
        addr: Box<CoreExpr>,
        delta: Box<CoreExpr>,
        order: CoreAtomicOrder,
        loc: Loc,
    },
    AtomicXchg {
        ty: CoreType,
        addr: Box<CoreExpr>,
        val: Box<CoreExpr>,
        order: CoreAtomicOrder,
        loc: Loc,
    },
    AtomicCas {
        ty: CoreType,
        addr: Box<CoreExpr>,
        expected: Box<CoreExpr>,
        desired: Box<CoreExpr>,
        order: CoreAtomicOrder,
        loc: Loc,
    },
    Call {
        fn_name: String,
        args: Vec<CoreExpr>,
        ret_types: Vec<CoreType>,
        musttail: bool,
        loc: Loc,
    },
    Dispatch {
        table: String,
        idx: Box<CoreExpr>,
        args: Vec<CoreExpr>,
        ret_types: Vec<CoreType>,
        musttail: bool,
        loc: Loc,
    },
    CallC {
        fn_name: String,
        args: Vec<CoreExpr>,
        ret_type: CoreType,
        loc: Loc,
    },
    CallIndirect {
        callee: Box<CoreExpr>,
        args: Vec<CoreExpr>,
        arg_types: Vec<CoreType>,
        param_ext: Vec<Option<CExtAttr>>,
        ret_type: CoreType,
        ret_ext: Option<CExtAttr>,
        loc: Loc,
    },
}

// ============================================================================
// Traversal & Size Counting
// ============================================================================

pub fn walk_core_expr<F: FnMut(&CoreExpr)>(e: &CoreExpr, f: &mut F) {
    f(e);
    match e {
        CoreExpr::Atom(_)
        | CoreExpr::Trap { .. }
        | CoreExpr::Unreachable { .. }
        | CoreExpr::StackSlot { .. }
        | CoreExpr::Storage { .. } => {}
        CoreExpr::Let { rhs, body, .. } | CoreExpr::LetValues { rhs, body, .. } => {
            walk_core_expr(rhs, f);
            walk_core_expr(body, f);
        }
        CoreExpr::ScopedSlot { body, .. } => walk_core_expr(body, f),
        CoreExpr::Begin { exprs, .. } => {
            for x in exprs {
                walk_core_expr(x, f);
            }
        }
        CoreExpr::If {
            cond,
            then_br,
            else_br,
            ..
        } => {
            walk_core_expr(cond, f);
            walk_core_expr(then_br, f);
            walk_core_expr(else_br, f);
        }
        CoreExpr::Switch {
            val,
            cases,
            default,
            ..
        } => {
            walk_core_expr(val, f);
            for (_, c) in cases {
                walk_core_expr(c, f);
            }
            walk_core_expr(default, f);
        }
        CoreExpr::Loop { bindings, body, .. } => {
            for (_, _, init) in bindings {
                walk_core_expr(init, f);
            }
            walk_core_expr(body, f);
        }
        CoreExpr::Continue { args, .. }
        | CoreExpr::Break { vals: args, .. }
        | CoreExpr::Return { vals: args, .. }
        | CoreExpr::Call { args, .. }
        | CoreExpr::CallC { args, .. } => {
            for a in args {
                walk_core_expr(a, f);
            }
        }
        CoreExpr::Dispatch { idx, args, .. } => {
            walk_core_expr(idx, f);
            for a in args {
                walk_core_expr(a, f);
            }
        }
        CoreExpr::CallIndirect { callee, args, .. } => {
            walk_core_expr(callee, f);
            for a in args {
                walk_core_expr(a, f);
            }
        }
        CoreExpr::Assume { cond, .. } => walk_core_expr(cond, f),
        CoreExpr::BinOp { lhs, rhs, .. } => {
            walk_core_expr(lhs, f);
            walk_core_expr(rhs, f);
        }
        CoreExpr::UnOp { arg, .. }
        | CoreExpr::Load { addr: arg, .. }
        | CoreExpr::LoadRange { addr: arg, .. }
        | CoreExpr::TableRef { idx: arg, .. }
        | CoreExpr::Prefetch { addr: arg, .. }
        | CoreExpr::AtomicLoad { addr: arg, .. } => walk_core_expr(arg, f),
        CoreExpr::VExtract { vec: a, idx: b, .. }
        | CoreExpr::VShuffle { v1: a, v2: b, .. }
        | CoreExpr::PtrAdd {
            base: a,
            offset: b,
            ..
        }
        | CoreExpr::ElemAddr {
            base: a, idx: b, ..
        }
        | CoreExpr::Store {
            addr: a, val: b, ..
        }
        | CoreExpr::AtomicStore {
            addr: a, val: b, ..
        }
        | CoreExpr::AtomicRmw {
            addr: a, delta: b, ..
        }
        | CoreExpr::AtomicXchg {
            addr: a, val: b, ..
        } => {
            walk_core_expr(a, f);
            walk_core_expr(b, f);
        }
        CoreExpr::VSelect { mask: a, a: b, b: c, .. }
        | CoreExpr::VInsert {
            vec: a,
            idx: b,
            val: c,
            ..
        }
        | CoreExpr::Memcpy {
            dst: a,
            src: b,
            nbytes: c,
            ..
        }
        | CoreExpr::Memmove {
            dst: a,
            src: b,
            nbytes: c,
            ..
        }
        | CoreExpr::Memset {
            dst: a,
            val: b,
            nbytes: c,
            ..
        }
        | CoreExpr::Memcmp {
            a, b, nbytes: c, ..
        }
        | CoreExpr::AtomicCas {
            addr: a,
            expected: b,
            desired: c,
            ..
        } => {
            walk_core_expr(a, f);
            walk_core_expr(b, f);
            walk_core_expr(c, f);
        }
    }
}

/// Bounded Core IR expression size counter (early-exits once count > limit).
pub fn core_expr_size_at_most(e: &CoreExpr, limit: usize) -> bool {
    fn go(e: &CoreExpr, cnt: &mut usize, limit: usize) -> bool {
        *cnt += 1;
        if *cnt > limit {
            return false;
        }
        match e {
            CoreExpr::Atom(_)
            | CoreExpr::Trap { .. }
            | CoreExpr::Unreachable { .. }
            | CoreExpr::StackSlot { .. }
            | CoreExpr::Storage { .. } => true,
            CoreExpr::Let { rhs, body, .. } | CoreExpr::LetValues { rhs, body, .. } => {
                go(rhs, cnt, limit) && go(body, cnt, limit)
            }
            CoreExpr::ScopedSlot { body, .. } => go(body, cnt, limit),
            CoreExpr::Begin { exprs, .. } => exprs.iter().all(|x| go(x, cnt, limit)),
            CoreExpr::If {
                cond,
                then_br,
                else_br,
                ..
            } => go(cond, cnt, limit) && go(then_br, cnt, limit) && go(else_br, cnt, limit),
            CoreExpr::Switch {
                val,
                cases,
                default,
                ..
            } => {
                go(val, cnt, limit)
                    && cases.iter().all(|(_, c)| go(c, cnt, limit))
                    && go(default, cnt, limit)
            }
            CoreExpr::Loop { bindings, body, .. } => {
                bindings.iter().all(|(_, _, init)| go(init, cnt, limit)) && go(body, cnt, limit)
            }
            CoreExpr::Continue { args, .. }
            | CoreExpr::Break { vals: args, .. }
            | CoreExpr::Return { vals: args, .. }
            | CoreExpr::Call { args, .. }
            | CoreExpr::CallC { args, .. } => args.iter().all(|a| go(a, cnt, limit)),
            CoreExpr::Dispatch { idx, args, .. } => {
                go(idx, cnt, limit) && args.iter().all(|a| go(a, cnt, limit))
            }
            CoreExpr::CallIndirect { callee, args, .. } => {
                go(callee, cnt, limit) && args.iter().all(|a| go(a, cnt, limit))
            }
            CoreExpr::Assume { cond, .. } => go(cond, cnt, limit),
            CoreExpr::BinOp { lhs, rhs, .. } => go(lhs, cnt, limit) && go(rhs, cnt, limit),
            CoreExpr::UnOp { arg, .. }
            | CoreExpr::Load { addr: arg, .. }
            | CoreExpr::LoadRange { addr: arg, .. }
            | CoreExpr::TableRef { idx: arg, .. }
            | CoreExpr::Prefetch { addr: arg, .. }
            | CoreExpr::AtomicLoad { addr: arg, .. } => go(arg, cnt, limit),
            CoreExpr::VExtract { vec: a, idx: b, .. }
            | CoreExpr::VShuffle { v1: a, v2: b, .. }
            | CoreExpr::PtrAdd {
                base: a,
                offset: b,
                ..
            }
            | CoreExpr::ElemAddr {
                base: a, idx: b, ..
            }
            | CoreExpr::Store {
                addr: a, val: b, ..
            }
            | CoreExpr::AtomicStore {
                addr: a, val: b, ..
            }
            | CoreExpr::AtomicRmw {
                addr: a, delta: b, ..
            }
            | CoreExpr::AtomicXchg {
                addr: a, val: b, ..
            } => go(a, cnt, limit) && go(b, cnt, limit),
            CoreExpr::VSelect { mask: a, a: b, b: c, .. }
            | CoreExpr::VInsert {
                vec: a,
                idx: b,
                val: c,
                ..
            }
            | CoreExpr::Memcpy {
                dst: a,
                src: b,
                nbytes: c,
                ..
            }
            | CoreExpr::Memmove {
                dst: a,
                src: b,
                nbytes: c,
                ..
            }
            | CoreExpr::Memset {
                dst: a,
                val: b,
                nbytes: c,
                ..
            }
            | CoreExpr::Memcmp {
                a, b, nbytes: c, ..
            }
            | CoreExpr::AtomicCas {
                addr: a,
                expected: b,
                desired: c,
                ..
            } => go(a, cnt, limit) && go(b, cnt, limit) && go(c, cnt, limit),
        }
    }
    let mut cnt = 0;
    go(e, &mut cnt, limit)
}

// ============================================================================
// Structural Verifier for Core IR
// ============================================================================

pub fn verify_core_prog(prog: &CoreProg) -> Result<(), String> {
    let mut fn_sigs: HashMap<&str, (&[(String, CoreType)], &[CoreType])> =
        HashMap::with_capacity(prog.fns.len());
    for f in &prog.fns {
        if fn_sigs
            .insert(f.name.as_str(), (&f.params, &f.ret_types))
            .is_some()
        {
            return Err(format!("verify_core_prog: duplicate CoreFn `{}`", f.name));
        }
    }
    let mut imp_sigs: HashMap<&str, (&[(String, CoreType)], CoreType)> =
        HashMap::with_capacity(prog.imports.len());
    for im in &prog.imports {
        imp_sigs.insert(im.name.as_str(), (&im.params, im.ret_type));
    }
    let mut dt_sigs: HashMap<&str, (&[CoreType], &[CoreType])> =
        HashMap::with_capacity(prog.dispatch_tables.len());
    for dt in &prog.dispatch_tables {
        if dt.entries.is_empty() {
            return Err(format!(
                "verify_core_prog: dispatch table `{}` is empty",
                dt.name
            ));
        }
        for entry in &dt.entries {
            let Some((eps, erts)) = fn_sigs.get(entry.as_str()) else {
                return Err(format!(
                    "verify_core_prog: dispatch table `{}` entry `{}` is unknown",
                    dt.name, entry
                ));
            };
            let ep_tys: Vec<CoreType> = eps.iter().map(|(_, t)| *t).collect();
            if ep_tys.as_slice() != dt.param_types.as_slice() || *erts != dt.ret_types.as_slice() {
                return Err(format!(
                    "verify_core_prog: dispatch table `{}` entry `{}` signature mismatch",
                    dt.name, entry
                ));
            }
        }
        dt_sigs.insert(dt.name.as_str(), (&dt.param_types, &dt.ret_types));
    }

    for f in &prog.fns {
        let mut env: HashMap<&str, CoreType> = HashMap::with_capacity(f.params.len());
        for (pn, pt) in &f.params {
            if *pt == CoreType::Void {
                return Err(format!(
                    "verify_core_prog: void param `{}` in `{}`",
                    pn, f.name
                ));
            }
            if env.insert(pn.as_str(), *pt).is_some() {
                return Err(format!(
                    "verify_core_prog: duplicate param `{}` in `{}`",
                    pn, f.name
                ));
            }
        }
        for rt in &f.ret_types {
            if *rt == CoreType::Void {
                return Err(format!(
                    "verify_core_prog: void return component in `{}`",
                    f.name
                ));
            }
        }
        verify_core_expr(&f.body, &mut env, &fn_sigs, &imp_sigs, &f.name)?;
        let mut dt_err: Option<String> = None;
        walk_core_expr(&f.body, &mut |x| {
            if dt_err.is_some() {
                return;
            }
            if let CoreExpr::Dispatch { table, args, .. } = x {
                match dt_sigs.get(table.as_str()) {
                    None => {
                        dt_err = Some(format!(
                            "verify_core_prog: dispatch to unknown table `{}` in `{}`",
                            table, f.name
                        ));
                    }
                    Some((ptys, _)) if args.len() != ptys.len() => {
                        dt_err = Some(format!(
                            "verify_core_prog: dispatch arity mismatch on `{}` in `{}`: got {}, expected {}",
                            table, f.name, args.len(), ptys.len()
                        ));
                    }
                    _ => {}
                }
            }
        });
        if let Some(err) = dt_err {
            return Err(err);
        }
    }
    Ok(())
}

fn verify_core_expr<'a>(
    e: &'a CoreExpr,
    env: &mut HashMap<&'a str, CoreType>,
    fn_sigs: &HashMap<&str, (&[(String, CoreType)], &[CoreType])>,
    imp_sigs: &HashMap<&str, (&[(String, CoreType)], CoreType)>,
    cur_fn: &str,
) -> Result<(), String> {
    match e {
        CoreExpr::Atom(CoreAtom::Var(name, _)) => {
            if !env.contains_key(name.as_str()) {
                return Err(format!(
                    "verify_core_prog: unbound var `{}` in `{}`",
                    name, cur_fn
                ));
            }
            Ok(())
        }
        CoreExpr::Atom(CoreAtom::FnPtr(name)) => {
            if !fn_sigs.contains_key(name.as_str()) && !imp_sigs.contains_key(name.as_str()) {
                return Err(format!(
                    "verify_core_prog: fn-ptr to unknown core fn `{}` in `{}`",
                    name, cur_fn
                ));
            }
            Ok(())
        }
        CoreExpr::Atom(CoreAtom::Poison(ty)) | CoreExpr::Atom(CoreAtom::Undef(ty)) => {
            if *ty == CoreType::Void {
                return Err(format!(
                    "verify_core_prog: void poison/undef in `{}`",
                    cur_fn
                ));
            }
            Ok(())
        }
        CoreExpr::Atom(_) => Ok(()),
        CoreExpr::Let {
            name,
            ty,
            rhs,
            body,
            ..
        } => {
            verify_core_expr(rhs, env, fn_sigs, imp_sigs, cur_fn)?;
            let prev = env.insert(name.as_str(), *ty);
            let res = verify_core_expr(body, env, fn_sigs, imp_sigs, cur_fn);
            match prev {
                Some(t) => {
                    env.insert(name.as_str(), t);
                }
                None => {
                    env.remove(name.as_str());
                }
            }
            res
        }
        CoreExpr::LetValues {
            names,
            tys,
            rhs,
            body,
            ..
        } => {
            if names.len() != tys.len() {
                return Err(format!(
                    "verify_core_prog: let-values names/tys length mismatch in `{}`",
                    cur_fn
                ));
            }
            verify_core_expr(rhs, env, fn_sigs, imp_sigs, cur_fn)?;
            let mut saved = Vec::with_capacity(names.len());
            for (n, t) in names.iter().zip(tys.iter()) {
                saved.push((n.as_str(), env.insert(n.as_str(), *t)));
            }
            let res = verify_core_expr(body, env, fn_sigs, imp_sigs, cur_fn);
            for (n, prev) in saved.into_iter().rev() {
                match prev {
                    Some(t) => {
                        env.insert(n, t);
                    }
                    None => {
                        env.remove(n);
                    }
                }
            }
            res
        }
        CoreExpr::ScopedSlot {
            name, align, body, ..
        } => {
            if *align == 0 || (*align & (*align - 1)) != 0 {
                return Err(format!(
                    "verify_core_prog: invalid scoped-slot align {} in `{}`",
                    align, cur_fn
                ));
            }
            let prev = env.insert(name.as_str(), CoreType::Ptr);
            let res = verify_core_expr(body, env, fn_sigs, imp_sigs, cur_fn);
            match prev {
                Some(t) => {
                    env.insert(name.as_str(), t);
                }
                None => {
                    env.remove(name.as_str());
                }
            }
            res
        }
        CoreExpr::StackSlot { align, .. } => {
            if *align == 0 || (*align & (*align - 1)) != 0 {
                return Err(format!(
                    "verify_core_prog: invalid stack-slot align {} in `{}`",
                    align, cur_fn
                ));
            }
            Ok(())
        }
        CoreExpr::Storage { align, .. } => {
            if *align == 0 || *align > 4096 || (*align & (*align - 1)) != 0 {
                return Err(format!(
                    "verify_core_prog: invalid storage align {} in `{}`",
                    align, cur_fn
                ));
            }
            Ok(())
        }
        CoreExpr::Begin { exprs, .. } => {
            for x in exprs {
                verify_core_expr(x, env, fn_sigs, imp_sigs, cur_fn)?;
            }
            Ok(())
        }
        CoreExpr::If {
            cond,
            then_br,
            else_br,
            ..
        } => {
            verify_core_expr(cond, env, fn_sigs, imp_sigs, cur_fn)?;
            verify_core_expr(then_br, env, fn_sigs, imp_sigs, cur_fn)?;
            verify_core_expr(else_br, env, fn_sigs, imp_sigs, cur_fn)
        }
        CoreExpr::Switch {
            ty,
            val,
            cases,
            default,
            ..
        } => {
            if !ty.is_int() {
                return Err(format!(
                    "verify_core_prog: non-integer switch type {:?} in `{}`",
                    ty, cur_fn
                ));
            }
            let bits = ty.int_bits().unwrap_or(64);
            let mask: u128 = if bits >= 64 {
                u64::MAX as u128
            } else {
                (1u128 << bits) - 1
            };
            let mut seen_cases = HashSet::new();
            for (ks, _) in cases {
                if ks.is_empty() {
                    return Err(format!(
                        "verify_core_prog: empty switch case key list in `{}`",
                        cur_fn
                    ));
                }
                for k in ks {
                    let norm = (*k as u128) & mask;
                    if !seen_cases.insert(norm) {
                        return Err(format!(
                            "verify_core_prog: duplicate switch case {} in `{}`",
                            k, cur_fn
                        ));
                    }
                }
            }
            verify_core_expr(val, env, fn_sigs, imp_sigs, cur_fn)?;
            for (_, c) in cases {
                verify_core_expr(c, env, fn_sigs, imp_sigs, cur_fn)?;
            }
            verify_core_expr(default, env, fn_sigs, imp_sigs, cur_fn)
        }
        CoreExpr::Loop { bindings, body, .. } => {
            for (_, _, init) in bindings {
                verify_core_expr(init, env, fn_sigs, imp_sigs, cur_fn)?;
            }
            let mut saved = Vec::with_capacity(bindings.len());
            for (n, t, _) in bindings {
                saved.push((n.as_str(), env.insert(n.as_str(), *t)));
            }
            let res = verify_core_expr(body, env, fn_sigs, imp_sigs, cur_fn);
            for (n, prev) in saved.into_iter().rev() {
                match prev {
                    Some(t) => {
                        env.insert(n, t);
                    }
                    None => {
                        env.remove(n);
                    }
                }
            }
            res
        }
        CoreExpr::Continue { args, .. }
        | CoreExpr::Break { vals: args, .. }
        | CoreExpr::Return { vals: args, .. } => {
            for a in args {
                verify_core_expr(a, env, fn_sigs, imp_sigs, cur_fn)?;
            }
            Ok(())
        }
        CoreExpr::Trap { .. } | CoreExpr::Unreachable { .. } => Ok(()),
        CoreExpr::Assume { cond, .. } => verify_core_expr(cond, env, fn_sigs, imp_sigs, cur_fn),
        CoreExpr::BinOp { lhs, rhs, .. } => {
            verify_core_expr(lhs, env, fn_sigs, imp_sigs, cur_fn)?;
            verify_core_expr(rhs, env, fn_sigs, imp_sigs, cur_fn)
        }
        CoreExpr::UnOp { arg, .. }
        | CoreExpr::Load { addr: arg, .. }
        | CoreExpr::Prefetch { addr: arg, .. }
        | CoreExpr::AtomicLoad { addr: arg, .. } => {
            verify_core_expr(arg, env, fn_sigs, imp_sigs, cur_fn)
        }
        CoreExpr::LoadRange { ty, addr, .. } => {
            if !ty.is_int() {
                return Err(format!(
                    "verify_core_prog: non-int load-range type {:?} in `{}`",
                    ty, cur_fn
                ));
            }
            verify_core_expr(addr, env, fn_sigs, imp_sigs, cur_fn)
        }
        CoreExpr::TableRef { ty, data, idx, .. } => {
            let empty = match data {
                CoreTableData::Ints(v) => v.is_empty() || !ty.is_int(),
                CoreTableData::Floats(v) => v.is_empty() || *ty != CoreType::F64,
            };
            if empty {
                return Err(format!(
                    "verify_core_prog: invalid constant table in `{}`",
                    cur_fn
                ));
            }
            verify_core_expr(idx, env, fn_sigs, imp_sigs, cur_fn)
        }
        CoreExpr::ElemAddr {
            base, idx, stride, ..
        } => {
            if *stride == 0 {
                return Err(format!(
                    "verify_core_prog: elemaddr stride must be > 0 in `{}`",
                    cur_fn
                ));
            }
            verify_core_expr(base, env, fn_sigs, imp_sigs, cur_fn)?;
            verify_core_expr(idx, env, fn_sigs, imp_sigs, cur_fn)
        }
        CoreExpr::PtrAdd {
            base: a,
            offset: b,
            ..
        }
        | CoreExpr::VExtract { vec: a, idx: b, .. }
        | CoreExpr::VShuffle { v1: a, v2: b, .. }
        | CoreExpr::Store {
            addr: a, val: b, ..
        }
        | CoreExpr::AtomicStore {
            addr: a, val: b, ..
        }
        | CoreExpr::AtomicXchg {
            addr: a, val: b, ..
        } => {
            verify_core_expr(a, env, fn_sigs, imp_sigs, cur_fn)?;
            verify_core_expr(b, env, fn_sigs, imp_sigs, cur_fn)
        }
        CoreExpr::AtomicRmw {
            ty, addr, delta, ..
        } => {
            if !matches!(ty, CoreType::I32 | CoreType::I64) {
                return Err(format!(
                    "verify_core_prog: unsupported atomic-rmw type {:?} in `{}`",
                    ty, cur_fn
                ));
            }
            verify_core_expr(addr, env, fn_sigs, imp_sigs, cur_fn)?;
            verify_core_expr(delta, env, fn_sigs, imp_sigs, cur_fn)
        }
        CoreExpr::VSelect { mask: a, a: b, b: c, .. }
        | CoreExpr::VInsert {
            vec: a,
            idx: b,
            val: c,
            ..
        }
        | CoreExpr::Memcpy {
            dst: a,
            src: b,
            nbytes: c,
            ..
        }
        | CoreExpr::Memmove {
            dst: a,
            src: b,
            nbytes: c,
            ..
        }
        | CoreExpr::Memset {
            dst: a,
            val: b,
            nbytes: c,
            ..
        }
        | CoreExpr::Memcmp {
            a, b, nbytes: c, ..
        }
        | CoreExpr::AtomicCas {
            addr: a,
            expected: b,
            desired: c,
            ..
        } => {
            verify_core_expr(a, env, fn_sigs, imp_sigs, cur_fn)?;
            verify_core_expr(b, env, fn_sigs, imp_sigs, cur_fn)?;
            verify_core_expr(c, env, fn_sigs, imp_sigs, cur_fn)
        }
        CoreExpr::Call { fn_name, args, .. } => {
            let Some((params, _)) = fn_sigs.get(fn_name.as_str()) else {
                return Err(format!(
                    "verify_core_prog: call to unknown core fn `{}` in `{}`",
                    fn_name, cur_fn
                ));
            };
            if args.len() != params.len() {
                return Err(format!(
                    "verify_core_prog: arity mismatch calling `{}` in `{}`: got {}, expected {}",
                    fn_name,
                    cur_fn,
                    args.len(),
                    params.len()
                ));
            }
            for a in args {
                verify_core_expr(a, env, fn_sigs, imp_sigs, cur_fn)?;
            }
            Ok(())
        }
        CoreExpr::Dispatch { idx, args, .. } => {
            verify_core_expr(idx, env, fn_sigs, imp_sigs, cur_fn)?;
            for a in args {
                verify_core_expr(a, env, fn_sigs, imp_sigs, cur_fn)?;
            }
            Ok(())
        }
        CoreExpr::CallIndirect {
            callee,
            args,
            arg_types,
            ..
        } => {
            if args.len() != arg_types.len() {
                return Err(format!(
                    "verify_core_prog: call-indirect arity mismatch in `{}`: got {}, expected {}",
                    cur_fn,
                    args.len(),
                    arg_types.len()
                ));
            }
            verify_core_expr(callee, env, fn_sigs, imp_sigs, cur_fn)?;
            for a in args {
                verify_core_expr(a, env, fn_sigs, imp_sigs, cur_fn)?;
            }
            Ok(())
        }
        CoreExpr::CallC { fn_name, args, .. } => {
            let Some((params, _)) = imp_sigs.get(fn_name.as_str()) else {
                return Err(format!(
                    "verify_core_prog: call-c to unknown import `{}` in `{}`",
                    fn_name, cur_fn
                ));
            };
            if args.len() != params.len() {
                return Err(format!(
                    "verify_core_prog: arity mismatch calling C import `{}` in `{}`: got {}, expected {}",
                    fn_name,
                    cur_fn,
                    args.len(),
                    params.len()
                ));
            }
            for a in args {
                verify_core_expr(a, env, fn_sigs, imp_sigs, cur_fn)?;
            }
            Ok(())
        }
    }
}

// ============================================================================
// Post-Lowering Sound Memory Effect Inference (Fixed-Point on Core IR)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PtrOrig {
    Local,
    Static,
    Param,
    Other,
}

fn mem_join(a: Option<MemoryAttr>, b: Option<MemoryAttr>) -> Option<MemoryAttr> {
    match (a, b) {
        (None, _) | (_, None) => None,
        (Some(MemoryAttr::None), x) | (x, Some(MemoryAttr::None)) => x,
        (Some(x), Some(y)) if x == y => Some(x),
        (Some(MemoryAttr::ArgMemRead), Some(y)) => Some(y),
        (Some(x), Some(MemoryAttr::ArgMemRead)) => Some(x),
        // Read join ArgMemRw -> Top (None)
        _ => None,
    }
}

fn orig_join(a: Option<PtrOrig>, b: Option<PtrOrig>) -> Option<PtrOrig> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(x), Some(y)) if x == y => Some(x),
        _ => Some(PtrOrig::Other),
    }
}

fn read_eff_for(orig: Option<PtrOrig>) -> Option<MemoryAttr> {
    match orig {
        Some(PtrOrig::Local) | Some(PtrOrig::Static) => Some(MemoryAttr::None),
        Some(PtrOrig::Param) => Some(MemoryAttr::ArgMemRead),
        _ => Some(MemoryAttr::Read),
    }
}

fn write_eff_for(orig: Option<PtrOrig>) -> Option<MemoryAttr> {
    match orig {
        Some(PtrOrig::Local) => Some(MemoryAttr::None),
        Some(PtrOrig::Param) => Some(MemoryAttr::ArgMemRw),
        _ => None,
    }
}

/// Sound post-lowering Core IR fixed-point memory effect inference.
/// Every load, store, drop, and call is explicit in Core IR, making this
/// analysis sound by construction (matching `bedrock/compiler/lower.rkt:6609-6818`).
pub fn annotate_core_memory_attrs(prog: &mut CoreProg) {
    let imp_by_name: HashMap<&str, &CoreImport> = prog
        .imports
        .iter()
        .map(|im| (im.name.as_str(), im))
        .collect();
    let fn_params_by_name: HashMap<String, Vec<CoreType>> = prog
        .fns
        .iter()
        .map(|f| (f.name.clone(), f.params.iter().map(|(_, t)| *t).collect()))
        .collect();

    let mut mem_map: HashMap<String, Option<MemoryAttr>> = prog
        .fns
        .iter()
        .map(|f| (f.name.clone(), Some(MemoryAttr::None)))
        .collect();

    fn analyze_expr(
        e: &CoreExpr,
        penv: &HashMap<String, PtrOrig>,
        mem_map: &HashMap<String, Option<MemoryAttr>>,
        imp_by_name: &HashMap<&str, &CoreImport>,
        fn_params_by_name: &HashMap<String, Vec<CoreType>>,
    ) -> (Option<MemoryAttr>, Option<PtrOrig>) {
        match e {
            CoreExpr::Atom(CoreAtom::Var(nm, CoreType::Ptr)) => (
                Some(MemoryAttr::None),
                Some(*penv.get(nm).unwrap_or(&PtrOrig::Other)),
            ),
            CoreExpr::Atom(_) => (Some(MemoryAttr::None), Some(PtrOrig::Other)),
            CoreExpr::StackSlot { .. } => (Some(MemoryAttr::None), Some(PtrOrig::Local)),
            CoreExpr::ScopedSlot { name, body, .. } => {
                let mut p2 = penv.clone();
                p2.insert(name.clone(), PtrOrig::Local);
                analyze_expr(body, &p2, mem_map, imp_by_name, fn_params_by_name)
            }
            CoreExpr::Storage { scope, .. } => match scope {
                CoreStorageScope::Static => (Some(MemoryAttr::None), Some(PtrOrig::Static)),
                CoreStorageScope::ThreadLocal | CoreStorageScope::Global => {
                    (Some(MemoryAttr::Read), Some(PtrOrig::Other))
                }
            },
            CoreExpr::Let {
                name,
                ty,
                rhs,
                body,
                ..
            } => {
                let (re, ro) = analyze_expr(rhs, penv, mem_map, imp_by_name, fn_params_by_name);
                let mut p2 = penv.clone();
                if *ty == CoreType::Ptr {
                    p2.insert(name.clone(), ro.unwrap_or(PtrOrig::Other));
                } else {
                    p2.remove(name);
                }
                let (be, bo) = analyze_expr(body, &p2, mem_map, imp_by_name, fn_params_by_name);
                (mem_join(re, be), bo)
            }
            CoreExpr::LetValues {
                names,
                tys,
                rhs,
                body,
                ..
            } => {
                let (re, _) = analyze_expr(rhs, penv, mem_map, imp_by_name, fn_params_by_name);
                let mut p2 = penv.clone();
                for (n, t) in names.iter().zip(tys.iter()) {
                    if *t == CoreType::Ptr {
                        p2.insert(n.clone(), PtrOrig::Other);
                    } else {
                        p2.remove(n);
                    }
                }
                let (be, bo) = analyze_expr(body, &p2, mem_map, imp_by_name, fn_params_by_name);
                (mem_join(re, be), bo)
            }
            CoreExpr::Begin { exprs, .. } => {
                let mut eff = Some(MemoryAttr::None);
                let mut orig = Some(PtrOrig::Other);
                for x in exprs {
                    let (xe, xo) = analyze_expr(x, penv, mem_map, imp_by_name, fn_params_by_name);
                    eff = mem_join(eff, xe);
                    orig = xo;
                }
                (eff, orig)
            }
            CoreExpr::If {
                cond,
                then_br,
                else_br,
                ..
            } => {
                let (ce, _) = analyze_expr(cond, penv, mem_map, imp_by_name, fn_params_by_name);
                let (te, to) = analyze_expr(then_br, penv, mem_map, imp_by_name, fn_params_by_name);
                let (fe, fo) = analyze_expr(else_br, penv, mem_map, imp_by_name, fn_params_by_name);
                (mem_join(ce, mem_join(te, fe)), orig_join(to, fo))
            }
            CoreExpr::Switch {
                val,
                cases,
                default,
                ..
            } => {
                let (ve, _) = analyze_expr(val, penv, mem_map, imp_by_name, fn_params_by_name);
                let (de, do_) =
                    analyze_expr(default, penv, mem_map, imp_by_name, fn_params_by_name);
                let mut eff = mem_join(ve, de);
                let mut orig = do_;
                for (_, c) in cases {
                    let (ce, co) = analyze_expr(c, penv, mem_map, imp_by_name, fn_params_by_name);
                    eff = mem_join(eff, ce);
                    orig = orig_join(orig, co);
                }
                (eff, orig)
            }
            CoreExpr::Loop { bindings, body, .. } => {
                let mut ieff = Some(MemoryAttr::None);
                let mut p2 = penv.clone();
                for (n, t, init) in bindings {
                    let (be, _) =
                        analyze_expr(init, penv, mem_map, imp_by_name, fn_params_by_name);
                    ieff = mem_join(ieff, be);
                    if *t == CoreType::Ptr {
                        p2.insert(n.clone(), PtrOrig::Other);
                    } else {
                        p2.remove(n);
                    }
                }
                let (be, _) = analyze_expr(body, &p2, mem_map, imp_by_name, fn_params_by_name);
                (mem_join(ieff, be), Some(PtrOrig::Other))
            }
            CoreExpr::Continue { args, .. }
            | CoreExpr::Break { vals: args, .. }
            | CoreExpr::Return { vals: args, .. } => {
                let mut eff = Some(MemoryAttr::None);
                for x in args {
                    let (xe, _) = analyze_expr(x, penv, mem_map, imp_by_name, fn_params_by_name);
                    eff = mem_join(eff, xe);
                }
                (eff, None)
            }
            CoreExpr::Trap { .. } => (None, None),
            CoreExpr::Unreachable { .. } => (Some(MemoryAttr::None), None),
            CoreExpr::Assume { cond, .. } => {
                let (ce, _) = analyze_expr(cond, penv, mem_map, imp_by_name, fn_params_by_name);
                (ce, Some(PtrOrig::Other))
            }
            CoreExpr::BinOp { lhs, rhs, .. }
            | CoreExpr::VExtract {
                vec: lhs, idx: rhs, ..
            }
            | CoreExpr::VShuffle {
                v1: lhs, v2: rhs, ..
            } => {
                let (le, _) = analyze_expr(lhs, penv, mem_map, imp_by_name, fn_params_by_name);
                let (re, _) = analyze_expr(rhs, penv, mem_map, imp_by_name, fn_params_by_name);
                (mem_join(le, re), Some(PtrOrig::Other))
            }
            CoreExpr::UnOp { arg, .. } | CoreExpr::TableRef { idx: arg, .. } => {
                let (ae, _) = analyze_expr(arg, penv, mem_map, imp_by_name, fn_params_by_name);
                (ae, Some(PtrOrig::Other))
            }
            CoreExpr::VSelect { mask: a, a: b, b: c, .. }
            | CoreExpr::VInsert {
                vec: a,
                idx: b,
                val: c,
                ..
            } => {
                let (ae, _) = analyze_expr(a, penv, mem_map, imp_by_name, fn_params_by_name);
                let (be, _) = analyze_expr(b, penv, mem_map, imp_by_name, fn_params_by_name);
                let (ce, _) = analyze_expr(c, penv, mem_map, imp_by_name, fn_params_by_name);
                (mem_join(ae, mem_join(be, ce)), Some(PtrOrig::Other))
            }
            CoreExpr::PtrAdd {
                base, offset: idx, ..
            }
            | CoreExpr::ElemAddr { base, idx, .. } => {
                let (be, bo) = analyze_expr(base, penv, mem_map, imp_by_name, fn_params_by_name);
                let (oe, _) = analyze_expr(idx, penv, mem_map, imp_by_name, fn_params_by_name);
                (mem_join(be, oe), bo)
            }
            CoreExpr::Load { addr, .. } | CoreExpr::LoadRange { addr, .. } => {
                let (ae, ao) = analyze_expr(addr, penv, mem_map, imp_by_name, fn_params_by_name);
                (mem_join(ae, read_eff_for(ao)), Some(PtrOrig::Other))
            }
            CoreExpr::Store { addr, val, .. } => {
                let (ae, ao) = analyze_expr(addr, penv, mem_map, imp_by_name, fn_params_by_name);
                let (ve, _) = analyze_expr(val, penv, mem_map, imp_by_name, fn_params_by_name);
                (
                    mem_join(mem_join(ae, ve), write_eff_for(ao)),
                    Some(PtrOrig::Other),
                )
            }
            CoreExpr::Memcpy {
                dst, src, nbytes, ..
            }
            | CoreExpr::Memmove {
                dst, src, nbytes, ..
            } => {
                let (de, do_) = analyze_expr(dst, penv, mem_map, imp_by_name, fn_params_by_name);
                let (se, so) = analyze_expr(src, penv, mem_map, imp_by_name, fn_params_by_name);
                let (ne, _) = analyze_expr(nbytes, penv, mem_map, imp_by_name, fn_params_by_name);
                (
                    mem_join(
                        mem_join(de, mem_join(se, ne)),
                        mem_join(write_eff_for(do_), read_eff_for(so)),
                    ),
                    Some(PtrOrig::Other),
                )
            }
            CoreExpr::Memset {
                dst, val, nbytes, ..
            } => {
                let (de, do_) = analyze_expr(dst, penv, mem_map, imp_by_name, fn_params_by_name);
                let (ve, _) = analyze_expr(val, penv, mem_map, imp_by_name, fn_params_by_name);
                let (ne, _) = analyze_expr(nbytes, penv, mem_map, imp_by_name, fn_params_by_name);
                (
                    mem_join(mem_join(de, mem_join(ve, ne)), write_eff_for(do_)),
                    Some(PtrOrig::Other),
                )
            }
            CoreExpr::Memcmp { a, b, nbytes, .. } => {
                let (ae, ao) = analyze_expr(a, penv, mem_map, imp_by_name, fn_params_by_name);
                let (be, bo) = analyze_expr(b, penv, mem_map, imp_by_name, fn_params_by_name);
                let (ne, _) = analyze_expr(nbytes, penv, mem_map, imp_by_name, fn_params_by_name);
                (
                    mem_join(
                        mem_join(ae, mem_join(be, ne)),
                        mem_join(read_eff_for(ao), read_eff_for(bo)),
                    ),
                    Some(PtrOrig::Other),
                )
            }
            CoreExpr::Prefetch { .. }
            | CoreExpr::AtomicLoad { .. }
            | CoreExpr::AtomicStore { .. }
            | CoreExpr::AtomicRmw { .. }
            | CoreExpr::AtomicXchg { .. }
            | CoreExpr::AtomicCas { .. } => (None, Some(PtrOrig::Other)),
            CoreExpr::CallC { fn_name, args, .. } => {
                let base_eff = match imp_by_name.get(fn_name.as_str()) {
                    Some(im) if im.attrs.pure => Some(MemoryAttr::None),
                    Some(im) if im.attrs.readonly => Some(MemoryAttr::Read),
                    _ => None,
                };
                let mut eff = base_eff;
                for a in args {
                    let (ae, _) = analyze_expr(a, penv, mem_map, imp_by_name, fn_params_by_name);
                    eff = mem_join(eff, ae);
                }
                (eff, Some(PtrOrig::Other))
            }
            CoreExpr::Call { fn_name, args, .. } => {
                let ceff = mem_map
                    .get(fn_name)
                    .copied()
                    .unwrap_or(Some(MemoryAttr::None));
                let cparams = fn_params_by_name.get(fn_name);
                let mut args_eff = Some(MemoryAttr::None);
                let mut ptr_origs = Vec::new();
                for (i, a) in args.iter().enumerate() {
                    let (ae, ao) = analyze_expr(a, penv, mem_map, imp_by_name, fn_params_by_name);
                    args_eff = mem_join(args_eff, ae);
                    if cparams.and_then(|ps| ps.get(i)) == Some(&CoreType::Ptr) {
                        ptr_origs.push(ao);
                    }
                }
                let call_eff = match ceff {
                    Some(MemoryAttr::None) => Some(MemoryAttr::None),
                    Some(MemoryAttr::Read) => Some(MemoryAttr::Read),
                    Some(MemoryAttr::ArgMemRead) => {
                        let mut e = Some(MemoryAttr::None);
                        for o in ptr_origs {
                            e = mem_join(e, read_eff_for(o));
                        }
                        e
                    }
                    Some(MemoryAttr::ArgMemRw) => {
                        let mut e = Some(MemoryAttr::None);
                        for o in ptr_origs {
                            e = mem_join(e, write_eff_for(o));
                        }
                        e
                    }
                    None => None,
                };
                (mem_join(args_eff, call_eff), Some(PtrOrig::Other))
            }
            CoreExpr::Dispatch { table, idx, args, .. } => {
                let (ie, _) = analyze_expr(idx, penv, mem_map, imp_by_name, fn_params_by_name);
                let dt_key = format!("__dt::{}", table);
                let ceff = mem_map
                    .get(&dt_key)
                    .copied()
                    .unwrap_or(None);
                let cparams = fn_params_by_name.get(&dt_key);
                let mut args_eff = mem_join(Some(MemoryAttr::Read), ie);
                let mut ptr_origs = Vec::new();
                for (i, a) in args.iter().enumerate() {
                    let (ae, ao) = analyze_expr(a, penv, mem_map, imp_by_name, fn_params_by_name);
                    args_eff = mem_join(args_eff, ae);
                    if cparams.and_then(|ps| ps.get(i)) == Some(&CoreType::Ptr) {
                        ptr_origs.push(ao);
                    }
                }
                let call_eff = match ceff {
                    Some(MemoryAttr::None) => Some(MemoryAttr::None),
                    Some(MemoryAttr::Read) => Some(MemoryAttr::Read),
                    Some(MemoryAttr::ArgMemRead) => {
                        let mut e = Some(MemoryAttr::None);
                        for o in ptr_origs {
                            e = mem_join(e, read_eff_for(o));
                        }
                        e
                    }
                    Some(MemoryAttr::ArgMemRw) => {
                        let mut e = Some(MemoryAttr::None);
                        for o in ptr_origs {
                            e = mem_join(e, write_eff_for(o));
                        }
                        e
                    }
                    None => None,
                };
                (mem_join(args_eff, call_eff), Some(PtrOrig::Other))
            }
            CoreExpr::CallIndirect { callee, args, .. } => {
                let _ = analyze_expr(callee, penv, mem_map, imp_by_name, fn_params_by_name);
                for a in args {
                    let _ = analyze_expr(a, penv, mem_map, imp_by_name, fn_params_by_name);
                }
                (None, Some(PtrOrig::Other))
            }
        }
    }

    let mut fn_params_by_name = fn_params_by_name;
    for dt in &prog.dispatch_tables {
        fn_params_by_name.insert(format!("__dt::{}", dt.name), dt.param_types.clone());
    }

    loop {
        for dt in &prog.dispatch_tables {
            let mut joined = Some(MemoryAttr::None);
            for entry in &dt.entries {
                let ee = mem_map.get(entry).copied().unwrap_or(None);
                joined = mem_join(joined, ee);
            }
            mem_map.insert(format!("__dt::{}", dt.name), joined);
        }
        let mut changed = false;
        let mut next_map = HashMap::with_capacity(prog.fns.len());
        for f in &prog.fns {
            let old = mem_map[&f.name];
            let next = if old.is_none() {
                None
            } else {
                let init_penv: HashMap<String, PtrOrig> = f
                    .params
                    .iter()
                    .filter(|(_, t)| *t == CoreType::Ptr)
                    .map(|(n, _)| (n.clone(), PtrOrig::Param))
                    .collect();
                let (eff, _) =
                    analyze_expr(&f.body, &init_penv, &mem_map, &imp_by_name, &fn_params_by_name);
                mem_join(old, eff)
            };
            if next != old {
                changed = true;
            }
            next_map.insert(f.name.clone(), next);
        }
        mem_map = next_map;
        if !changed {
            break;
        }
    }

    for f in &mut prog.fns {
        f.attrs.memory = mem_map.get(&f.name).copied().flatten();
    }
}

// ============================================================================
// Post-Lowering Sound `nocapture` Inference (Fixed-Point on Core IR)
// ============================================================================

/// Sound post-lowering `nocapture` inference on Core IR.
/// A pointer parameter `p` of an internal function is `nocapture` if no pointer derived
/// from `p` (via `PtrAdd`/`ElemAddr`/`Let`/`If`/`Switch`/`Loop`) is ever:
/// - stored into memory (`Store`/`AtomicStore`/`AtomicXchg`/`AtomicCas` value operand),
/// - converted to integer (`PtrToInt`),
/// - returned (`Return`),
/// - passed to an external C call (`CallC`), or
/// - passed to a Core `Call` at a parameter position that is NOT `nocapture`!
pub fn annotate_core_nocapture(prog: &mut CoreProg) {
    let fn_params: HashMap<String, Vec<(String, CoreType)>> = prog
        .fns
        .iter()
        .map(|f| (f.name.clone(), f.params.clone()))
        .collect();

    // Start optimistic: every internal function's `Ptr` params are assumed `nocapture`
    // (or preserve any already-excluded params). Exported functions get no `nocapture`
    // assumptions beyond what callers might rely on — wait: LLVM `nocapture` IS valid
    // on exported functions too if the function body itself genuinely does not capture!
    // For maximum C-interop safety, only infer on internal (non-exported) functions
    // plus keep any explicit `__sret` / `__apayload` already in `attrs.nocapture`.
    let mut nocap: HashMap<String, HashSet<usize>> = HashMap::new();
    for f in &prog.fns {
        let mut s = HashSet::new();
        if !f.export {
            for (idx, (_, ty)) in f.params.iter().enumerate() {
                if *ty == CoreType::Ptr {
                    s.insert(idx);
                }
            }
        }
        nocap.insert(f.name.clone(), s);
    }

    // Track set of param indices (as u64 bitmask, or Vec/BTreeSet for >64 params) that a
    // CoreExpr's pointer result may derive from.
    type ParamSet = BTreeSet<usize>;

    fn union_into(dst: &mut ParamSet, src: &ParamSet) {
        for &x in src {
            dst.insert(x);
        }
    }

    fn walk_cap(
        e: &CoreExpr,
        env: &HashMap<String, ParamSet>,
        nocap: &HashMap<String, HashSet<usize>>,
        captured: &mut ParamSet,
    ) -> ParamSet {
        match e {
            CoreExpr::Atom(CoreAtom::Var(nm, CoreType::Ptr)) => {
                env.get(nm).cloned().unwrap_or_default()
            }
            CoreExpr::Atom(_)
            | CoreExpr::StackSlot { .. }
            | CoreExpr::Storage { .. }
            | CoreExpr::Trap { .. }
            | CoreExpr::Unreachable { .. } => BTreeSet::new(),
            CoreExpr::ScopedSlot { name, body, .. } => {
                let mut e2 = env.clone();
                e2.remove(name);
                walk_cap(body, &e2, nocap, captured)
            }
            CoreExpr::Let {
                name,
                ty,
                rhs,
                body,
                ..
            } => {
                let rs = walk_cap(rhs, env, nocap, captured);
                let mut e2 = env.clone();
                if *ty == CoreType::Ptr {
                    e2.insert(name.clone(), rs);
                } else {
                    e2.remove(name);
                }
                walk_cap(body, &e2, nocap, captured)
            }
            CoreExpr::LetValues {
                names, rhs, body, ..
            } => {
                let _ = walk_cap(rhs, env, nocap, captured);
                let mut e2 = env.clone();
                for n in names {
                    e2.remove(n);
                }
                walk_cap(body, &e2, nocap, captured)
            }
            CoreExpr::Begin { exprs, .. } => {
                let mut last = BTreeSet::new();
                for x in exprs {
                    last = walk_cap(x, env, nocap, captured);
                }
                last
            }
            CoreExpr::If {
                cond,
                then_br,
                else_br,
                ..
            } => {
                let _ = walk_cap(cond, env, nocap, captured);
                let mut ts = walk_cap(then_br, env, nocap, captured);
                let fs = walk_cap(else_br, env, nocap, captured);
                union_into(&mut ts, &fs);
                ts
            }
            CoreExpr::Switch {
                val,
                cases,
                default,
                ..
            } => {
                let _ = walk_cap(val, env, nocap, captured);
                let mut res = walk_cap(default, env, nocap, captured);
                for (_, c) in cases {
                    let cs = walk_cap(c, env, nocap, captured);
                    union_into(&mut res, &cs);
                }
                res
            }
            CoreExpr::Loop { bindings, body, .. } => {
                let mut e2 = env.clone();
                let mut any_ptr_carried = BTreeSet::new();
                for (n, t, init) in bindings {
                    let s = walk_cap(init, env, nocap, captured);
                    if *t == CoreType::Ptr {
                        union_into(&mut any_ptr_carried, &s);
                        e2.insert(n.clone(), s);
                    } else {
                        e2.remove(n);
                    }
                }
                // Conservative: if a loop carries pointer bindings, check body and re-check if break/continue feeds pointers back
                let res = walk_cap(body, &e2, nocap, captured);
                // If any ptr binding was initialized from a param, also conservatively assume
                // loop body may capture it only if walk_cap finds a capture; already handled via e2!
                let _ = any_ptr_carried;
                res
            }
            CoreExpr::Continue { args, .. } => {
                // Conservative: a pointer passed to `continue` could flow to any loop ptr var
                for a in args {
                    let s = walk_cap(a, env, nocap, captured);
                    union_into(captured, &s);
                }
                BTreeSet::new()
            }
            CoreExpr::Break { vals, .. } => {
                let mut out = BTreeSet::new();
                for v in vals {
                    let s = walk_cap(v, env, nocap, captured);
                    union_into(&mut out, &s);
                }
                out
            }
            CoreExpr::Return { vals, .. } => {
                for v in vals {
                    let s = walk_cap(v, env, nocap, captured);
                    union_into(captured, &s);
                }
                BTreeSet::new()
            }
            CoreExpr::Assume { cond, .. } => {
                let _ = walk_cap(cond, env, nocap, captured);
                BTreeSet::new()
            }
            CoreExpr::PtrAdd {
                base, offset: idx, ..
            }
            | CoreExpr::ElemAddr { base, idx, .. } => {
                let bs = walk_cap(base, env, nocap, captured);
                let _ = walk_cap(idx, env, nocap, captured);
                bs
            }
            CoreExpr::UnOp { op, arg, .. } => {
                let s = walk_cap(arg, env, nocap, captured);
                if matches!(op, CoreUnOp::PtrToInt | CoreUnOp::Bitcast) {
                    union_into(captured, &s);
                    BTreeSet::new()
                } else {
                    BTreeSet::new()
                }
            }
            CoreExpr::BinOp { op, lhs, rhs, .. } => {
                let ls = walk_cap(lhs, env, nocap, captured);
                let rs = walk_cap(rhs, env, nocap, captured);
                // Pointer equality comparison can expose pointer identity (LLVM considers
                // comparing ptr against non-null constant/other ptr a potential capture).
                if matches!(
                    op,
                    CoreBinOp::Eq
                        | CoreBinOp::Ne
                        | CoreBinOp::ULt
                        | CoreBinOp::ULe
                        | CoreBinOp::UGt
                        | CoreBinOp::UGe
                ) {
                    if !matches!(rhs.as_ref(), CoreExpr::Atom(CoreAtom::Null)) {
                        union_into(captured, &ls);
                    }
                    if !matches!(lhs.as_ref(), CoreExpr::Atom(CoreAtom::Null)) {
                        union_into(captured, &rs);
                    }
                }
                BTreeSet::new()
            }
            CoreExpr::Load { addr, .. }
            | CoreExpr::LoadRange { addr, .. }
            | CoreExpr::Prefetch { addr, .. }
            | CoreExpr::AtomicLoad { addr, .. }
            | CoreExpr::TableRef { idx: addr, .. } => {
                let _ = walk_cap(addr, env, nocap, captured);
                BTreeSet::new()
            }
            CoreExpr::Store { addr, val, .. } | CoreExpr::AtomicStore { addr, val, .. } => {
                let _ = walk_cap(addr, env, nocap, captured);
                let vs = walk_cap(val, env, nocap, captured);
                union_into(captured, &vs);
                BTreeSet::new()
            }
            CoreExpr::AtomicRmw { addr, delta, .. } => {
                let _ = walk_cap(addr, env, nocap, captured);
                let ds = walk_cap(delta, env, nocap, captured);
                union_into(captured, &ds);
                BTreeSet::new()
            }
            CoreExpr::AtomicXchg { addr, val, .. } => {
                let _ = walk_cap(addr, env, nocap, captured);
                let vs = walk_cap(val, env, nocap, captured);
                union_into(captured, &vs);
                BTreeSet::new()
            }
            CoreExpr::AtomicCas {
                addr,
                expected,
                desired,
                ..
            } => {
                let _ = walk_cap(addr, env, nocap, captured);
                let es = walk_cap(expected, env, nocap, captured);
                let ds = walk_cap(desired, env, nocap, captured);
                union_into(captured, &es);
                union_into(captured, &ds);
                BTreeSet::new()
            }
            CoreExpr::Memcpy {
                dst, src, nbytes, ..
            }
            | CoreExpr::Memmove {
                dst, src, nbytes, ..
            } => {
                let _ = walk_cap(dst, env, nocap, captured);
                let _ = walk_cap(src, env, nocap, captured);
                let _ = walk_cap(nbytes, env, nocap, captured);
                BTreeSet::new()
            }
            CoreExpr::Memset {
                dst, val, nbytes, ..
            } => {
                let _ = walk_cap(dst, env, nocap, captured);
                let _ = walk_cap(val, env, nocap, captured);
                let _ = walk_cap(nbytes, env, nocap, captured);
                BTreeSet::new()
            }
            CoreExpr::Memcmp { a, b, nbytes, .. } => {
                let _ = walk_cap(a, env, nocap, captured);
                let _ = walk_cap(b, env, nocap, captured);
                let _ = walk_cap(nbytes, env, nocap, captured);
                BTreeSet::new()
            }
            CoreExpr::VSelect { mask: a, a: b, b: c, .. }
            | CoreExpr::VInsert {
                vec: a,
                idx: b,
                val: c,
                ..
            } => {
                let _ = walk_cap(a, env, nocap, captured);
                let _ = walk_cap(b, env, nocap, captured);
                let _ = walk_cap(c, env, nocap, captured);
                BTreeSet::new()
            }
            CoreExpr::VExtract { vec: a, idx: b, .. }
            | CoreExpr::VShuffle { v1: a, v2: b, .. } => {
                let _ = walk_cap(a, env, nocap, captured);
                let _ = walk_cap(b, env, nocap, captured);
                BTreeSet::new()
            }
            CoreExpr::CallC { args, .. } => {
                // External C functions may capture any pointer argument
                for a in args {
                    let s = walk_cap(a, env, nocap, captured);
                    union_into(captured, &s);
                }
                BTreeSet::new()
            }
            CoreExpr::Call { fn_name, args, .. } => {
                let callee_nc = nocap.get(fn_name);
                for (i, a) in args.iter().enumerate() {
                    let s = walk_cap(a, env, nocap, captured);
                    if !callee_nc.map_or(false, |nc| nc.contains(&i)) {
                        union_into(captured, &s);
                    }
                }
                BTreeSet::new()
            }
            CoreExpr::Dispatch { table, idx, args, .. } => {
                let _ = walk_cap(idx, env, nocap, captured);
                let dt_key = format!("__dt::{}", table);
                let callee_nc = nocap.get(&dt_key);
                for (i, a) in args.iter().enumerate() {
                    let s = walk_cap(a, env, nocap, captured);
                    if !callee_nc.map_or(false, |nc| nc.contains(&i)) {
                        union_into(captured, &s);
                    }
                }
                BTreeSet::new()
            }
            CoreExpr::CallIndirect { callee, args, .. } => {
                let sc = walk_cap(callee, env, nocap, captured);
                union_into(captured, &sc);
                for a in args {
                    let s = walk_cap(a, env, nocap, captured);
                    union_into(captured, &s);
                }
                BTreeSet::new()
            }
        }
    }

    loop {
        for dt in &prog.dispatch_tables {
            let mut inter: Option<HashSet<usize>> = None;
            for entry in &dt.entries {
                let enc = nocap.get(entry).cloned().unwrap_or_default();
                inter = Some(match inter {
                    None => enc,
                    Some(cur) => cur.intersection(&enc).copied().collect(),
                });
            }
            nocap.insert(format!("__dt::{}", dt.name), inter.unwrap_or_default());
        }
        let mut changed = false;
        for f in &prog.fns {
            if f.export {
                continue;
            }
            let cur_nc = nocap.get(&f.name).cloned().unwrap_or_default();
            if cur_nc.is_empty() {
                continue;
            }
            let mut env: HashMap<String, ParamSet> = HashMap::new();
            for (idx, (pn, ty)) in f.params.iter().enumerate() {
                if *ty == CoreType::Ptr {
                    let mut s = BTreeSet::new();
                    s.insert(idx);
                    env.insert(pn.clone(), s);
                }
            }
            let mut captured = BTreeSet::new();
            let ret_s = walk_cap(&f.body, &env, &nocap, &mut captured);
            union_into(&mut captured, &ret_s);
            let next_nc: HashSet<usize> = cur_nc
                .into_iter()
                .filter(|idx| !captured.contains(idx))
                .collect();
            if next_nc.len() != nocap[&f.name].len() {
                nocap.insert(f.name.clone(), next_nc);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for f in &mut prog.fns {
        if let Some(nc_idxs) = nocap.get(&f.name) {
            if let Some(ps) = fn_params.get(&f.name) {
                for &idx in nc_idxs {
                    if let Some((pn, _)) = ps.get(idx) {
                        f.attrs.nocapture.insert(pn.clone());
                    }
                }
            }
        }
    }
}

// ============================================================================
// Cross-Target 256-bit SIMD Register ABI Check & Runtime Symbol Collection
// ============================================================================

/// Reject direct calls passing/returning >16-byte SIMD vectors between functions
/// with different `#:target` feature sets (matching `lower.rkt:6824-6849`).
pub fn check_target_feature_abi(prog: &CoreProg, ptr_size: usize) -> Result<(), String> {
    let any_target = prog.fns.iter().any(|f| !f.attrs.target_features.is_empty());
    if !any_target {
        return Ok(());
    }
    let is_wide_vec = |t: CoreType| -> bool {
        t.is_vec() && !t.is_mask_vec() && t.byte_size(ptr_size).unwrap_or(0) > 16
    };
    let mut wide_fns: HashMap<&str, &CoreFn> = HashMap::new();
    for f in &prog.fns {
        if f.params.iter().any(|(_, t)| is_wide_vec(*t))
            || f.ret_types.iter().any(|&t| is_wide_vec(t))
        {
            wide_fns.insert(f.name.as_str(), f);
        }
    }
    if wide_fns.is_empty() {
        return Ok(());
    }
    fn target_set(f: &CoreFn) -> BTreeSet<&str> {
        f.attrs.target_features.iter().map(|s| s.as_str()).collect()
    }
    for f in &prog.fns {
        let ft = target_set(f);
        let mut err: Option<String> = None;
        walk_core_expr(&f.body, &mut |e| {
            if err.is_some() {
                return;
            }
            if let CoreExpr::Call { fn_name, loc, .. } = e {
                if let Some(&g) = wide_fns.get(fn_name.as_str()) {
                    let gt = target_set(g);
                    if ft != gt {
                        err = Some(format!(
                            "bedrock [lower]: {}: `{}` (#:target {:?}) calls `{}` (#:target {:?}) with a 256-bit SIMD argument or result; the two sides would pass it in different registers. Give both functions the same #:target, or pass the vectors inside a struct",
                            loc, f.name, ft, g.name, gt
                        ));
                    }
                }
            }
        });
        if let Some(e) = err {
            return Err(e);
        }
    }
    Ok(())
}

/// Collect all Bedrock C runtime symbols referenced by a CoreProg.
pub fn needed_runtime_symbols(prog: &CoreProg) -> HashSet<String> {
    let mut out = HashSet::new();
    for im in &prog.imports {
        if is_runtime_symbol(&im.name) {
            out.insert(im.name.clone());
        }
    }
    for f in &prog.fns {
        walk_core_expr(&f.body, &mut |e| match e {
            CoreExpr::CallC { fn_name, .. } | CoreExpr::Atom(CoreAtom::FnPtr(fn_name)) => {
                if is_runtime_symbol(fn_name) {
                    out.insert(fn_name.clone());
                }
            }
            _ => {}
        });
    }
    out
}
