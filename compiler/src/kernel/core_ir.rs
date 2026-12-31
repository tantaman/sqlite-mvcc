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
//! - The post-lowering `check_target_feature_abi` pass. The inference of whole-program
//!   attributes is in `core_attrs.rs`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Deref;
use std::sync::OnceLock;

use crate::kernel::ast::{CallConv, ImportCAttrs, InlineAttr};
use crate::kernel::codec::{codec_enum, codec_struct, Codec, Reader, Writer};
use crate::kernel::core_facts::BodyFacts;
use crate::kernel::runtime::is_runtime_symbol;
use crate::parallel::in_parallel;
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

/// The C functions a program declares, by name.
pub type Imports<'a> = HashMap<&'a str, &'a CoreImport>;

pub fn imports_by_name(prog: &CoreProg) -> Imports<'_> {
    prog.imports.iter().map(|import| (import.name.as_str(), import)).collect()
}

#[derive(Clone, Debug)]
pub struct CoreFn {
    pub name: String,
    pub export: bool,
    pub params: Vec<(String, CoreType)>,
    /// Empty = void, 1 = scalar, >= 2 = multi-value tuple (e.g. abort tag + value)
    pub ret_types: Vec<CoreType>,
    pub body: CoreBody,
    pub loc: Loc,
    pub attrs: CoreFnAttrs,
}

/// The body of a function. A build that knows from an earlier one what a function comes to
/// leaves it out, until something needs it after all.
#[derive(Clone, Debug, Default)]
pub struct CoreBody(OnceLock<CoreExpr>);

impl CoreBody {
    pub fn is_missing(&self) -> bool {
        self.0.get().is_none()
    }

    /// Fill in a missing body.
    pub fn set(&self, body: CoreBody) {
        if let Some(body) = body.0.into_inner() {
            let _ = self.0.set(body);
        }
    }
}

impl From<CoreExpr> for CoreBody {
    fn from(body: CoreExpr) -> Self {
        Self(OnceLock::from(body))
    }
}

codec_enum! {
    CoreType {
        0 I1, 1 I8, 2 I16, 3 I32, 4 I64, 5 F64, 6 Ptr, 7 Void, 8 V16I8, 9 V8I16, 10 V4I32,
        11 V2I64, 12 V2F64, 13 V32I8, 14 V16I16, 15 V8I32, 16 V4I64, 17 V4F64, 18 V2I1, 19 V4I1,
        20 V8I1, 21 V16I1, 22 V32I1,
    }
    MemoryAttr { 0 None, 1 Read, 2 ArgMemRead, 3 ArgMemRw }
    CExtAttr { 0 ZeroExt, 1 SignExt }
}

codec_struct! {
    CoreFnAttrs {
        inline, cold, cc, target_features, noalias, readonly, writeonly, nocapture, param_deref,
        memory, c_ret_ext, c_param_ext,
    }
    CoreFn { name, export, params, ret_types, body, loc, attrs }
    CoreImport { name, params, ret_type, attrs, c_ret_ext, c_param_ext }
    CoreDispatchTable { name, cc, entries, param_types, ret_types }
}

/// Left out of a recording, and so missing from what is read back.
impl Codec for CoreBody {
    fn put(&self, _: &mut Writer) {}
    fn get(_: &mut Reader) -> Option<Self> {
        Some(Self::default())
    }
}

impl Deref for CoreBody {
    type Target = CoreExpr;

    fn deref(&self) -> &CoreExpr {
        self.0.get().expect("a function's body is lowered before it is read")
    }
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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

pub fn walk_core_expr<'a, F: FnMut(&'a CoreExpr)>(e: &'a CoreExpr, f: &mut F) {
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
        if imp_sigs
            .insert(im.name.as_str(), (&im.params, im.ret_type))
            .is_some()
        {
            return Err(format!(
                "verify_core_prog: duplicate CoreImport `{}`",
                im.name
            ));
        }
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
        if dt_sigs
            .insert(dt.name.as_str(), (&dt.param_types, &dt.ret_types))
            .is_some()
        {
            return Err(format!(
                "verify_core_prog: duplicate CoreDispatchTable `{}`",
                dt.name
            ));
        }
    }

    // One that is left out was verified when it was lowered.
    let verify = |f: &CoreFn| -> Result<(), String> {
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
        if f.body.is_missing() {
            return Ok(());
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
        dt_err.map_or(Ok(()), Err)
    };
    in_parallel(&prog.fns, verify).into_iter().collect()
}

fn verify_core_expr<'a>(
    e: &'a CoreExpr,
    env: &mut HashMap<&'a str, CoreType>,
    fn_sigs: &HashMap<&str, (&[(String, CoreType)], &[CoreType])>,
    imp_sigs: &HashMap<&str, (&[(String, CoreType)], CoreType)>,
    cur_fn: &str,
) -> Result<(), String> {
    match e {
        CoreExpr::Atom(CoreAtom::Var(name, ty)) => match env.get(name.as_str()) {
            None => Err(format!(
                "verify_core_prog: unbound var `{}` in `{}`",
                name, cur_fn
            )),
            Some(expected) if expected != ty => Err(format!(
                "verify_core_prog: var `{}` type mismatch in `{}`: used as {:?}, bound as {:?}",
                name, cur_fn, ty, expected
            )),
            Some(_) => Ok(()),
        },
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
            if *ty == CoreType::Void {
                return verify_core_expr(body, env, fn_sigs, imp_sigs, cur_fn);
            }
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
                if *t != CoreType::Void {
                    saved.push((n.as_str(), env.insert(n.as_str(), *t)));
                }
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
    let dt_by_name: HashMap<&str, &CoreDispatchTable> = prog
        .dispatch_tables
        .iter()
        .map(|dt| (dt.name.as_str(), dt))
        .collect();
    // One that is left out was checked when it was lowered, against the same callees.
    for f in prog.fns.iter().filter(|f| !f.body.is_missing()) {
        let ft = target_set(f);
        let mut err: Option<String> = None;
        walk_core_expr(&f.body, &mut |e| {
            if err.is_some() {
                return;
            }
            match e {
                CoreExpr::Call { fn_name, loc, .. } => {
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
                CoreExpr::Dispatch { table, loc, .. } => {
                    if let Some(&dt) = dt_by_name.get(table.as_str()) {
                        for entry in &dt.entries {
                            if let Some(&g) = wide_fns.get(entry.as_str()) {
                                let gt = target_set(g);
                                if ft != gt {
                                    err = Some(format!(
                                        "bedrock [lower]: {}: `{}` (#:target {:?}) dispatches to `{}` via `{}` (#:target {:?}) with a 256-bit SIMD argument or result; the two sides would pass it in different registers. Give both functions the same #:target, or pass the vectors inside a struct",
                                        loc, f.name, ft, g.name, table, gt
                                    ));
                                    break;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        });
        if let Some(e) = err {
            return Err(e);
        }
    }
    Ok(())
}

/// Collect all Bedrock C runtime symbols referenced by a CoreProg. `facts` are about its
/// functions.
pub fn needed_runtime_symbols(prog: &CoreProg, facts: &[BodyFacts]) -> HashSet<String> {
    let imports = prog.imports.iter().map(|import| import.name.as_str());
    let names = facts.iter().flat_map(|f| f.c_calls.iter().chain(&f.fn_ptrs));
    imports
        .chain(names.map(|name| name.as_str()))
        .filter(|name| is_runtime_symbol(name))
        .map(str::to_string)
        .collect()
}
