//! Native parser, typechecker, layout engine, and CFG builder for `#lang bedrock/abi`.
//!
//! Tracks each declaration's source unit (`unit_id`, corresponding to its `.brk` file)
//! so codegen can compile every `.brk` file as an independent, cached CGU.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::sexpr::{parse_file, Loc, SExpr, SExprKind};
use crate::sha256::sha256_hex;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AbiType {
    U8,
    I8,
    U16,
    I16,
    U32,
    I32,
    U64,
    I64,
    Bool,
    F64,
    Unit,
    Ptr(Box<AbiType>),
    Array(Box<AbiType>, usize),
    Callback {
        params: Vec<AbiType>,
        ret: Box<AbiType>,
    },
    Struct(String),
}

impl AbiType {
    pub fn is_int(&self) -> bool {
        matches!(
            self,
            AbiType::U8
                | AbiType::I8
                | AbiType::U16
                | AbiType::I16
                | AbiType::U32
                | AbiType::I32
                | AbiType::U64
                | AbiType::I64
        )
    }

    pub fn is_signed(&self) -> bool {
        matches!(self, AbiType::I8 | AbiType::I16 | AbiType::I32 | AbiType::I64)
    }

    pub fn int_width(&self) -> u32 {
        match self {
            AbiType::U8 | AbiType::I8 => 8,
            AbiType::U16 | AbiType::I16 => 16,
            AbiType::U32 | AbiType::I32 => 32,
            AbiType::U64 | AbiType::I64 => 64,
            _ => 0,
        }
    }

    pub fn is_ptr(&self) -> bool {
        matches!(self, AbiType::Ptr(_))
    }

    pub fn is_address(&self) -> bool {
        matches!(self, AbiType::Ptr(_) | AbiType::Callback { .. })
    }

    pub fn is_array(&self) -> bool {
        matches!(self, AbiType::Array(_, _))
    }

    pub fn is_aggregate(&self) -> bool {
        matches!(self, AbiType::Struct(_) | AbiType::Array(_, _))
    }

    pub fn ptr_elem(&self) -> Option<&AbiType> {
        match self {
            AbiType::Ptr(e) => Some(e),
            _ => None,
        }
    }

    pub fn ptr(elem: AbiType) -> Self {
        AbiType::Ptr(Box::new(elem))
    }

    pub fn promote(&self) -> AbiType {
        match self {
            AbiType::Bool | AbiType::U8 | AbiType::I8 | AbiType::U16 | AbiType::I16 => AbiType::I32,
            other => other.clone(),
        }
    }

    pub fn from_prim_name(s: &str) -> Option<AbiType> {
        match s {
            "u8" => Some(AbiType::U8),
            "i8" => Some(AbiType::I8),
            "u16" => Some(AbiType::U16),
            "i16" => Some(AbiType::I16),
            "u32" => Some(AbiType::U32),
            "i32" => Some(AbiType::I32),
            "u64" => Some(AbiType::U64),
            "i64" => Some(AbiType::I64),
            "bool" => Some(AbiType::Bool),
            "f64" => Some(AbiType::F64),
            "Unit" => Some(AbiType::Unit),
            _ => None,
        }
    }
}

impl std::fmt::Display for AbiType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AbiType::U8 => write!(f, "u8"),
            AbiType::I8 => write!(f, "i8"),
            AbiType::U16 => write!(f, "u16"),
            AbiType::I16 => write!(f, "i16"),
            AbiType::U32 => write!(f, "u32"),
            AbiType::I32 => write!(f, "i32"),
            AbiType::U64 => write!(f, "u64"),
            AbiType::I64 => write!(f, "i64"),
            AbiType::Bool => write!(f, "bool"),
            AbiType::F64 => write!(f, "f64"),
            AbiType::Unit => write!(f, "Unit"),
            AbiType::Ptr(e) => write!(f, "(Ptr {})", e),
            AbiType::Array(e, n) => write!(f, "(Array {} {})", e, n),
            AbiType::Callback { params, ret } => {
                write!(f, "(Callback (")?;
                for (i, p) in params.iter().enumerate() {
                    if i > 0 {
                        write!(f, " ")?;
                    }
                    write!(f, "{}", p)?;
                }
                write!(f, ") {})", ret)
            }
            AbiType::Struct(s) => write!(f, "{}", s),
        }
    }
}

#[derive(Clone, Debug)]
pub struct StructField {
    pub name: String,
    pub ty: AbiType,
    pub offset: usize,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct StructLayout {
    pub name: String,
    pub opaque: bool,
    pub is_union: bool,
    pub size: usize,
    pub align: usize,
    pub fields: Vec<StructField>,
}

impl StructLayout {
    pub fn field(&self, name: &str) -> Option<&StructField> {
        self.fields.iter().find(|f| f.name == name)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageScope {
    Global,
    ThreadLocal,
    Static,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub enum StaticDatum {
    Int(u64, u32), // value masked to width, bit-width (8/16/32/64)
    Bool(bool),
    Float(f64),
    NullPtr,
    CStr(Vec<u8>), // null-terminated byte string behind ptr
    ByteArray(Vec<u8>),
    Array(Vec<StaticDatum>),
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct GlobalDecl {
    pub name: String,
    pub unit_id: String,
    pub scope: StorageScope,
    pub ty: AbiType,
    pub init: StaticDatum,
    pub loc: Loc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FnKind {
    Internal,
    ExportC,
    Callback,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InlinePolicy {
    Default,
    Always,
    Never,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct ImportDecl {
    pub name: String,
    pub c_name: String,
    pub params: Vec<AbiType>,
    pub ret: AbiType,
    pub variadic: bool,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct FnSig {
    pub name: String,
    pub c_symbol: Option<String>, // Some for ExportC, Callback, ImportC
    pub kind: FnKind,
    pub params: Vec<AbiType>,
    pub ret: AbiType,
    pub variadic: bool,
    pub is_import: bool,
    pub unit_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicOrdering {
    Relaxed,
    Acquire,
    Release,
    AcqRel,
    SeqCst,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    FAdd,
    FSub,
    FMul,
    FDiv,
    FEq,
    FNe,
    FLt,
    FLe,
    FGt,
    FGe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnOp {
    Not,
    Neg,
    FNeg,
    BitNot,
    Ctz,
    Clz,
    FNan,
    Likely,
    Unlikely,
    PtrNull,
    I64ToF64,
    U64ToF64,
    F64ToI64,
    F64ToU64,
    F64ToBits,
    BitsToF64,
    PtrToInt,
    IntToPtr,
    Zext,
    Sext,
    Trunc,
    PtrCast,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverflowOp {
    SAdd,
    SSub,
    SMul,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicOp {
    Load,
    Store,
    FetchAdd,
    FetchSub,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct SlotDecl {
    pub id: usize,
    pub name: String,
    pub ty: AbiType,
}

#[derive(Clone, Debug)]
pub enum AbiExpr {
    Unit,
    IntLit(i128, AbiType),
    FloatLit(f64),
    BoolLit(bool),
    NullPtr(AbiType),
    /// Reference to local stack slot (evaluates to `ptr` of type `(Ptr T)`).
    SlotAddr(usize, AbiType),
    /// Reference to an SSA temp bound by `Let` or function parameter.
    Local(usize, AbiType),
    /// Reference to a top-level global/static/thread-local (evaluates to `(Ptr T)`).
    GlobalAddr(String, AbiType),
    /// Function-local or literal immutable static storage (evaluates to `(Ptr T)`).
    LocalStatic {
        /// Deterministic identity `(fn_name, static_id)` for function-local
        /// `(static [name : T] init)` declarations; `None` for anonymous literals.
        static_id: Option<(String, usize)>,
        ty: AbiType,
        datum: StaticDatum,
    },
    /// Function pointer (C symbol name).
    FnPtr {
        c_symbol: String,
        ty: AbiType,
    },
    /// Sequential block of expressions, yielding the last one's value.
    Seq(Vec<AbiExpr>, AbiType),
    /// Bind `id = rhs` then evaluate `body`.
    Let {
        id: usize,
        ty: AbiType,
        rhs: Box<AbiExpr>,
        body: Box<AbiExpr>,
        result_ty: AbiType,
    },
    If {
        cond: Box<AbiExpr>,
        then_br: Box<AbiExpr>,
        else_br: Box<AbiExpr>,
        ty: AbiType,
    },
    ShortAnd(Vec<AbiExpr>),
    ShortOr(Vec<AbiExpr>),
    BinOp {
        op: BinOp,
        lhs: Box<AbiExpr>,
        rhs: Box<AbiExpr>,
        ty: AbiType,
    },
    UnOp {
        op: UnOp,
        arg: Box<AbiExpr>,
        ty: AbiType,
    },
    PtrAdd {
        base: Box<AbiExpr>,
        index: Box<AbiExpr>,
        elem_ty: AbiType,
        ty: AbiType,
    },
    FieldAddr {
        base: Box<AbiExpr>,
        struct_name: String,
        field_name: String,
        ty: AbiType, // (Ptr FieldTy)
    },
    RValueField {
        target: Box<AbiExpr>,
        struct_name: String,
        field_name: String,
        ty: AbiType, // FieldTy
    },
    ArrayIndex {
        base: Box<AbiExpr>,
        index: Box<AbiExpr>,
        len: usize,
        elem_ty: AbiType,
        ty: AbiType, // (Ptr ElemTy)
    },
    PtrRead {
        addr: Box<AbiExpr>,
        ty: AbiType,
    },
    PtrWrite {
        addr: Box<AbiExpr>,
        val: Box<AbiExpr>,
        elem_ty: AbiType,
    },
    MemClear {
        addr: Box<AbiExpr>,
        elem_ty: AbiType,
    },
    MemCopy {
        dst: Box<AbiExpr>,
        src: Box<AbiExpr>,
        elem_ty: AbiType,
    },
    SizeOf(AbiType),
    Call {
        target: String,
        args: Vec<AbiExpr>,
        ty: AbiType,
    },
    VariadicCall {
        c_name: String,
        fixed_count: usize,
        arg_types: Vec<AbiType>,
        args: Vec<AbiExpr>,
        ty: AbiType,
    },
    Invoke {
        callee: Box<AbiExpr>,
        arg_types: Vec<AbiType>,
        args: Vec<AbiExpr>,
        ty: AbiType,
    },
    Atomic {
        op: AtomicOp,
        addr: Box<AbiExpr>,
        val: Option<Box<AbiExpr>>,
        order: AtomicOrdering,
        wire_ty: AbiType,
        ty: AbiType,
    },
    Overflow {
        op: OverflowOp,
        a: Box<AbiExpr>,
        b: Box<AbiExpr>,
        out: Box<AbiExpr>,
    },
}

impl AbiExpr {
    pub fn ty(&self) -> AbiType {
        match self {
            AbiExpr::Unit | AbiExpr::PtrWrite { .. } | AbiExpr::MemClear { .. } | AbiExpr::MemCopy { .. } => {
                AbiType::Unit
            }
            AbiExpr::IntLit(_, t) => t.clone(),
            AbiExpr::FloatLit(_) => AbiType::F64,
            AbiExpr::BoolLit(_) | AbiExpr::ShortAnd(_) | AbiExpr::ShortOr(_) | AbiExpr::Overflow { .. } => {
                AbiType::Bool
            }
            AbiExpr::NullPtr(t)
            | AbiExpr::SlotAddr(_, t)
            | AbiExpr::Local(_, t)
            | AbiExpr::GlobalAddr(_, t)
            | AbiExpr::FnPtr { ty: t, .. }
            | AbiExpr::Seq(_, t)
            | AbiExpr::Let { result_ty: t, .. }
            | AbiExpr::If { ty: t, .. }
            | AbiExpr::BinOp { ty: t, .. }
            | AbiExpr::UnOp { ty: t, .. }
            | AbiExpr::PtrAdd { ty: t, .. }
            | AbiExpr::FieldAddr { ty: t, .. }
            | AbiExpr::RValueField { ty: t, .. }
            | AbiExpr::ArrayIndex { ty: t, .. }
            | AbiExpr::PtrRead { ty: t, .. }
            | AbiExpr::Call { ty: t, .. }
            | AbiExpr::VariadicCall { ty: t, .. }
            | AbiExpr::Invoke { ty: t, .. }
            | AbiExpr::Atomic { ty: t, .. } => t.clone(),
            AbiExpr::LocalStatic { ty, .. } => AbiType::ptr(ty.clone()),
            AbiExpr::SizeOf(_) => AbiType::U64,
        }
    }
}

#[derive(Clone, Debug)]
pub enum Terminator {
    Return(AbiExpr),
    Jump(usize),
    Branch {
        cond: AbiExpr,
        then_bb: usize,
        else_bb: usize,
    },
    Switch {
        selector: AbiExpr,
        default_bb: usize,
        cases: Vec<(u64, usize)>,
    },
}

#[derive(Clone, Debug)]
pub struct BasicBlock {
    pub stmts: Vec<(AbiExpr, Loc)>,
    pub term: Terminator,
    pub term_loc: Loc,
}

#[derive(Clone, Debug)]
pub struct AbiFn {
    pub name: String,
    pub c_symbol: Option<String>,
    pub kind: FnKind,
    pub unit_id: String,
    pub inline: InlinePolicy,
    pub params: Vec<(String, AbiType)>,
    pub ret: AbiType,
    pub slots: Vec<SlotDecl>,
    pub param_inits: Vec<AbiExpr>,
    pub blocks: Vec<BasicBlock>,
    pub loc: Loc,
}

#[allow(dead_code)]
pub struct AbiProgram {
    pub entry_path: String,
    pub units_order: Vec<String>,
    pub structs: HashMap<String, StructLayout>,
    pub globals: HashMap<String, GlobalDecl>,
    pub imports: HashMap<String, ImportDecl>,
    pub sigs: HashMap<String, FnSig>,
    pub fns: Vec<AbiFn>,
    pub pointer_size: usize,
    pub audit_entries: Vec<(Loc, String)>,
}

impl AbiProgram {
    pub fn type_layout(&self, ty: &AbiType) -> (usize, usize) {
        type_layout_with(&self.structs, ty, self.pointer_size)
    }
}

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

pub fn type_layout_with(
    structs: &HashMap<String, StructLayout>,
    ty: &AbiType,
    ptr_size: usize,
) -> (usize, usize) {
    match ty {
        AbiType::U8 | AbiType::I8 | AbiType::Bool => (1, 1),
        AbiType::U16 | AbiType::I16 => (2, 2),
        AbiType::U32 | AbiType::I32 => (4, 4),
        AbiType::U64 | AbiType::I64 | AbiType::F64 => (8, 8),
        AbiType::Unit => (0, 1),
        AbiType::Ptr(_) | AbiType::Callback { .. } => (ptr_size, ptr_size),
        AbiType::Array(elem, len) => {
            let (esz, eal) = type_layout_with(structs, elem, ptr_size);
            let stride = align_up(esz, eal);
            (stride * (*len), eal)
        }
        AbiType::Struct(name) => {
            if let Some(s) = structs.get(name) {
                (s.size, s.align)
            } else {
                (0, 1)
            }
        }
    }
}

fn wrap_int(ty: &AbiType, n: i128) -> i128 {
    let w = ty.int_width();
    if w == 64 {
        let u = n as u64;
        if ty.is_signed() {
            (u as i64) as i128
        } else {
            u as i128
        }
    } else {
        let mask: i128 = (1i128 << w) - 1;
        let v = n & mask;
        if ty.is_signed() && v >= (1i128 << (w - 1)) {
            v - (1i128 << w)
        } else {
            v
        }
    }
}

fn default_int_lit(n: i128) -> AbiExpr {
    let ty = if n >= -(1i128 << 31) && n <= (1i128 << 31) - 1 {
        AbiType::I32
    } else {
        AbiType::I64
    };
    AbiExpr::IntLit(wrap_int(&ty, n), ty)
}

fn typed_int_lit(n: i128, ty: AbiType) -> AbiExpr {
    let w = wrap_int(&ty, n);
    AbiExpr::IntLit(w, ty)
}

struct TaggedForm {
    unit_id: String,
    form: SExpr,
}

pub fn parse_abi_program(entry_path: &Path, pointer_size: usize) -> Result<AbiProgram, String> {
    let canon = std::fs::canonicalize(entry_path).unwrap_or_else(|_| entry_path.to_path_buf());
    let src = std::fs::read_to_string(&canon)
        .map_err(|e| format!("failed to read {}: {}", canon.display(), e))?;
    let parsed = parse_file(&canon.to_string_lossy(), &src)?;
    if parsed.lang.as_deref() != Some("bedrock/abi") {
        return Err(format!(
            "{}: expected #lang bedrock/abi, got {:?}",
            canon.display(),
            parsed.lang
        ));
    }
    if parsed.forms.is_empty() {
        return Err(format!(
            "{}: raw memory access requires (require bedrock/unsafe)",
            canon.display()
        ));
    }
    // Verify first form is `(require bedrock/unsafe)`
    let first_ok = parsed.forms[0]
        .as_list()
        .map(|xs| {
            xs.len() == 2
                && xs[0].as_sym() == Some("require")
                && xs[1].as_sym() == Some("bedrock/unsafe")
        })
        .unwrap_or(false);
    if !first_ok {
        return Err(format!(
            "{}: raw memory access requires (require bedrock/unsafe)",
            parsed.forms[0].loc
        ));
    }

    let entry_dir = canon.parent().unwrap_or_else(|| Path::new("."));

    enum RawEntryForm {
        Entry(SExpr),
        Included(PathBuf, SExpr),
    }

    let mut unique_paths: Vec<PathBuf> = vec![canon.clone()];
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    seen_paths.insert(canon.clone());
    let mut raw_forms: Vec<RawEntryForm> = Vec::new();

    for form in parsed.forms.into_iter().skip(1) {
        if let Some(xs) = form.as_list() {
            if xs.len() == 2 && xs[0].as_sym() == Some("include") {
                if let Some(rel) = xs[1].as_str() {
                    let inc_path = entry_dir.join(rel);
                    let inc_canon = std::fs::canonicalize(&inc_path).unwrap_or(inc_path);
                    let inc_src = std::fs::read_to_string(&inc_canon).map_err(|e| {
                        format!("{}: failed to read included file {}: {}", form.loc, rel, e)
                    })?;
                    let inc_parsed = parse_file(&inc_canon.to_string_lossy(), &inc_src)?;
                    if seen_paths.insert(inc_canon.clone()) {
                        unique_paths.push(inc_canon.clone());
                    }
                    for inc_form in inc_parsed.forms {
                        raw_forms.push(RawEntryForm::Included(inc_canon.clone(), inc_form));
                    }
                    continue;
                }
            }
        }
        raw_forms.push(RawEntryForm::Entry(form));
    }

    let path_to_uid = assign_unit_ids(&unique_paths, entry_dir);
    let units_order: Vec<String> = unique_paths
        .iter()
        .map(|p| path_to_uid[p].clone())
        .collect();
    let entry_unit = path_to_uid[&canon].clone();

    let mut tagged_forms: Vec<TaggedForm> = Vec::with_capacity(raw_forms.len());
    for rf in raw_forms {
        match rf {
            RawEntryForm::Entry(form) => tagged_forms.push(TaggedForm {
                unit_id: entry_unit.clone(),
                form,
            }),
            RawEntryForm::Included(p, form) => tagged_forms.push(TaggedForm {
                unit_id: path_to_uid[&p].clone(),
                form,
            }),
        }
    }

    let mut ctx = ModuleCtx {
        pointer_size,
        raw_records: HashMap::new(),
        constants: HashMap::new(),
        enum_variants: Vec::new(),
        raw_globals: Vec::new(),
        global_names: HashSet::new(),
        sigs: HashMap::new(),
        imports: HashMap::new(),
        structs: HashMap::new(),
        globals: HashMap::new(),
    };

    // Pass 1a: lightweight pre-pass registering all opaques, structs, constants, and enum names
    // so forward references work across declarations and included files.
    for tf in &tagged_forms {
        ctx.precollect_types_and_consts(&tf.form)?;
    }

    // Pass 1b: resolve all enum variant values to concrete integer constants.
    ctx.resolve_enum_variants()?;

    // Pass 1c: collect globals and resolve all function/import/export/callback signatures.
    for tf in &tagged_forms {
        ctx.collect_decls_and_sigs(&tf.unit_id, &tf.form)?;
    }

    // Pass 2: resolve struct layouts (handles arbitrary declaration order deterministically)
    let mut record_names: Vec<String> = ctx.raw_records.keys().cloned().collect();
    record_names.sort();
    for rname in record_names {
        let mut visiting = HashSet::new();
        ctx.resolve_struct_layout(&rname, &mut visiting)?;
    }

    // Pass 3: resolve global initializers
    let raw_globals = std::mem::take(&mut ctx.raw_globals);
    for rg in raw_globals {
        let ty = ctx.parse_type(&rg.ty_expr)?;
        let init = ctx.eval_static_datum(&ty, &rg.init_expr)?;
        ctx.globals.insert(
            rg.name.clone(),
            GlobalDecl {
                name: rg.name,
                unit_id: rg.unit_id,
                scope: rg.scope,
                ty,
                init,
                loc: rg.loc,
            },
        );
    }

    // Pass 4: parse and typecheck all function bodies
    let mut fns = Vec::new();
    let mut audit_entries = Vec::new();
    audit_entries.push((
        Loc {
            file: std::sync::Arc::from(canon.to_string_lossy().as_ref()),
            line: 1,
            col: 1,
        },
        "module imports bedrock/unsafe".to_string(),
    ));

    for tf in &tagged_forms {
        let Some(xs) = tf.form.as_list() else { continue };
        let Some(head) = xs.first().and_then(|x| x.as_sym()) else {
            continue;
        };
        if matches!(head, "define-fn" | "export-c" | "define-callback") {
            let f = ctx.parse_function(&tf.unit_id, &tf.form)?;
            audit_entries.push((f.loc.clone(), format!("unsafe block in {}", f.name)));
            fns.push(f);
        } else if head == "import-c" {
            if let Some(name) = xs.get(1).and_then(|x| x.as_sym()) {
                audit_entries.push((tf.form.loc.clone(), format!("import-c {}", name)));
            }
        }
    }

    Ok(AbiProgram {
        entry_path: canon.to_string_lossy().to_string(),
        units_order,
        structs: ctx.structs,
        globals: ctx.globals,
        imports: ctx.imports,
        sigs: ctx.sigs,
        fns,
        pointer_size,
        audit_entries,
    })
}

fn unit_id_for_path(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| p.to_string_lossy().to_string())
}

fn assign_unit_ids(unique_paths: &[PathBuf], entry_dir: &Path) -> HashMap<PathBuf, String> {
    let mut basename_counts: HashMap<String, usize> = HashMap::new();
    for p in unique_paths {
        *basename_counts.entry(unit_id_for_path(p)).or_insert(0) += 1;
    }

    let mut candidates: Vec<(&PathBuf, String)> = Vec::with_capacity(unique_paths.len());
    let mut cand_counts: HashMap<String, usize> = HashMap::new();
    for p in unique_paths {
        let base = unit_id_for_path(p);
        let cand = if basename_counts[&base] <= 1 {
            base
        } else if let Ok(rel) = p.strip_prefix(entry_dir) {
            let s = rel.to_string_lossy().replace('\\', "/");
            if s.is_empty() { base } else { s }
        } else if let Some(parent) = p.parent().and_then(|d| d.file_name()) {
            format!("{}/{}", parent.to_string_lossy(), base)
        } else {
            base
        };
        *cand_counts.entry(cand.clone()).or_insert(0) += 1;
        candidates.push((p, cand));
    }

    let mut used: HashSet<String> = HashSet::with_capacity(unique_paths.len());
    let mut out: HashMap<PathBuf, String> = HashMap::with_capacity(unique_paths.len());
    for (p, cand) in candidates {
        let final_id = if cand_counts[&cand] <= 1 && used.insert(cand.clone()) {
            cand
        } else {
            let h = &sha256_hex(p.to_string_lossy().as_bytes())[..8];
            let cand0 = format!("{}_h{}", cand, h);
            if used.insert(cand0.clone()) {
                cand0
            } else {
                let mut n = 2usize;
                loop {
                    let next = format!("{}_h{}_{}", cand, h, n);
                    if used.insert(next.clone()) {
                        break next;
                    }
                    n += 1;
                }
            }
        };
        out.insert(p.clone(), final_id);
    }
    out
}

#[allow(dead_code)]
struct RawRecord {
    opaque: bool,
    is_union: bool,
    fields: Vec<(String, SExpr, bool)>,
    loc: Loc,
}

struct RawGlobal {
    unit_id: String,
    scope: StorageScope,
    name: String,
    ty_expr: SExpr,
    init_expr: SExpr,
    loc: Loc,
}

struct ModuleCtx {
    pointer_size: usize,
    raw_records: HashMap<String, RawRecord>,
    constants: HashMap<String, SExpr>,
    enum_variants: Vec<(String, Loc)>,
    raw_globals: Vec<RawGlobal>,
    global_names: HashSet<String>,
    sigs: HashMap<String, FnSig>,
    imports: HashMap<String, ImportDecl>,
    structs: HashMap<String, StructLayout>,
    globals: HashMap<String, GlobalDecl>,
}

impl ModuleCtx {
    fn precollect_types_and_consts(&mut self, form: &SExpr) -> Result<(), String> {
        let loc = &form.loc;
        let xs = form
            .as_list()
            .ok_or_else(|| format!("{}: expected top-level declaration list", loc))?;
        let head = xs
            .first()
            .and_then(|x| x.as_sym())
            .ok_or_else(|| format!("{}: unknown declaration {}", loc, form.short_desc()))?;

        match head {
            "opaque" => {
                if xs.len() != 2 {
                    return Err(format!("{}: opaque expects 1 name", loc));
                }
                let name = xs[1]
                    .as_sym()
                    .ok_or_else(|| format!("{}: opaque expects identifier", loc))?;
                if self.raw_records.contains_key(name) {
                    return Err(format!("{}: duplicate definition of {}", loc, name));
                }
                self.raw_records.insert(
                    name.to_string(),
                    RawRecord {
                        opaque: true,
                        is_union: false,
                        fields: Vec::new(),
                        loc: loc.clone(),
                    },
                );
            }
            "define-struct" => {
                let layout_sym = if xs.len() >= 4 && xs[2].as_kw() == Some("layout") {
                    xs[3].as_sym()
                } else {
                    None
                };
                if !matches!(layout_sym, Some("c") | Some("union")) {
                    return Err(format!(
                        "{}: expected (define-struct Name #:layout c|union [f : T] ...)",
                        loc
                    ));
                }
                let is_union = layout_sym == Some("union");
                let name = xs[1]
                    .as_sym()
                    .ok_or_else(|| format!("{}: struct name must be identifier", loc))?;
                if self.raw_records.contains_key(name) {
                    return Err(format!("{}: duplicate definition of {}", loc, name));
                }
                let mut fields = Vec::new();
                for f in &xs[4..] {
                    let fl = f
                        .as_list()
                        .ok_or_else(|| format!("{}: expected [field : Type]", f.loc))?;
                    let is_inline = fl.len() == 4 && fl[3].as_kw() == Some("inline");
                    if (fl.len() != 3 && !is_inline) || fl[1].as_sym() != Some(":") {
                        return Err(format!("{}: expected [field : Type] or [field : Type #:inline]", f.loc));
                    }
                    let fname = fl[0]
                        .as_sym()
                        .ok_or_else(|| format!("{}: field name must be identifier", f.loc))?;
                    fields.push((fname.to_string(), fl[2].clone(), is_inline));
                }
                self.raw_records.insert(
                    name.to_string(),
                    RawRecord {
                        opaque: false,
                        is_union,
                        fields,
                        loc: loc.clone(),
                    },
                );
            }
            "define-const" => {
                if xs.len() != 3 {
                    return Err(format!("{}: define-const expects name and value", loc));
                }
                let name = xs[1]
                    .as_sym()
                    .ok_or_else(|| format!("{}: constant name must be identifier", loc))?;
                if self.constants.contains_key(name) {
                    return Err(format!("{}: duplicate definition of {}", loc, name));
                }
                self.constants.insert(name.to_string(), xs[2].clone());
            }
            "define-enum" => {
                if xs.len() < 2 {
                    return Err(format!("{}: define-enum expects name and variants", loc));
                }
                let mut base_sym: Option<String> = None;
                let mut offset: i128 = 0;
                for v in &xs[2..] {
                    match &v.kind {
                        SExprKind::Symbol(name) => {
                            if self.constants.contains_key(name) {
                                return Err(format!("{}: duplicate definition of {}", v.loc, name));
                            }
                            let expr = if let Some(ref bsym) = base_sym {
                                SExpr {
                                    kind: SExprKind::List(vec![
                                        SExpr {
                                            kind: SExprKind::Symbol("+".to_string()),
                                            loc: v.loc.clone(),
                                        },
                                        SExpr {
                                            kind: SExprKind::Symbol(bsym.clone()),
                                            loc: v.loc.clone(),
                                        },
                                        SExpr {
                                            kind: SExprKind::Int(offset),
                                            loc: v.loc.clone(),
                                        },
                                    ]),
                                    loc: v.loc.clone(),
                                }
                            } else {
                                SExpr {
                                    kind: SExprKind::Int(offset),
                                    loc: v.loc.clone(),
                                }
                            };
                            self.constants.insert(name.clone(), expr);
                            self.enum_variants.push((name.clone(), v.loc.clone()));
                            offset += 1;
                        }
                        SExprKind::List(vl) if vl.len() == 2 => {
                            let name = vl[0].as_sym().ok_or_else(|| {
                                format!("{}: enum variant name must be identifier", v.loc)
                            })?;
                            if self.constants.contains_key(name) {
                                return Err(format!("{}: duplicate definition of {}", v.loc, name));
                            }
                            self.constants.insert(name.to_string(), vl[1].clone());
                            self.enum_variants.push((name.to_string(), v.loc.clone()));
                            base_sym = Some(name.to_string());
                            offset = 1;
                        }
                        _ => return Err(format!("{}: invalid enum variant", v.loc)),
                    }
                }
            }
            "global" | "static" | "thread-local" | "import-c" | "export-c" | "define-fn"
            | "define-callback" => {}
            other => return Err(format!("{}: unknown declaration {}", loc, other)),
        }
        Ok(())
    }

    fn resolve_enum_variants(&mut self) -> Result<(), String> {
        let variants = std::mem::take(&mut self.enum_variants);
        for (name, loc) in variants {
            let expr = self.constants[&name].clone();
            let n = self.eval_const_int(&expr)?;
            self.constants.insert(
                name,
                SExpr {
                    kind: SExprKind::Int(n),
                    loc,
                },
            );
        }
        Ok(())
    }

    fn collect_decls_and_sigs(&mut self, unit_id: &str, form: &SExpr) -> Result<(), String> {
        let loc = &form.loc;
        let xs = form
            .as_list()
            .ok_or_else(|| format!("{}: expected top-level declaration list", loc))?;
        let head = xs
            .first()
            .and_then(|x| x.as_sym())
            .ok_or_else(|| format!("{}: unknown declaration {}", loc, form.short_desc()))?;

        match head {
            "opaque" | "define-struct" | "define-const" | "define-enum" => {}
            "global" | "static" | "thread-local" => {
                if xs.len() != 3 {
                    return Err(format!("{}: {} expects [name : Type] init", loc, head));
                }
                let scope = match head {
                    "global" => StorageScope::Global,
                    "thread-local" => StorageScope::ThreadLocal,
                    _ => StorageScope::Static,
                };
                let decl = xs[1]
                    .as_list()
                    .ok_or_else(|| format!("{}: expected [name : Type]", xs[1].loc))?;
                if decl.len() != 3 || decl[1].as_sym() != Some(":") {
                    return Err(format!("{}: expected [name : Type]", xs[1].loc));
                }
                let name = decl[0]
                    .as_sym()
                    .ok_or_else(|| format!("{}: storage name must be identifier", decl[0].loc))?;
                if !self.global_names.insert(name.to_string()) {
                    return Err(format!("{}: duplicate definition of {}", loc, name));
                }
                self.raw_globals.push(RawGlobal {
                    unit_id: unit_id.to_string(),
                    scope,
                    name: name.to_string(),
                    ty_expr: decl[2].clone(),
                    init_expr: xs[2].clone(),
                    loc: loc.clone(),
                });
            }
            "import-c" => {
                if xs.len() < 5 || xs[3].as_sym() != Some("->") {
                    return Err(format!(
                        "{}: expected (import-c name (args...) -> ret [#:c-name c])",
                        loc
                    ));
                }
                let name = xs[1]
                    .as_sym()
                    .ok_or_else(|| format!("{}: import-c name must be identifier", loc))?;
                let arg_list = xs[2]
                    .as_list()
                    .ok_or_else(|| format!("{}: import-c args must be list", xs[2].loc))?;
                let variadic = arg_list
                    .last()
                    .and_then(|x| x.as_sym())
                    .map(|s| s == "...")
                    .unwrap_or(false);
                let fixed_slice = if variadic {
                    &arg_list[..arg_list.len() - 1]
                } else {
                    arg_list
                };
                let mut params = Vec::with_capacity(fixed_slice.len());
                for a in fixed_slice {
                    params.push(self.parse_type(a)?);
                }
                let ret = self.parse_type(&xs[4])?;
                let c_name = match &xs[5..] {
                    [] => name.to_string(),
                    [kw, sym] if kw.as_kw() == Some("c-name") => sym
                        .as_sym()
                        .ok_or_else(|| format!("{}: #:c-name expects identifier", sym.loc))?
                        .to_string(),
                    _ => return Err(format!("{}: invalid import-c options", loc)),
                };
                if self.sigs.contains_key(name) {
                    return Err(format!("{}: duplicate definition of {}", loc, name));
                }
                if !variadic {
                    self.imports.insert(
                        name.to_string(),
                        ImportDecl {
                            name: name.to_string(),
                            c_name: c_name.clone(),
                            params: params.clone(),
                            ret: ret.clone(),
                            variadic: false,
                        },
                    );
                }
                self.sigs.insert(
                    name.to_string(),
                    FnSig {
                        name: name.to_string(),
                        c_symbol: Some(c_name),
                        kind: FnKind::Internal,
                        params,
                        ret,
                        variadic,
                        is_import: true,
                        unit_id: unit_id.to_string(),
                    },
                );
            }
            "export-c" | "define-fn" | "define-callback" => {
                if xs.len() < 4 || xs[2].as_sym() != Some("->") {
                    return Err(format!("{}: invalid {} header", loc, head));
                }
                let hdr = xs[1]
                    .as_list()
                    .ok_or_else(|| format!("{}: expected (name [p : T] ...)", xs[1].loc))?;
                let name = hdr
                    .first()
                    .and_then(|x| x.as_sym())
                    .ok_or_else(|| format!("{}: function name must be identifier", xs[1].loc))?;
                let mut params = Vec::with_capacity(hdr.len().saturating_sub(1));
                for p in &hdr[1..] {
                    let pl = p
                        .as_list()
                        .ok_or_else(|| format!("{}: expected [p : T]", p.loc))?;
                    if pl.len() != 3 || pl[1].as_sym() != Some(":") {
                        return Err(format!("{}: expected [p : T]", p.loc));
                    }
                    params.push(self.parse_type(&pl[2])?);
                }
                let ret = self.parse_type(&xs[3])?;
                let (kind, c_symbol) = match head {
                    "export-c" => (FnKind::ExportC, Some(name.to_string())),
                    "define-callback" => (
                        FnKind::Callback,
                        Some(format!("br_cb_{}", name.replace('-', "_"))),
                    ),
                    _ => (FnKind::Internal, None),
                };
                if self.sigs.contains_key(name) {
                    return Err(format!("{}: duplicate definition of {}", loc, name));
                }
                self.sigs.insert(
                    name.to_string(),
                    FnSig {
                        name: name.to_string(),
                        c_symbol,
                        kind,
                        params,
                        ret,
                        variadic: false,
                        is_import: false,
                        unit_id: unit_id.to_string(),
                    },
                );
            }
            other => return Err(format!("{}: unknown declaration {}", loc, other)),
        }
        Ok(())
    }

    fn eval_const_int(&self, x: &SExpr) -> Result<i128, String> {
        self.eval_const_int_depth(x, 0)
    }

    fn eval_const_int_depth(&self, x: &SExpr, depth: usize) -> Result<i128, String> {
        if depth > 64 {
            return Err(format!("{}: cyclic constant definition", x.loc));
        }
        match &x.kind {
            SExprKind::Int(n) => Ok(*n),
            SExprKind::Char(c) => Ok(*c as u32 as i128),
            SExprKind::Symbol(s) => {
                let target = self
                    .constants
                    .get(s)
                    .ok_or_else(|| format!("{}: expected constant, got {}", x.loc, s))?;
                self.eval_const_int_depth(target, depth + 1)
            }
            SExprKind::List(xs) => match xs.as_slice() {
                [op, y] if matches!(op.as_sym(), Some("u32" | "i32" | "u64" | "i64")) => {
                    self.eval_const_int_depth(y, depth + 1)
                }
                [op, _, y] if op.as_sym() == Some("cast") => {
                    self.eval_const_int_depth(y, depth + 1)
                }
                [op, y] if op.as_sym() == Some("-") => self
                    .eval_const_int_depth(y, depth + 1)?
                    .checked_neg()
                    .ok_or_else(|| format!("{}: constant negation overflow", x.loc)),
                [op, a, b] => {
                    let va = self.eval_const_int_depth(a, depth + 1)?;
                    let vb = self.eval_const_int_depth(b, depth + 1)?;
                    match op.as_sym() {
                        Some("+") => va
                            .checked_add(vb)
                            .ok_or_else(|| format!("{}: constant addition overflow", x.loc)),
                        Some("-") => va
                            .checked_sub(vb)
                            .ok_or_else(|| format!("{}: constant subtraction overflow", x.loc)),
                        Some("*") => va
                            .checked_mul(vb)
                            .ok_or_else(|| format!("{}: constant multiplication overflow", x.loc)),
                        Some("shl") => {
                            if !(0..128).contains(&vb) {
                                return Err(format!(
                                    "{}: invalid constant shift count {}",
                                    x.loc, vb
                                ));
                            }
                            Ok(va << (vb as u32))
                        }
                        Some("shr") => {
                            if !(0..128).contains(&vb) {
                                return Err(format!(
                                    "{}: invalid constant shift count {}",
                                    x.loc, vb
                                ));
                            }
                            Ok(va >> (vb as u32))
                        }
                        Some("bitor") => Ok(va | vb),
                        Some("bitand") => Ok(va & vb),
                        _ => Err(format!(
                            "{}: invalid constant operation {}",
                            x.loc,
                            op.short_desc()
                        )),
                    }
                }
                _ => Err(format!(
                    "{}: expected integer constant, got {}",
                    x.loc,
                    x.short_desc()
                )),
            },
            _ => Err(format!(
                "{}: expected integer constant, got {}",
                x.loc,
                x.short_desc()
            )),
        }
    }

    fn parse_type(&self, x: &SExpr) -> Result<AbiType, String> {
        match &x.kind {
            SExprKind::Symbol(s) => {
                if let Some(p) = AbiType::from_prim_name(s) {
                    return Ok(p);
                }
                if self.raw_records.contains_key(s) {
                    return Ok(AbiType::Struct(s.clone()));
                }
                Err(format!("{}: unknown type {}", x.loc, s))
            }
            SExprKind::List(xs) => match xs.as_slice() {
                [h, e] if h.as_sym() == Some("Ptr") => Ok(AbiType::ptr(self.parse_type(e)?)),
                [h, e, len] if h.as_sym() == Some("Array") => {
                    let n = self.eval_const_int(len)?;
                    if n <= 0 {
                        return Err(format!("{}: invalid array length {}", len.loc, n));
                    }
                    Ok(AbiType::Array(Box::new(self.parse_type(e)?), n as usize))
                }
                [h, args, ret] if h.as_sym() == Some("Callback") => {
                    let arg_list = args.as_list().ok_or_else(|| {
                        format!("{}: Callback expects argument type list", args.loc)
                    })?;
                    let mut params = Vec::with_capacity(arg_list.len());
                    for a in arg_list {
                        params.push(self.parse_type(a)?);
                    }
                    let r = self.parse_type(ret)?;
                    Ok(AbiType::Callback {
                        params,
                        ret: Box::new(r),
                    })
                }
                _ => Err(format!("{}: invalid ABI type {}", x.loc, x.short_desc())),
            },
            _ => Err(format!("{}: invalid ABI type {}", x.loc, x.short_desc())),
        }
    }

    fn resolve_struct_layout(
        &mut self,
        name: &str,
        visiting: &mut HashSet<String>,
    ) -> Result<(), String> {
        if self.structs.contains_key(name) {
            return Ok(());
        }
        if !visiting.insert(name.to_string()) {
            return Err(format!("recursive struct definition: {}", name));
        }
        let raw = self
            .raw_records
            .get(name)
            .ok_or_else(|| format!("unknown struct {}", name))?;
        if raw.opaque {
            self.structs.insert(
                name.to_string(),
                StructLayout {
                    name: name.to_string(),
                    opaque: true,
                    is_union: false,
                    size: 0,
                    align: 1,
                    fields: Vec::new(),
                },
            );
            visiting.remove(name);
            return Ok(());
        }
        let is_union = raw.is_union;
        let raw_fields = raw.fields.clone();
        let mut parsed_fields = Vec::with_capacity(raw_fields.len());
        for (fname, fty_expr, is_inline) in raw_fields {
            let fty = self.parse_type(&fty_expr)?;
            self.ensure_type_laid_out(&fty, visiting)?;
            parsed_fields.push((fname, fty, is_inline));
        }

        let mut off = 0usize;
        let mut max_sz = 0usize;
        let mut max_al = 1usize;
        let mut fields = Vec::with_capacity(parsed_fields.len());
        for (fname, fty, is_inline) in parsed_fields {
            let (fsz, fal) = type_layout_with(&self.structs, &fty, self.pointer_size);
            let foff = if is_union {
                max_sz = max_sz.max(fsz);
                0
            } else {
                let fo = align_up(off, fal.max(1));
                off = fo + fsz;
                fo
            };
            max_al = max_al.max(fal);
            let sub_fields = if is_inline {
                if let AbiType::Struct(ref sub_name) = fty {
                    self.structs
                        .get(sub_name)
                        .map(|sl| sl.fields.clone())
                        .unwrap_or_default()
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
            fields.push(StructField {
                name: fname,
                ty: fty,
                offset: foff,
            });
            for sf in sub_fields {
                fields.push(StructField {
                    name: sf.name,
                    ty: sf.ty,
                    offset: foff + sf.offset,
                });
            }
        }
        let total_size = align_up(if is_union { max_sz } else { off }, max_al);
        self.structs.insert(
            name.to_string(),
            StructLayout {
                name: name.to_string(),
                opaque: false,
                is_union,
                size: total_size,
                align: max_al,
                fields,
            },
        );
        visiting.remove(name);
        Ok(())
    }

    fn ensure_type_laid_out(
        &mut self,
        ty: &AbiType,
        visiting: &mut HashSet<String>,
    ) -> Result<(), String> {
        match ty {
            AbiType::Struct(s) => self.resolve_struct_layout(s, visiting),
            AbiType::Array(e, _) => self.ensure_type_laid_out(e, visiting),
            _ => Ok(()),
        }
    }

    fn eval_static_datum(&self, ty: &AbiType, x: &SExpr) -> Result<StaticDatum, String> {
        match (ty, &x.kind) {
            (AbiType::Array(elem, len), SExprKind::Str(s)) if **elem == AbiType::U8 => {
                let mut bs = s.as_bytes().to_vec();
                bs.push(0);
                if bs.len() > *len {
                    return Err(format!("{}: initializer exceeds {}", x.loc, ty));
                }
                bs.resize(*len, 0);
                Ok(StaticDatum::ByteArray(bs))
            }
            (AbiType::Array(elem, len), SExprKind::List(xs))
                if xs.first().and_then(|e| e.as_sym()) == Some("init") =>
            {
                let items = &xs[1..];
                if items.len() > *len {
                    return Err(format!("{}: initializer exceeds {}", x.loc, ty));
                }
                if **elem == AbiType::U8 {
                    let mut bs = Vec::with_capacity(*len);
                    for it in items {
                        let v = self.eval_const_int(it)?;
                        bs.push((v & 0xff) as u8);
                    }
                    bs.resize(*len, 0);
                    return Ok(StaticDatum::ByteArray(bs));
                }
                let mut out = Vec::with_capacity(*len);
                for it in items {
                    out.push(self.eval_static_datum(elem, it)?);
                }
                let zero = SExpr {
                    kind: SExprKind::Int(0),
                    loc: x.loc.clone(),
                };
                while out.len() < *len {
                    out.push(self.eval_static_datum(elem, &zero)?);
                }
                Ok(StaticDatum::Array(out))
            }
            (AbiType::Ptr(elem), SExprKind::Str(s)) if **elem == AbiType::U8 => {
                let mut bs = s.as_bytes().to_vec();
                bs.push(0);
                Ok(StaticDatum::CStr(bs))
            }
            (t, SExprKind::Symbol(s)) if t.is_address() && s == "null" => Ok(StaticDatum::NullPtr),
            (t, SExprKind::Int(0)) if t.is_address() => Ok(StaticDatum::NullPtr),
            (AbiType::F64, SExprKind::Float(f)) => Ok(StaticDatum::Float(*f)),
            (AbiType::F64, SExprKind::Int(n)) => Ok(StaticDatum::Float(*n as f64)),
            (AbiType::Bool, SExprKind::Bool(b)) => Ok(StaticDatum::Bool(*b)),
            (t, _) if t.is_int() => {
                let v = self.eval_const_int(x)?;
                let w = t.int_width();
                let masked = if w == 64 {
                    v as u64
                } else {
                    (v as u64) & ((1u64 << w) - 1)
                };
                Ok(StaticDatum::Int(masked, w))
            }
            _ => Err(format!(
                "{}: invalid static initializer {} for {}",
                x.loc,
                x.short_desc(),
                ty
            )),
        }
    }

    fn parse_function(&self, unit_id: &str, form: &SExpr) -> Result<AbiFn, String> {
        let xs = form.as_list().unwrap();
        let hdr = xs[1].as_list().unwrap();
        let name = hdr[0].as_sym().unwrap().to_string();
        let sig = self.sigs.get(&name).unwrap();

        let mut params = Vec::with_capacity(hdr.len() - 1);
        for (i, p) in hdr[1..].iter().enumerate() {
            let pl = p.as_list().unwrap();
            let pname = pl[0]
                .as_sym()
                .ok_or_else(|| format!("{}: parameter name must be identifier", pl[0].loc))?;
            params.push((pname.to_string(), sig.params[i].clone()));
        }

        let (inline, body) = match &xs[4..] {
            [kw, pol, rest @ ..] if kw.as_kw() == Some("inline") => match pol.as_sym() {
                Some("always") => (InlinePolicy::Always, rest),
                Some("never") => (InlinePolicy::Never, rest),
                _ => {
                    return Err(format!(
                        "{}: invalid #:inline policy {}",
                        pol.loc,
                        pol.short_desc()
                    ))
                }
            },
            rest => (InlinePolicy::Default, rest),
        };

        let mut fb = FnBuilder {
            ctx: self,
            fn_name: &name,
            return_type: sig.ret.clone(),
            slots: Vec::new(),
            next_local: params.len(),
            next_static_id: 0,
            scopes: vec![HashMap::new()],
            blocks: HashMap::new(),
            order: Vec::new(),
            current_label: Some("__entry".to_string()),
            pending: Vec::new(),
            next_label_id: 0,
            break_target: None,
            continue_target: None,
            fn_loc: form.loc.clone(),
        };

        let mut param_inits = Vec::with_capacity(params.len());
        for (idx, (pname, pty)) in params.iter().enumerate() {
            let slot_addr = fb.alloc_slot(pty.clone(), pname, &form.loc)?;
            fb.introduce(pname.clone(), slot_addr.clone());
            param_inits.push(AbiExpr::PtrWrite {
                addr: Box::new(slot_addr),
                val: Box::new(AbiExpr::Local(idx, pty.clone())),
                elem_ty: pty.clone(),
            });
        }

        for stmt in body {
            fb.statement(stmt)?;
        }

        let incomplete = "__missing_return".to_string();
        if fb.return_type == AbiType::Unit {
            fb.end_block(RawTerm::Return(AbiExpr::Unit), &form.loc);
        } else {
            fb.end_block(RawTerm::Jump(incomplete.clone()), &form.loc);
        }

        // Liveness / reachability walk from __entry
        let mut live: HashSet<String> = HashSet::new();
        fn visit(
            label: &str,
            incomplete: &str,
            fn_name: &str,
            fn_loc: &Loc,
            blocks: &HashMap<String, RawBlock>,
            live: &mut HashSet<String>,
        ) -> Result<(), String> {
            if !live.insert(label.to_string()) {
                return Ok(());
            }
            if label == incomplete {
                return Err(format!("{}: missing return from {}", fn_loc, fn_name));
            }
            let blk = blocks
                .get(label)
                .ok_or_else(|| format!("{}: unknown label {} in {}", fn_loc, label, fn_name))?;
            match &blk.term {
                RawTerm::Return(_) => {}
                RawTerm::Jump(dst) => visit(dst, incomplete, fn_name, fn_loc, blocks, live)?,
                RawTerm::Branch {
                    then_lbl, else_lbl, ..
                } => {
                    visit(then_lbl, incomplete, fn_name, fn_loc, blocks, live)?;
                    visit(else_lbl, incomplete, fn_name, fn_loc, blocks, live)?;
                }
                RawTerm::Switch {
                    default_lbl, cases, ..
                } => {
                    visit(default_lbl, incomplete, fn_name, fn_loc, blocks, live)?;
                    for (_, dst) in cases {
                        visit(dst, incomplete, fn_name, fn_loc, blocks, live)?;
                    }
                }
            }
            Ok(())
        }
        visit("__entry", &incomplete, &name, &form.loc, &fb.blocks, &mut live)?;

        let retained: Vec<String> = fb
            .order
            .into_iter()
            .filter(|lbl| live.contains(lbl))
            .collect();
        let mut indices: HashMap<String, usize> = HashMap::with_capacity(retained.len());
        for (i, lbl) in retained.iter().enumerate() {
            indices.insert(lbl.clone(), i);
        }

        let mut blocks = Vec::with_capacity(retained.len());
        for lbl in retained {
            let rb = fb.blocks.remove(&lbl).unwrap();
            let term = match rb.term {
                RawTerm::Return(e) => Terminator::Return(e),
                RawTerm::Jump(dst) => Terminator::Jump(indices[&dst]),
                RawTerm::Branch {
                    cond,
                    then_lbl,
                    else_lbl,
                } => Terminator::Branch {
                    cond,
                    then_bb: indices[&then_lbl],
                    else_bb: indices[&else_lbl],
                },
                RawTerm::Switch {
                    selector,
                    default_lbl,
                    cases,
                } => Terminator::Switch {
                    selector,
                    default_bb: indices[&default_lbl],
                    cases: cases.into_iter().map(|(k, d)| (k, indices[&d])).collect(),
                },
            };
            blocks.push(BasicBlock {
                stmts: rb.stmts,
                term,
                term_loc: rb.term_loc,
            });
        }

        let slots = fb.slots;
        Ok(AbiFn {
            name,
            c_symbol: sig.c_symbol.clone(),
            kind: sig.kind,
            unit_id: unit_id.to_string(),
            inline,
            params,
            ret: sig.ret.clone(),
            slots,
            param_inits,
            blocks,
            loc: form.loc.clone(),
        })
    }
}

enum RawTerm {
    Return(AbiExpr),
    Jump(String),
    Branch {
        cond: AbiExpr,
        then_lbl: String,
        else_lbl: String,
    },
    Switch {
        selector: AbiExpr,
        default_lbl: String,
        cases: Vec<(u64, String)>,
    },
}

struct RawBlock {
    stmts: Vec<(AbiExpr, Loc)>,
    term: RawTerm,
    term_loc: Loc,
}

enum Resolved {
    LValue(AbiExpr), // address of type (Ptr T)
    RValue(AbiExpr),
}

struct FnBuilder<'a> {
    ctx: &'a ModuleCtx,
    fn_name: &'a str,
    return_type: AbiType,
    slots: Vec<SlotDecl>,
    next_local: usize,
    next_static_id: usize,
    scopes: Vec<HashMap<String, AbiExpr>>, // name -> address expr of type (Ptr T)
    blocks: HashMap<String, RawBlock>,
    order: Vec<String>,
    current_label: Option<String>,
    pending: Vec<(AbiExpr, Loc)>,
    next_label_id: usize,
    break_target: Option<String>,
    continue_target: Option<String>,
    fn_loc: Loc,
}

impl<'a> FnBuilder<'a> {
    fn fresh_local(&mut self) -> usize {
        let id = self.next_local;
        self.next_local += 1;
        id
    }

    fn fresh_label(&mut self, prefix: &str) -> String {
        let id = self.next_label_id;
        self.next_label_id += 1;
        format!("__{}_{}", prefix, id)
    }

    fn alloc_slot(&mut self, ty: AbiType, name: &str, loc: &Loc) -> Result<AbiExpr, String> {
        if ty == AbiType::Unit {
            return Err(format!("{}: cannot allocate Unit", loc));
        }
        let id = self.slots.len();
        self.slots.push(SlotDecl {
            id,
            name: name.to_string(),
            ty: ty.clone(),
        });
        Ok(AbiExpr::SlotAddr(id, AbiType::ptr(ty)))
    }

    fn introduce(&mut self, name: String, addr: AbiExpr) {
        self.scopes.last_mut().unwrap().insert(name, addr);
    }

    fn lookup_local(&self, name: &str) -> Option<AbiExpr> {
        for scope in self.scopes.iter().rev() {
            if let Some(a) = scope.get(name) {
                return Some(a.clone());
            }
        }
        None
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    fn emit(&mut self, e: AbiExpr, loc: &Loc) {
        if self.current_label.is_none() {
            self.current_label = Some(self.fresh_label("dead"));
        }
        self.pending.push((e, loc.clone()));
    }

    fn end_block(&mut self, term: RawTerm, loc: &Loc) {
        if let Some(lbl) = self.current_label.take() {
            let stmts = std::mem::take(&mut self.pending);
            self.blocks.insert(
                lbl.clone(),
                RawBlock {
                    stmts,
                    term,
                    term_loc: loc.clone(),
                },
            );
            self.order.push(lbl);
        } else {
            self.pending.clear();
        }
    }

    fn start_block(&mut self, label: String, loc: &Loc) -> Result<(), String> {
        self.end_block(RawTerm::Jump(label.clone()), loc);
        if self.blocks.contains_key(&label) {
            return Err(format!(
                "{}: duplicate definition of label {}",
                self.fn_loc, label
            ));
        }
        self.current_label = Some(label);
        Ok(())
    }

    fn test_branch(&mut self, c: &SExpr, yes: String, no: String) -> Result<(), String> {
        match &c.kind {
            SExprKind::Bool(true) => {
                self.end_block(RawTerm::Jump(yes), &c.loc);
                Ok(())
            }
            SExprKind::Bool(false) => {
                self.end_block(RawTerm::Jump(no), &c.loc);
                Ok(())
            }
            _ => {
                let cv = self.expr(c)?;
                let cond = self.truth(cv, &c.loc)?;
                self.end_block(
                    RawTerm::Branch {
                        cond,
                        then_lbl: yes,
                        else_lbl: no,
                    },
                    &c.loc,
                );
                Ok(())
            }
        }
    }

    fn common_type(&self, a: &AbiType, b: &AbiType, loc: &Loc) -> Result<AbiType, String> {
        let x = a.promote();
        let y = b.promote();
        if x == y {
            return Ok(x);
        }
        if x.is_address() && (y.is_address() || y.is_int()) {
            return Ok(x);
        }
        if y.is_address() && x.is_int() {
            return Ok(y);
        }
        let rank = [
            AbiType::F64,
            AbiType::U64,
            AbiType::I64,
            AbiType::U32,
            AbiType::I32,
        ];
        if rank.contains(&x) && rank.contains(&y) {
            for t in &rank {
                if *t == x || *t == y {
                    return Ok(t.clone());
                }
            }
        }
        Err(format!("{}: incompatible types {} and {}", loc, a, b))
    }

    fn truth(&self, v: AbiExpr, loc: &Loc) -> Result<AbiExpr, String> {
        let t = v.ty();
        match t {
            AbiType::Bool => Ok(v),
            _ if t.is_address() => Ok(AbiExpr::UnOp {
                op: UnOp::Not,
                arg: Box::new(AbiExpr::UnOp {
                    op: UnOp::PtrNull,
                    arg: Box::new(v),
                    ty: AbiType::Bool,
                }),
                ty: AbiType::Bool,
            }),
            _ if t.is_int() => Ok(AbiExpr::BinOp {
                op: BinOp::Ne,
                lhs: Box::new(v),
                rhs: Box::new(typed_int_lit(0, t)),
                ty: AbiType::Bool,
            }),
            AbiType::F64 => Ok(AbiExpr::BinOp {
                op: BinOp::FNe,
                lhs: Box::new(v),
                rhs: Box::new(AbiExpr::FloatLit(0.0)),
                ty: AbiType::Bool,
            }),
            _ => Err(format!("{}: expected a scalar condition, got {}", loc, t)),
        }
    }

    fn cast(&self, target: &AbiType, v: AbiExpr, explicit: bool, loc: &Loc) -> Result<AbiExpr, String> {
        let s = v.ty();
        if s == *target {
            return Ok(v);
        }
        if *target == AbiType::Bool {
            return self.truth(v, loc);
        }
        if target.is_int() {
            if let AbiExpr::IntLit(n, _) = v {
                return Ok(typed_int_lit(n, target.clone()));
            }
        }
        if target.is_int() && s.is_int() {
            let op = if s.int_width() > target.int_width() {
                UnOp::Trunc
            } else if s.is_signed() {
                UnOp::Sext
            } else {
                UnOp::Zext
            };
            return Ok(AbiExpr::UnOp {
                op,
                arg: Box::new(v),
                ty: target.clone(),
            });
        }
        if target.is_int() && s == AbiType::Bool {
            return Ok(AbiExpr::UnOp {
                op: UnOp::Zext,
                arg: Box::new(v),
                ty: target.clone(),
            });
        }
        if target.is_int() && s == AbiType::F64 {
            let wide_ty = if target.is_signed() {
                AbiType::I64
            } else {
                AbiType::U64
            };
            let op = if target.is_signed() {
                UnOp::F64ToI64
            } else {
                UnOp::F64ToU64
            };
            let wide = AbiExpr::UnOp {
                op,
                arg: Box::new(v),
                ty: wide_ty,
            };
            return self.cast(target, wide, explicit, loc);
        }
        if *target == AbiType::F64 && (s.is_int() || s == AbiType::Bool) {
            if s == AbiType::U64 {
                return Ok(AbiExpr::UnOp {
                    op: UnOp::U64ToF64,
                    arg: Box::new(v),
                    ty: AbiType::F64,
                });
            }
            let as_i64 = self.cast(&AbiType::I64, v, false, loc)?;
            return Ok(AbiExpr::UnOp {
                op: UnOp::I64ToF64,
                arg: Box::new(as_i64),
                ty: AbiType::F64,
            });
        }
        if target.is_address() && s.is_address() {
            let ptr_u8 = AbiType::ptr(AbiType::U8);
            let same_rep = matches!(
                (target, &s),
                (AbiType::Callback { .. }, AbiType::Callback { .. })
            ) || (matches!(target, AbiType::Callback { .. }) && s == ptr_u8)
                || (matches!(s, AbiType::Callback { .. }) && *target == ptr_u8);
            if explicit || *target == ptr_u8 || s == ptr_u8 || same_rep {
                return Ok(AbiExpr::UnOp {
                    op: UnOp::PtrCast,
                    arg: Box::new(v),
                    ty: target.clone(),
                });
            }
        }
        if target.is_address() {
            if let AbiExpr::IntLit(0, _) = v {
                return Ok(AbiExpr::NullPtr(target.clone()));
            }
        }
        if explicit && target.is_address() && s.is_int() {
            let u = self.cast(&AbiType::U64, v, false, loc)?;
            return Ok(AbiExpr::UnOp {
                op: UnOp::IntToPtr,
                arg: Box::new(u),
                ty: target.clone(),
            });
        }
        if explicit && target.is_int() && s.is_address() {
            let p2i = AbiExpr::UnOp {
                op: UnOp::PtrToInt,
                arg: Box::new(v),
                ty: AbiType::U64,
            };
            return self.cast(target, p2i, false, loc);
        }
        Err(format!("{}: cannot convert {} to {}", loc, s, target))
    }

    fn read_at(&self, addr: AbiExpr, loc: &Loc) -> Result<AbiExpr, String> {
        let pty = addr.ty();
        match pty {
            AbiType::Ptr(inner) => match *inner {
                AbiType::Array(elem, _) => self.cast(&AbiType::ptr(*elem), addr, true, loc),
                other => Ok(AbiExpr::PtrRead {
                    addr: Box::new(addr),
                    ty: other,
                }),
            },
            other => Err(format!("{}: dereferencing {}", loc, other)),
        }
    }

    fn write_at(&self, addr: AbiExpr, val: AbiExpr, loc: &Loc) -> Result<AbiExpr, String> {
        match addr.ty() {
            AbiType::Ptr(elem) => {
                let cv = self.cast(&elem, val, false, loc)?;
                Ok(AbiExpr::PtrWrite {
                    addr: Box::new(addr),
                    val: Box::new(cv),
                    elem_ty: *elem,
                })
            }
            other => Err(format!("{}: cannot write through {}", loc, other)),
        }
    }

    fn offset(&self, ptr_expr: AbiExpr, idx: AbiExpr, loc: &Loc) -> Result<AbiExpr, String> {
        let pty = ptr_expr.ty();
        let elem = pty
            .ptr_elem()
            .ok_or_else(|| format!("{}: expected pointer for offset, got {}", loc, pty))?
            .clone();
        let idx64 = self.cast(&AbiType::U64, idx, false, loc)?;
        Ok(AbiExpr::PtrAdd {
            base: Box::new(ptr_expr),
            index: Box::new(idx64),
            elem_ty: elem,
            ty: pty,
        })
    }

    fn rvalue(&self, r: Resolved, loc: &Loc) -> Result<AbiExpr, String> {
        match r {
            Resolved::RValue(e) => Ok(e),
            Resolved::LValue(addr) => self.read_at(addr, loc),
        }
    }

    fn place(&mut self, x: &SExpr) -> Result<AbiExpr, String> {
        match self.resolve(x)? {
            Resolved::LValue(p) => Ok(p),
            Resolved::RValue(_) => Err(format!(
                "{}: not an addressable expression: {}",
                x.loc,
                x.short_desc()
            )),
        }
    }

    fn expr(&mut self, x: &SExpr) -> Result<AbiExpr, String> {
        let r = self.resolve(x)?;
        self.rvalue(r, &x.loc)
    }

    fn field(&self, obj: Resolved, key: &str, loc: &Loc) -> Result<Resolved, String> {
        let (lval_addr, obj_ty) = match &obj {
            Resolved::LValue(p) => (Some(p.clone()), p.ty().ptr_elem().unwrap().clone()),
            Resolved::RValue(e) => (None, e.ty()),
        };
        let is_ptr = obj_ty.is_ptr();
        let rec_ty = match &obj_ty {
            AbiType::Ptr(inner) => inner.as_ref(),
            other => other,
        };
        let rec_name = match rec_ty {
            AbiType::Struct(s) => s.as_str(),
            other => return Err(format!("{}: {} has no field {}", loc, other, key)),
        };
        let layout = self
            .ctx
            .structs
            .get(rec_name)
            .ok_or_else(|| format!("{}: {} has no field {}", loc, rec_name, key))?;
        let fld = layout
            .field(key)
            .ok_or_else(|| format!("{}: {} has no field {}", loc, rec_name, key))?;
        let fty = fld.ty.clone();
        if is_ptr {
            let base = self.rvalue(obj, loc)?;
            Ok(Resolved::LValue(AbiExpr::FieldAddr {
                base: Box::new(base),
                struct_name: rec_name.to_string(),
                field_name: key.to_string(),
                ty: AbiType::ptr(fty),
            }))
        } else if let Some(p) = lval_addr {
            Ok(Resolved::LValue(AbiExpr::FieldAddr {
                base: Box::new(p),
                struct_name: rec_name.to_string(),
                field_name: key.to_string(),
                ty: AbiType::ptr(fty),
            }))
        } else {
            let target = self.rvalue(obj, loc)?;
            Ok(Resolved::RValue(AbiExpr::RValueField {
                target: Box::new(target),
                struct_name: rec_name.to_string(),
                field_name: key.to_string(),
                ty: fty,
            }))
        }
    }

    fn index(&self, base: Resolved, idx: AbiExpr, loc: &Loc) -> Result<AbiExpr, String> {
        if let Resolved::LValue(ref p) = base {
            if let Some(AbiType::Array(elem, len)) = p.ty().ptr_elem() {
                if let AbiExpr::IntLit(n, _) = idx {
                    if n < 0 || (n as usize) >= *len {
                        return Err(format!(
                            "{}: index {} outside fixed array of length {}",
                            loc, n, len
                        ));
                    }
                }
                let idx64 = self.cast(&AbiType::U64, idx, false, loc)?;
                return Ok(AbiExpr::ArrayIndex {
                    base: Box::new(p.clone()),
                    index: Box::new(idx64),
                    len: *len,
                    elem_ty: (**elem).clone(),
                    ty: AbiType::ptr((**elem).clone()),
                });
            }
        }
        let b = self.rvalue(base, loc)?;
        if !b.ty().is_ptr() {
            return Err(format!("{}: indexing {}", loc, b.ty()));
        }
        self.offset(b, idx, loc)
    }

    fn binary(&self, op: &str, a: AbiExpr, b: AbiExpr, loc: &Loc) -> Result<AbiExpr, String> {
        let ta = a.ty();
        let tb = b.ty();
        let is_cmp = matches!(op, "=" | "!=" | "<" | ">" | "<=" | ">=");
        if op == "-" && ta.is_ptr() && ta == tb {
            let elem = ta.ptr_elem().unwrap().clone();
            let diff = AbiExpr::BinOp {
                op: BinOp::Sub,
                lhs: Box::new(self.cast(&AbiType::I64, a, true, loc)?),
                rhs: Box::new(self.cast(&AbiType::I64, b, true, loc)?),
                ty: AbiType::I64,
            };
            if matches!(elem, AbiType::I8 | AbiType::U8) {
                return Ok(diff);
            }
            let sz = self.cast(&AbiType::I64, AbiExpr::SizeOf(elem), false, loc)?;
            return Ok(AbiExpr::BinOp {
                op: BinOp::Div,
                lhs: Box::new(diff),
                rhs: Box::new(sz),
                ty: AbiType::I64,
            });
        }
        if op == "+" && tb.is_ptr() && ta.is_int() {
            return self.offset(b, a, loc);
        }
        if matches!(op, "+" | "-") && ta.is_ptr() && tb.is_int() {
            let off = if op == "+" {
                b
            } else {
                AbiExpr::UnOp {
                    op: UnOp::Neg,
                    arg: Box::new(self.cast(&AbiType::U64, b, false, loc)?),
                    ty: AbiType::U64,
                }
            };
            return self.offset(a, off, loc);
        }
        if is_cmp && (ta.is_address() || tb.is_address()) {
            let lhs = self.cast(&AbiType::U64, a, true, loc)?;
            let rhs = self.cast(&AbiType::U64, b, true, loc)?;
            let bop = match op {
                "=" => BinOp::Eq,
                "!=" => BinOp::Ne,
                "<" => BinOp::Lt,
                "<=" => BinOp::Le,
                ">" => BinOp::Gt,
                ">=" => BinOp::Ge,
                _ => unreachable!(),
            };
            return Ok(AbiExpr::BinOp {
                op: bop,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                ty: AbiType::Bool,
            });
        }
        if matches!(op, "shl" | "shr") {
            let t = ta.promote();
            if !t.is_int() || !tb.promote().is_int() {
                return Err(format!("{}: invalid shift types", loc));
            }
            let mask = (t.int_width() - 1) as i128;
            let rhs = self.cast(&t, b, false, loc)?;
            let amt = match rhs {
                AbiExpr::IntLit(n, _) => typed_int_lit(n & mask, t.clone()),
                other => AbiExpr::BinOp {
                    op: BinOp::BitAnd,
                    lhs: Box::new(other),
                    rhs: Box::new(typed_int_lit(mask, t.clone())),
                    ty: t.clone(),
                },
            };
            let lhs = self.cast(&t, a, false, loc)?;
            return Ok(AbiExpr::BinOp {
                op: if op == "shl" { BinOp::Shl } else { BinOp::Shr },
                lhs: Box::new(lhs),
                rhs: Box::new(amt),
                ty: t,
            });
        }

        let t = self.common_type(&ta, &tb, loc)?;
        let x = self.cast(&t, a, false, loc)?;
        let y = self.cast(&t, b, false, loc)?;
        if t == AbiType::F64 && (is_cmp || matches!(op, "+" | "-" | "*" | "/")) {
            let bop = match op {
                "+" => BinOp::FAdd,
                "-" => BinOp::FSub,
                "*" => BinOp::FMul,
                "/" => BinOp::FDiv,
                "=" => BinOp::FEq,
                "!=" => BinOp::FNe,
                "<" => BinOp::FLt,
                "<=" => BinOp::FLe,
                ">" => BinOp::FGt,
                ">=" => BinOp::FGe,
                _ => unreachable!(),
            };
            return Ok(AbiExpr::BinOp {
                op: bop,
                lhs: Box::new(x),
                rhs: Box::new(y),
                ty: if is_cmp { AbiType::Bool } else { AbiType::F64 },
            });
        }
        if !t.is_int() {
            return Err(format!(
                "{}: invalid operation {} on {} and {}",
                loc, op, ta, tb
            ));
        }
        let bop = match op {
            "+" => BinOp::Add,
            "-" => BinOp::Sub,
            "*" => BinOp::Mul,
            "/" => BinOp::Div,
            "rem" => BinOp::Rem,
            "bitand" => BinOp::BitAnd,
            "bitor" => BinOp::BitOr,
            "bitxor" => BinOp::BitXor,
            "=" => BinOp::Eq,
            "!=" => BinOp::Ne,
            "<" => BinOp::Lt,
            "<=" => BinOp::Le,
            ">" => BinOp::Gt,
            ">=" => BinOp::Ge,
            _ => return Err(format!("{}: invalid binary op {}", loc, op)),
        };
        Ok(AbiExpr::BinOp {
            op: bop,
            lhs: Box::new(x),
            rhs: Box::new(y),
            ty: if is_cmp { AbiType::Bool } else { t },
        })
    }

    fn bind(&mut self, v: AbiExpr, k: impl FnOnce(&mut Self, AbiExpr) -> Result<AbiExpr, String>) -> Result<AbiExpr, String> {
        let id = self.fresh_local();
        let ty = v.ty();
        let body = k(self, AbiExpr::Local(id, ty.clone()))?;
        let result_ty = body.ty();
        Ok(AbiExpr::Let {
            id,
            ty,
            rhs: Box::new(v),
            body: Box::new(body),
            result_ty,
        })
    }

    fn initialize(&mut self, addr: AbiExpr, ty: &AbiType, x: &SExpr) -> Result<AbiExpr, String> {
        if let Some(xs) = x.as_list() {
            if xs.first().and_then(|e| e.as_sym()) == Some("init") {
                let args = &xs[1..];
                let is_zero_init = args.len() == 1 && args[0].as_int() == Some(0);
                let mut steps = vec![AbiExpr::MemClear {
                    addr: Box::new(addr.clone()),
                    elem_ty: ty.clone(),
                }];
                if !is_zero_init {
                    match ty {
                        AbiType::Array(elem, _) => {
                            for (i, a) in args.iter().enumerate() {
                                let target = self.index(
                                    Resolved::LValue(addr.clone()),
                                    default_int_lit(i as i128),
                                    &a.loc,
                                )?;
                                steps.push(self.initialize(target, elem, a)?);
                            }
                        }
                        AbiType::Struct(sname) => {
                            let layout = self
                                .ctx
                                .structs
                                .get(sname)
                                .ok_or_else(|| format!("{}: unknown struct {}", x.loc, sname))?;
                            for (i, a) in args.iter().enumerate() {
                                let (fname, rhs) = if let Some(al) = a.as_list() {
                                    if al.len() == 3 && al[0].as_sym() == Some("with") {
                                        let k = al[1].as_sym().ok_or_else(|| {
                                            format!("{}: with expects field name", al[1].loc)
                                        })?;
                                        (k.to_string(), &al[2])
                                    } else {
                                        if i >= layout.fields.len() {
                                            return Err(format!(
                                                "{}: too many initializers for {}",
                                                a.loc, ty
                                            ));
                                        }
                                        (layout.fields[i].name.clone(), a)
                                    }
                                } else {
                                    if i >= layout.fields.len() {
                                        return Err(format!(
                                            "{}: too many initializers for {}",
                                            a.loc, ty
                                        ));
                                    }
                                    (layout.fields[i].name.clone(), a)
                                };
                                let fld_res =
                                    self.field(Resolved::LValue(addr.clone()), &fname, &a.loc)?;
                                let Resolved::LValue(target) = fld_res else {
                                    unreachable!();
                                };
                                let fty = target.ty().ptr_elem().unwrap().clone();
                                steps.push(self.initialize(target, &fty, rhs)?);
                            }
                        }
                        _ => {
                            return Err(format!(
                                "{}: invalid aggregate initializer for {}",
                                x.loc, ty
                            ))
                        }
                    }
                }
                return Ok(AbiExpr::Seq(steps, AbiType::Unit));
            }
        }
        if ty.is_array() {
            if let Some(_) = x.as_str() {
                let datum = self.ctx.eval_static_datum(ty, x)?;
                return Ok(AbiExpr::MemCopy {
                    dst: Box::new(addr),
                    src: Box::new(AbiExpr::LocalStatic {
                        static_id: None,
                        ty: ty.clone(),
                        datum,
                    }),
                    elem_ty: ty.clone(),
                });
            }
        }
        let val = self.expr(x)?;
        self.write_at(addr, val, &x.loc)
    }

    fn update_op(&mut self, op: &str, lhs: &SExpr, rhs_expr: Option<&SExpr>, loc: &Loc) -> Result<AbiExpr, String> {
        let p = self.place(lhs)?;
        let elem_ty = p.ty().ptr_elem().unwrap().clone();
        let rhs = match rhs_expr {
            Some(r) => self.expr(r)?,
            None => default_int_lit(1),
        };
        let op_owned = op.to_string();
        let loc_owned = loc.clone();
        self.bind(p, move |fb, addr| {
            if op_owned == "set!" {
                let cast_val = fb.cast(&elem_ty, rhs, false, &loc_owned)?;
                fb.bind(cast_val, |fb2, new_v| {
                    let wr = fb2.write_at(addr, new_v.clone(), &loc_owned)?;
                    let rty = new_v.ty();
                    Ok(AbiExpr::Seq(vec![wr, new_v], rty))
                })
            } else {
                let bin = match op_owned.as_str() {
                    "inc!" | "post-inc!" | "add!" => "+",
                    "dec!" | "post-dec!" | "sub!" => "-",
                    "mul!" => "*",
                    "div!" => "/",
                    "rem!" => "rem",
                    "bitand!" => "bitand",
                    "bitor!" => "bitor",
                    "bitxor!" => "bitxor",
                    "shl!" => "shl",
                    "shr!" => "shr",
                    _ => unreachable!(),
                };
                let is_post = matches!(op_owned.as_str(), "post-inc!" | "post-dec!");
                let old_read = fb.read_at(addr.clone(), &loc_owned)?;
                fb.bind(old_read, |fb2, old_v| {
                    let computed = fb2.binary(bin, old_v.clone(), rhs, &loc_owned)?;
                    let cast_val = fb2.cast(&elem_ty, computed, false, &loc_owned)?;
                    fb2.bind(cast_val, |fb3, new_v| {
                        let wr = fb3.write_at(addr, new_v.clone(), &loc_owned)?;
                        let ret_v = if is_post { old_v } else { new_v };
                        let rty = ret_v.ty();
                        Ok(AbiExpr::Seq(vec![wr, ret_v], rty))
                    })
                })
            }
        })
    }

    fn atomic_op(
        &mut self,
        op_name: &str,
        addr_expr: &SExpr,
        order_expr: &SExpr,
        val_expr: Option<&SExpr>,
        loc: &Loc,
    ) -> Result<AbiExpr, String> {
        let p = self.expr(addr_expr)?;
        let elem = p.ty().ptr_elem().cloned();
        let order_sym = order_expr.as_sym().unwrap_or("");
        let is_load = op_name == "atomic-load";
        let is_store = op_name == "atomic-store!";
        let elem_ok = matches!(
            elem,
            Some(AbiType::U32 | AbiType::I32 | AbiType::U64 | AbiType::I64 | AbiType::Bool)
        ) && (is_load || is_store || elem != Some(AbiType::Bool));
        let order = match (is_load, is_store, order_sym) {
            (true, _, "relaxed") => Some(AtomicOrdering::Relaxed),
            (true, _, "acquire") => Some(AtomicOrdering::Acquire),
            (true, _, "seq-cst") => Some(AtomicOrdering::SeqCst),
            (_, true, "relaxed") => Some(AtomicOrdering::Relaxed),
            (_, true, "release") => Some(AtomicOrdering::Release),
            (_, true, "seq-cst") => Some(AtomicOrdering::SeqCst),
            (false, false, "relaxed") => Some(AtomicOrdering::Relaxed),
            (false, false, "acquire") => Some(AtomicOrdering::Acquire),
            (false, false, "release") => Some(AtomicOrdering::Release),
            (false, false, "acq-rel") => Some(AtomicOrdering::AcqRel),
            (false, false, "seq-cst") => Some(AtomicOrdering::SeqCst),
            _ => None,
        };
        let (Some(t), Some(ord)) = (elem.as_ref().filter(|_| elem_ok).cloned(), order) else {
            return Err(format!(
                "{}: invalid {} of {:?} with order {}",
                loc, op_name, elem, order_sym
            ));
        };
        let wire = if t == AbiType::Bool {
            AbiType::U8
        } else {
            t.clone()
        };
        let ptr_val = self.cast(&AbiType::ptr(wire.clone()), p, true, loc)?;
        let val = if let Some(ve) = val_expr {
            let v = self.expr(ve)?;
            let vt = self.cast(&t, v, false, loc)?;
            Some(Box::new(self.cast(&wire, vt, false, loc)?))
        } else {
            None
        };
        let aop = match op_name {
            "atomic-load" => AtomicOp::Load,
            "atomic-store!" => AtomicOp::Store,
            "atomic-fetch-add!" => AtomicOp::FetchAdd,
            "atomic-fetch-sub!" => AtomicOp::FetchSub,
            _ => unreachable!(),
        };
        let res_ty = if is_store {
            AbiType::Unit
        } else {
            wire.clone()
        };
        let raw = AbiExpr::Atomic {
            op: aop,
            addr: Box::new(ptr_val),
            val,
            order: ord,
            wire_ty: wire,
            ty: res_ty,
        };
        if is_store {
            Ok(raw)
        } else {
            self.cast(&t, raw, false, loc)
        }
    }

    fn resolve_ident(&mut self, id: &str, loc: &Loc) -> Result<Resolved, String> {
        if let Some(slot_addr) = self.lookup_local(id) {
            return Ok(Resolved::LValue(slot_addr));
        }
        if let Some(g) = self.ctx.globals.get(id) {
            return Ok(Resolved::LValue(AbiExpr::GlobalAddr(
                g.name.clone(),
                AbiType::ptr(g.ty.clone()),
            )));
        }
        if let Some(c_expr) = self.ctx.constants.get(id) {
            let val = self.expr(c_expr)?;
            return Ok(Resolved::RValue(val));
        }
        if let Some(sig) = self.ctx.sigs.get(id) {
            let Some(csym) = &sig.c_symbol else {
                return Err(format!(
                    "{}: declare {} as a callback before taking its address",
                    loc, id
                ));
            };
            if sig.variadic {
                return Err(format!(
                    "{}: declare {} as a callback before taking its address",
                    loc, id
                ));
            }
            return Ok(Resolved::RValue(AbiExpr::FnPtr {
                c_symbol: csym.clone(),
                ty: AbiType::Callback {
                    params: sig.params.clone(),
                    ret: Box::new(sig.ret.clone()),
                },
            }));
        }
        Err(format!("{}: unknown identifier {} in {}", loc, id, self.fn_name))
    }

    fn call_sig(&self, sig: &FnSig, args: Vec<AbiExpr>, loc: &Loc) -> Result<AbiExpr, String> {
        if args.len() < sig.params.len() || (!sig.variadic && args.len() != sig.params.len()) {
            return Err(format!(
                "{}: {} expects {} arguments, got {}",
                loc,
                sig.name,
                sig.params.len(),
                args.len()
            ));
        }
        let mut iter = args.into_iter();
        let mut fixed = Vec::with_capacity(sig.params.len());
        for pt in &sig.params {
            let a = iter.next().unwrap();
            fixed.push(self.cast(pt, a, false, loc)?);
        }
        if sig.variadic {
            let fixed_count = fixed.len();
            let mut arg_types: Vec<AbiType> = sig.params.clone();
            for a in iter {
                let t = a.ty().promote();
                if !(t.is_address() || t.is_int() || t == AbiType::F64) {
                    return Err(format!("{}: invalid variadic argument of type {}", loc, t));
                }
                let ca = self.cast(&t, a, false, loc)?;
                arg_types.push(t);
                fixed.push(ca);
            }
            Ok(AbiExpr::VariadicCall {
                c_name: sig.c_symbol.clone().unwrap_or_else(|| sig.name.clone()),
                fixed_count,
                arg_types,
                args: fixed,
                ty: sig.ret.clone(),
            })
        } else {
            Ok(AbiExpr::Call {
                target: sig.name.clone(),
                args: fixed,
                ty: sig.ret.clone(),
            })
        }
    }

    fn invoke_cb(&self, callee: AbiExpr, args: Vec<AbiExpr>, loc: &Loc) -> Result<AbiExpr, String> {
        match callee.ty() {
            AbiType::Callback { params, ret } => {
                if params.len() != args.len() {
                    return Err(format!(
                        "{}: callback expects {} arguments",
                        loc,
                        params.len()
                    ));
                }
                let mut cast_args = Vec::with_capacity(args.len());
                for (pt, a) in params.iter().zip(args.into_iter()) {
                    cast_args.push(self.cast(pt, a, false, loc)?);
                }
                Ok(AbiExpr::Invoke {
                    callee: Box::new(callee),
                    arg_types: params,
                    args: cast_args,
                    ty: *ret,
                })
            }
            other => Err(format!("{}: expected callback, got {}", loc, other)),
        }
    }

    fn resolve(&mut self, x: &SExpr) -> Result<Resolved, String> {
        let loc = &x.loc;
        match &x.kind {
            SExprKind::Bool(b) => Ok(Resolved::RValue(AbiExpr::BoolLit(*b))),
            SExprKind::Char(c) => Ok(Resolved::RValue(default_int_lit(*c as u32 as i128))),
            SExprKind::Int(n) => Ok(Resolved::RValue(default_int_lit(*n))),
            SExprKind::Float(f) => Ok(Resolved::RValue(AbiExpr::FloatLit(*f))),
            SExprKind::Str(s) => {
                let mut bs = s.as_bytes().to_vec();
                bs.push(0);
                let arr_ty = AbiType::Array(Box::new(AbiType::U8), bs.len());
                let static_ptr = AbiExpr::LocalStatic {
                    static_id: None,
                    ty: arr_ty,
                    datum: StaticDatum::ByteArray(bs),
                };
                Ok(Resolved::RValue(self.read_at(static_ptr, loc)?))
            }
            SExprKind::Symbol(sym) => {
                if sym == "null" {
                    return Ok(Resolved::RValue(AbiExpr::NullPtr(AbiType::ptr(
                        AbiType::U8,
                    ))));
                }
                let mut parts = sym.split('.');
                let first = parts.next().unwrap();
                let mut cur = self.resolve_ident(first, loc)?;
                for key in parts {
                    cur = self.field(cur, key, loc)?;
                }
                Ok(cur)
            }
            SExprKind::List(xs) => {
                if xs.is_empty() {
                    return Err(format!("{}: unsupported empty expression ()", loc));
                }
                let head = xs[0].as_sym().ok_or_else(|| {
                    format!("{}: unsupported expression {}", loc, x.short_desc())
                })?;
                match head {
                    "void" if xs.len() == 1 => Ok(Resolved::RValue(AbiExpr::Unit)),
                    "field" if xs.len() == 3 => {
                        let key = xs[2]
                            .as_sym()
                            .ok_or_else(|| format!("{}: field expects identifier", xs[2].loc))?;
                        let obj = self.resolve(&xs[1])?;
                        self.field(obj, key, loc)
                    }
                    "addr" if xs.len() == 2 => Ok(Resolved::RValue(self.place(&xs[1])?)),
                    "deref" if xs.len() == 2 => {
                        let p = self.expr(&xs[1])?;
                        if !p.ty().is_ptr() {
                            return Err(format!("{}: dereferencing {}", loc, p.ty()));
                        }
                        Ok(Resolved::LValue(p))
                    }
                    "at" if xs.len() == 3 => {
                        let base = self.resolve(&xs[1])?;
                        let i = self.expr(&xs[2])?;
                        Ok(Resolved::LValue(self.index(base, i, loc)?))
                    }
                    "sizeof" if xs.len() == 2 => {
                        let t = self.ctx.parse_type(&xs[1])?;
                        Ok(Resolved::RValue(AbiExpr::SizeOf(t)))
                    }
                    "size-of" if xs.len() == 2 => {
                        if let Some(s) = xs[1].as_str() {
                            return Ok(Resolved::RValue(typed_int_lit(
                                (s.len() + 1) as i128,
                                AbiType::U64,
                            )));
                        }
                        let v = self.resolve(&xs[1])?;
                        let t = match v {
                            Resolved::LValue(p) => p.ty().ptr_elem().unwrap().clone(),
                            Resolved::RValue(e) => e.ty(),
                        };
                        Ok(Resolved::RValue(AbiExpr::SizeOf(t)))
                    }
                    "cast" if xs.len() == 3 => {
                        let t = self.ctx.parse_type(&xs[1])?;
                        let a = self.expr(&xs[2])?;
                        Ok(Resolved::RValue(self.cast(&t, a, true, loc)?))
                    }
                    "u8" | "i8" | "u16" | "i16" | "u32" | "i32" | "u64" | "i64" if xs.len() == 2 => {
                        let t = AbiType::from_prim_name(head).unwrap();
                        let a = self.expr(&xs[1])?;
                        Ok(Resolved::RValue(self.cast(&t, a, true, loc)?))
                    }
                    "make" if xs.len() >= 2 => {
                        let t = self.ctx.parse_type(&xs[1])?;
                        let p = self.alloc_slot(t.clone(), "make", loc)?;
                        let mut init_list = vec![SExpr {
                            kind: SExprKind::Symbol("init".to_string()),
                            loc: loc.clone(),
                        }];
                        init_list.extend_from_slice(&xs[2..]);
                        let init_sexpr = SExpr {
                            kind: SExprKind::List(init_list),
                            loc: loc.clone(),
                        };
                        let init_expr = self.initialize(p.clone(), &t, &init_sexpr)?;
                        let read = self.read_at(p, loc)?;
                        let rty = read.ty();
                        Ok(Resolved::RValue(AbiExpr::Seq(vec![init_expr, read], rty)))
                    }
                    "begin" => {
                        if xs.len() == 1 {
                            Ok(Resolved::RValue(AbiExpr::Unit))
                        } else {
                            let mut es = Vec::with_capacity(xs.len() - 1);
                            for e in &xs[1..] {
                                es.push(self.expr(e)?);
                            }
                            let ty = es.last().unwrap().ty();
                            Ok(Resolved::RValue(AbiExpr::Seq(es, ty)))
                        }
                    }
                    "if" if xs.len() == 4 => {
                        let c = self.expr(&xs[1])?;
                        let test = self.truth(c, &xs[1].loc)?;
                        let y = self.expr(&xs[2])?;
                        let z = self.expr(&xs[3])?;
                        let t = self.common_type(&y.ty(), &z.ty(), loc)?;
                        let cy = self.cast(&t, y, false, &xs[2].loc)?;
                        let cz = self.cast(&t, z, false, &xs[3].loc)?;
                        Ok(Resolved::RValue(AbiExpr::If {
                            cond: Box::new(test),
                            then_br: Box::new(cy),
                            else_br: Box::new(cz),
                            ty: t,
                        }))
                    }
                    "and" | "or" if xs.len() >= 3 => {
                        let mut parts = Vec::with_capacity(xs.len() - 1);
                        for a in &xs[1..] {
                            let e = self.expr(a)?;
                            parts.push(self.truth(e, &a.loc)?);
                        }
                        Ok(Resolved::RValue(if head == "and" {
                            AbiExpr::ShortAnd(parts)
                        } else {
                            AbiExpr::ShortOr(parts)
                        }))
                    }
                    "likely" | "unlikely" if xs.len() == 2 => {
                        let e = self.expr(&xs[1])?;
                        let b = self.truth(e, &xs[1].loc)?;
                        Ok(Resolved::RValue(AbiExpr::UnOp {
                            op: if head == "likely" {
                                UnOp::Likely
                            } else {
                                UnOp::Unlikely
                            },
                            arg: Box::new(b),
                            ty: AbiType::Bool,
                        }))
                    }
                    "not" if xs.len() == 2 => {
                        let e = self.expr(&xs[1])?;
                        let b = self.truth(e, &xs[1].loc)?;
                        Ok(Resolved::RValue(AbiExpr::UnOp {
                            op: UnOp::Not,
                            arg: Box::new(b),
                            ty: AbiType::Bool,
                        }))
                    }
                    "+" | "-" | "bitnot" if xs.len() == 2 => {
                        let v = self.expr(&xs[1])?;
                        let vty = v.ty();
                        let t = vty.promote();
                        let res = match head {
                            "+" => {
                                if !(t.is_int() || t == AbiType::F64) {
                                    return Err(format!("{}: invalid unary + on {}", loc, vty));
                                }
                                self.cast(&t, v, false, loc)?
                            }
                            "-" => {
                                if t == AbiType::F64 {
                                    AbiExpr::UnOp {
                                        op: UnOp::FNeg,
                                        arg: Box::new(v),
                                        ty: AbiType::F64,
                                    }
                                } else if t.is_int() {
                                    let cv = self.cast(&t, v, false, loc)?;
                                    AbiExpr::UnOp {
                                        op: UnOp::Neg,
                                        arg: Box::new(cv),
                                        ty: t,
                                    }
                                } else {
                                    return Err(format!("{}: invalid unary - on {}", loc, vty));
                                }
                            }
                            _ => {
                                if !t.is_int() {
                                    return Err(format!("{}: invalid unary bitnot on {}", loc, vty));
                                }
                                let cv = self.cast(&t, v, false, loc)?;
                                AbiExpr::UnOp {
                                    op: UnOp::BitNot,
                                    arg: Box::new(cv),
                                    ty: t,
                                }
                            }
                        };
                        Ok(Resolved::RValue(res))
                    }
                    "+" | "-" | "*" | "/" | "rem" | "=" | "!=" | "<" | "<=" | ">" | ">="
                    | "shl" | "shr" | "bitand" | "bitor" | "bitxor"
                        if xs.len() == 3 =>
                    {
                        let a = self.expr(&xs[1])?;
                        let b = self.expr(&xs[2])?;
                        Ok(Resolved::RValue(self.binary(head, a, b, loc)?))
                    }
                    "inc!" | "dec!" | "post-inc!" | "post-dec!" if xs.len() == 2 => {
                        Ok(Resolved::RValue(self.update_op(head, &xs[1], None, loc)?))
                    }
                    "set!" | "add!" | "sub!" | "mul!" | "div!" | "rem!" | "bitand!" | "bitor!"
                    | "bitxor!" | "shl!" | "shr!"
                        if xs.len() == 3 =>
                    {
                        Ok(Resolved::RValue(
                            self.update_op(head, &xs[1], Some(&xs[2]), loc)?,
                        ))
                    }
                    "ctz" | "clz" if xs.len() == 2 => {
                        let a = self.expr(&xs[1])?;
                        let u = self.cast(&AbiType::U64, a, false, loc)?;
                        let r = AbiExpr::UnOp {
                            op: if head == "ctz" { UnOp::Ctz } else { UnOp::Clz },
                            arg: Box::new(u),
                            ty: AbiType::U64,
                        };
                        Ok(Resolved::RValue(self.cast(&AbiType::I32, r, false, loc)?))
                    }
                    "f-nan?" if xs.len() == 2 => {
                        let a = self.expr(&xs[1])?;
                        let f = self.cast(&AbiType::F64, a, false, loc)?;
                        Ok(Resolved::RValue(AbiExpr::UnOp {
                            op: UnOp::FNan,
                            arg: Box::new(f),
                            ty: AbiType::Bool,
                        }))
                    }
                    "abs" | "finite?" | "infinite?" if xs.len() == 2 => {
                        let a = self.expr(&xs[1])?;
                        let f = self.cast(&AbiType::F64, a, false, loc)?;
                        let bits = AbiExpr::BinOp {
                            op: BinOp::BitAnd,
                            lhs: Box::new(AbiExpr::UnOp {
                                op: UnOp::F64ToBits,
                                arg: Box::new(f),
                                ty: AbiType::U64,
                            }),
                            rhs: Box::new(typed_int_lit(0x7fff_ffff_ffff_ffffi128, AbiType::U64)),
                            ty: AbiType::U64,
                        };
                        let res = if head == "abs" {
                            AbiExpr::UnOp {
                                op: UnOp::BitsToF64,
                                arg: Box::new(bits),
                                ty: AbiType::F64,
                            }
                        } else {
                            AbiExpr::BinOp {
                                op: if head == "finite?" {
                                    BinOp::Lt
                                } else {
                                    BinOp::Eq
                                },
                                lhs: Box::new(bits),
                                rhs: Box::new(typed_int_lit(
                                    0x7ff0_0000_0000_0000i128,
                                    AbiType::U64,
                                )),
                                ty: AbiType::Bool,
                            }
                        };
                        Ok(Resolved::RValue(res))
                    }
                    "add-overflow!" | "sub-overflow!" | "mul-overflow!" if xs.len() == 4 => {
                        let a = self.expr(&xs[1])?;
                        let b = self.expr(&xs[2])?;
                        let dest = self.expr(&xs[3])?;
                        if dest.ty() != AbiType::ptr(AbiType::I64) {
                            return Err(format!(
                                "{}: expected (Ptr i64) overflow output",
                                xs[3].loc
                            ));
                        }
                        let a64 = self.cast(&AbiType::I64, a, false, loc)?;
                        let b64 = self.cast(&AbiType::I64, b, false, loc)?;
                        let ov = match head {
                            "add-overflow!" => OverflowOp::SAdd,
                            "sub-overflow!" => OverflowOp::SSub,
                            _ => OverflowOp::SMul,
                        };
                        Ok(Resolved::RValue(AbiExpr::Overflow {
                            op: ov,
                            a: Box::new(a64),
                            b: Box::new(b64),
                            out: Box::new(dest),
                        }))
                    }
                    "atomic-init!" if xs.len() == 3 => {
                        let relaxed = SExpr {
                            kind: SExprKind::Symbol("relaxed".to_string()),
                            loc: loc.clone(),
                        };
                        Ok(Resolved::RValue(self.atomic_op(
                            "atomic-store!",
                            &xs[1],
                            &relaxed,
                            Some(&xs[2]),
                            loc,
                        )?))
                    }
                    "atomic-load" if xs.len() == 3 => Ok(Resolved::RValue(
                        self.atomic_op("atomic-load", &xs[1], &xs[2], None, loc)?,
                    )),
                    "atomic-store!" | "atomic-fetch-add!" | "atomic-fetch-sub!"
                        if xs.len() == 4 =>
                    {
                        Ok(Resolved::RValue(self.atomic_op(
                            head,
                            &xs[1],
                            &xs[3],
                            Some(&xs[2]),
                            loc,
                        )?))
                    }
                    "invoke" if xs.len() >= 2 => {
                        let fn_val = self.expr(&xs[1])?;
                        let mut args = Vec::with_capacity(xs.len() - 2);
                        for a in &xs[2..] {
                            args.push(self.expr(a)?);
                        }
                        Ok(Resolved::RValue(self.invoke_cb(fn_val, args, loc)?))
                    }
                    _ => {
                        // Local callback variable or top-level function call
                        if self.lookup_local(head).is_some() {
                            let fn_val = self.expr(&xs[0])?;
                            let mut args = Vec::with_capacity(xs.len() - 1);
                            for a in &xs[1..] {
                                args.push(self.expr(a)?);
                            }
                            return Ok(Resolved::RValue(self.invoke_cb(fn_val, args, loc)?));
                        }
                        if let Some(sig) = self.ctx.sigs.get(head) {
                            let mut args = Vec::with_capacity(xs.len() - 1);
                            for a in &xs[1..] {
                                args.push(self.expr(a)?);
                            }
                            return Ok(Resolved::RValue(self.call_sig(sig, args, loc)?));
                        }
                        Err(format!(
                            "{}: unknown function {} in {}",
                            loc, head, self.fn_name
                        ))
                    }
                }
            }
            _ => Err(format!("{}: unsupported expression {}", loc, x.short_desc())),
        }
    }

    fn scope(&mut self, stmts: &[SExpr]) -> Result<(), String> {
        self.push_scope();
        for s in stmts {
            self.statement(s)?;
        }
        self.pop_scope();
        Ok(())
    }

    fn build_loop(
        &mut self,
        init: Option<&SExpr>,
        cond: &SExpr,
        update: Option<&SExpr>,
        body: &[SExpr],
        post_check: bool,
        loc: &Loc,
    ) -> Result<(), String> {
        let top = self.fresh_label("top");
        let step = self.fresh_label("step");
        let run = self.fresh_label("body");
        let done = self.fresh_label("done");
        let prev_break = self.break_target.replace(done.clone());
        let prev_cont = self.continue_target.replace(step.clone());
        self.push_scope();
        if let Some(i) = init {
            self.statement(i)?;
        }
        if !post_check {
            self.start_block(top.clone(), &cond.loc)?;
            self.test_branch(cond, run.clone(), done.clone())?;
        }
        self.start_block(run.clone(), loc)?;
        self.scope(body)?;
        self.start_block(step, update.map(|u| &u.loc).unwrap_or(&cond.loc))?;
        if let Some(u) = update {
            self.statement(u)?;
        }
        if post_check {
            self.test_branch(cond, run, done.clone())?;
        } else {
            self.end_block(RawTerm::Jump(top), &cond.loc);
        }
        self.start_block(done, loc)?;
        self.pop_scope();
        self.break_target = prev_break;
        self.continue_target = prev_cont;
        Ok(())
    }

    fn build_switch(&mut self, key: &SExpr, arms: &[SExpr], loc: &Loc) -> Result<(), String> {
        let done = self.fresh_label("done");
        let mut labels = Vec::with_capacity(arms.len());
        for _ in arms {
            labels.push(self.fresh_label("arm"));
        }
        let v = self.expr(key)?;
        let t = v.ty().promote();
        if !t.is_int() {
            return Err(format!("{}: expected integral switch selector", loc));
        }
        let mut seen_else = false;
        let mut default_lbl = done.clone();
        let mut cases_map: HashMap<u64, String> = HashMap::new();
        for (arm, dest) in arms.iter().zip(labels.iter()) {
            let al = arm
                .as_list()
                .ok_or_else(|| format!("{}: expected (arm (vals...) body...)", arm.loc))?;
            if al.len() < 2 || al[0].as_sym() != Some("arm") {
                return Err(format!("{}: expected (arm (vals...) body...)", arm.loc));
            }
            let vals = al[1]
                .as_list()
                .ok_or_else(|| format!("{}: arm values must be a list", al[1].loc))?;
            for val in vals {
                if val.as_sym() == Some("else") {
                    if seen_else {
                        return Err(format!("{}: duplicate definition of else", val.loc));
                    }
                    seen_else = true;
                    default_lbl = dest.clone();
                } else {
                    let c = self.ctx.eval_const_int(val)?;
                    let k = wrap_int(&AbiType::U64, wrap_int(&t, c)) as u64;
                    if cases_map.contains_key(&k) {
                        return Err(format!("{}: duplicate definition of {}", val.loc, k));
                    }
                    cases_map.insert(k, dest.clone());
                }
            }
        }
        let mut cases: Vec<(u64, String)> = cases_map.into_iter().collect();
        cases.sort_by_key(|(k, _)| *k);
        let sel_t = self.cast(&t, v, false, loc)?;
        let selector = self.cast(&AbiType::U64, sel_t, false, loc)?;
        self.end_block(
            RawTerm::Switch {
                selector,
                default_lbl,
                cases,
            },
            loc,
        );
        let prev_break = self.break_target.replace(done.clone());
        self.push_scope();
        for (arm, dest) in arms.iter().zip(labels.into_iter()) {
            let al = arm.as_list().unwrap();
            self.start_block(dest, &arm.loc)?;
            for s in &al[2..] {
                self.statement(s)?;
            }
        }
        self.pop_scope();
        self.break_target = prev_break;
        self.start_block(done, loc)?;
        Ok(())
    }

    fn statement(&mut self, s: &SExpr) -> Result<(), String> {
        let loc = &s.loc;
        if let Some(xs) = s.as_list() {
            if let Some(head) = xs.first().and_then(|e| e.as_sym()) {
                match head {
                    "var" if xs.len() == 2 || xs.len() == 3 => {
                        let decl = xs[1]
                            .as_list()
                            .ok_or_else(|| format!("{}: expected [id : Type]", xs[1].loc))?;
                        if decl.len() != 3 || decl[1].as_sym() != Some(":") {
                            return Err(format!("{}: expected [id : Type]", xs[1].loc));
                        }
                        let id = decl[0]
                            .as_sym()
                            .ok_or_else(|| format!("{}: var name must be identifier", decl[0].loc))?;
                        let ty = self.ctx.parse_type(&decl[2])?;
                        let p = self.alloc_slot(ty.clone(), id, loc)?;
                        self.introduce(id.to_string(), p.clone());
                        if xs.len() == 3 {
                            let init = self.initialize(p, &ty, &xs[2])?;
                            self.emit(init, loc);
                        }
                        return Ok(());
                    }
                    "static" if xs.len() == 3 => {
                        let decl = xs[1]
                            .as_list()
                            .ok_or_else(|| format!("{}: expected [id : Type]", xs[1].loc))?;
                        if decl.len() != 3 || decl[1].as_sym() != Some(":") {
                            return Err(format!("{}: expected [id : Type]", xs[1].loc));
                        }
                        let id = decl[0]
                            .as_sym()
                            .ok_or_else(|| format!("{}: static name must be identifier", decl[0].loc))?;
                        let ty = self.ctx.parse_type(&decl[2])?;
                        let datum = self.ctx.eval_static_datum(&ty, &xs[2])?;
                        let seq_id = self.next_static_id;
                        self.next_static_id += 1;
                        self.introduce(
                            id.to_string(),
                            AbiExpr::LocalStatic {
                                static_id: Some((self.fn_name.to_string(), seq_id)),
                                ty,
                                datum,
                            },
                        );
                        return Ok(());
                    }
                    "return" => {
                        if self.return_type != AbiType::Unit && xs.len() == 2 {
                            let v = self.expr(&xs[1])?;
                            let cv = self.cast(&self.return_type, v, false, loc)?;
                            self.end_block(RawTerm::Return(cv), loc);
                            return Ok(());
                        } else if self.return_type == AbiType::Unit && xs.len() == 1 {
                            self.end_block(RawTerm::Return(AbiExpr::Unit), loc);
                            return Ok(());
                        } else {
                            return Err(format!(
                                "{}: wrong number of return values for {}",
                                loc, self.fn_name
                            ));
                        }
                    }
                    "block" => {
                        self.scope(&xs[1..])?;
                        return Ok(());
                    }
                    "begin" => {
                        for sub in &xs[1..] {
                            self.statement(sub)?;
                        }
                        return Ok(());
                    }
                    "if" if xs.len() == 4 => {
                        let yes = self.fresh_label("then");
                        let no = self.fresh_label("else");
                        let done = self.fresh_label("done");
                        self.test_branch(&xs[1], yes.clone(), no.clone())?;
                        self.start_block(yes, &xs[2].loc)?;
                        self.scope(&xs[2..3])?;
                        self.end_block(RawTerm::Jump(done.clone()), &xs[2].loc);
                        self.start_block(no, &xs[3].loc)?;
                        self.scope(&xs[3..4])?;
                        self.start_block(done, loc)?;
                        return Ok(());
                    }
                    "when" | "unless" if xs.len() >= 2 => {
                        let run = self.fresh_label("run");
                        let done = self.fresh_label("done");
                        if head == "when" {
                            self.test_branch(&xs[1], run.clone(), done.clone())?;
                        } else {
                            self.test_branch(&xs[1], done.clone(), run.clone())?;
                        }
                        self.start_block(run, loc)?;
                        self.scope(&xs[2..])?;
                        self.start_block(done, loc)?;
                        return Ok(());
                    }
                    "while" if xs.len() >= 2 => {
                        return self.build_loop(None, &xs[1], None, &xs[2..], false, loc);
                    }
                    "do" if xs.len() >= 2 => {
                        return self.build_loop(None, &xs[1], None, &xs[2..], true, loc);
                    }
                    "for" if xs.len() >= 2 => {
                        let hdr = xs[1].as_list().ok_or_else(|| {
                            format!("{}: for expects (init cond step)", xs[1].loc)
                        })?;
                        if hdr.len() != 3 {
                            return Err(format!("{}: for expects (init cond step)", xs[1].loc));
                        }
                        return self.build_loop(
                            Some(&hdr[0]),
                            &hdr[1],
                            Some(&hdr[2]),
                            &xs[2..],
                            false,
                            loc,
                        );
                    }
                    "switch" if xs.len() >= 2 => {
                        return self.build_switch(&xs[1], &xs[2..], loc);
                    }
                    "label" if xs.len() >= 2 => {
                        let lname = xs[1]
                            .as_sym()
                            .ok_or_else(|| format!("{}: label expects identifier", xs[1].loc))?;
                        self.start_block(format!("user_{}", lname), loc)?;
                        for sub in &xs[2..] {
                            self.statement(sub)?;
                        }
                        return Ok(());
                    }
                    "goto" if xs.len() == 2 => {
                        let lname = xs[1]
                            .as_sym()
                            .ok_or_else(|| format!("{}: goto expects identifier", xs[1].loc))?;
                        self.end_block(RawTerm::Jump(format!("user_{}", lname)), loc);
                        return Ok(());
                    }
                    "break" if xs.len() == 1 => {
                        let tgt = self
                            .break_target
                            .clone()
                            .ok_or_else(|| format!("{}: break outside loop or switch", loc))?;
                        self.end_block(RawTerm::Jump(tgt), loc);
                        return Ok(());
                    }
                    "continue" if xs.len() == 1 => {
                        let tgt = self
                            .continue_target
                            .clone()
                            .ok_or_else(|| format!("{}: continue outside loop", loc))?;
                        self.end_block(RawTerm::Jump(tgt), loc);
                        return Ok(());
                    }
                    "set!" if xs.len() == 3 => {
                        let p = self.place(&xs[1])?;
                        let v = self.expr(&xs[2])?;
                        let wr = self.write_at(p, v, loc)?;
                        self.emit(wr, loc);
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
        let e = self.expr(s)?;
        self.emit(e, loc);
        Ok(())
    }
}
