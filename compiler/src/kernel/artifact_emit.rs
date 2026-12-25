//! Exact serializer from Rust's checked [`ModuleArtifact`] to Racket `#s(...)` prefab
//! S-expression text matching `bedrock/ast.rkt` field-for-field so Racket's `read`
//! produces a genuine `k-module-artifact?` consumable by `bedrock/model/emit-model.rkt`,
//! `bedrock/compiler/specialize.rkt`, and `bedrock/checker/smt.rkt`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::kernel::ast::*;
use crate::sexpr::Loc;

/// Serialize a checked `ModuleArtifact` as a Racket prefab datum (`#s(k-module-artifact ...)`),
/// matching every struct tag and field order in `bedrock/ast.rkt` verbatim.
pub fn emit_module_artifact_sexpr(art: &ModuleArtifact) -> String {
    let mut w = SExprWriter::new();
    w.write_module_artifact(art);
    w.out
}

struct SExprWriter {
    out: String,
}

impl SExprWriter {
    fn new() -> Self {
        Self {
            out: String::with_capacity(4096),
        }
    }

    // ------------------------------------------------------------------------
    // Primitive Racket datum formatting
    // ------------------------------------------------------------------------

    fn write_bool(&mut self, b: bool) {
        self.out.push_str(if b { "#t" } else { "#f" });
    }

    fn write_i128(&mut self, n: i128) {
        let _ = write!(self.out, "{}", n);
    }

    fn write_u32(&mut self, n: u32) {
        let _ = write!(self.out, "{}", n);
    }

    fn write_usize(&mut self, n: usize) {
        let _ = write!(self.out, "{}", n);
    }

    fn write_f64(&mut self, v: f64) {
        if v.is_nan() {
            self.out.push_str("+nan.0");
        } else if v.is_infinite() {
            if v.is_sign_positive() {
                self.out.push_str("+inf.0");
            } else {
                self.out.push_str("-inf.0");
            }
        } else if v == 0.0 {
            if v.is_sign_negative() {
                self.out.push_str("-0.0");
            } else {
                self.out.push_str("0.0");
            }
        } else {
            // Rust's Debug format for finite f64 uses shortest exact round-trip
            // notation (compact scientific notation for extreme magnitudes and
            // `.0` for integer-valued floats). Guard defensively so Racket `read`
            // always produces an inexact flonum rather than an exact integer.
            let start = self.out.len();
            let _ = write!(self.out, "{:?}", v);
            let slice = &self.out[start..];
            if !slice.contains('.') && !slice.contains('e') && !slice.contains('E') {
                self.out.push_str(".0");
            }
        }
    }

    fn write_str(&mut self, s: &str) {
        self.out.push('"');
        for ch in s.chars() {
            match ch {
                '\\' => self.out.push_str("\\\\"),
                '"' => self.out.push_str("\\\""),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if c.is_control() => {
                    let cp = c as u32;
                    if cp <= 0xFFFF {
                        let _ = write!(self.out, "\\u{:04X}", cp);
                    } else {
                        let _ = write!(self.out, "\\U{:08X}", cp);
                    }
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_sym(&mut self, s: &str) {
        if s.is_empty() {
            self.out.push_str("||");
            return;
        }
        if is_bare_racket_symbol(s) {
            self.out.push_str(s);
            return;
        }
        // In Racket's reader (unlike R7RS/Common Lisp), `\` inside `|...|` is
        // literal and `|` terminates the vertical-bar section. Thus:
        // - If `s` contains no `|`, `|...|` quotes every character verbatim (including `\`).
        // - If `s` contains `|`, split on `|`, emit `\|` for each pipe, and wrap
        //   each non-empty segment between pipes in `|...|`. Adjacent escaped and
        //   bar-quoted runs form a single symbol token in Racket `read`.
        if !s.contains('|') {
            self.out.push('|');
            self.out.push_str(s);
            self.out.push('|');
        } else {
            for (i, part) in s.split('|').enumerate() {
                if i > 0 {
                    self.out.push_str("\\|");
                }
                if !part.is_empty() {
                    self.out.push('|');
                    self.out.push_str(part);
                    self.out.push('|');
                }
            }
        }
    }

    fn write_list<T>(&mut self, items: &[T], mut f: impl FnMut(&mut Self, &T)) {
        self.out.push('(');
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                self.out.push(' ');
            }
            f(self, item);
        }
        self.out.push(')');
    }

    // ------------------------------------------------------------------------
    // Source locations & qualified references
    // ------------------------------------------------------------------------

    /// `(struct k-loc (source line column position span notes) #:prefab)`
    fn write_loc(&mut self, loc: &Loc) {
        self.out.push_str("#s(k-loc ");
        if loc.file.is_empty() || loc.file.as_ref() == "<unknown>" {
            self.out.push_str("#f");
        } else {
            self.write_str(loc.file.as_ref());
        }
        self.out.push(' ');
        if loc.line == 0 {
            self.out.push_str("#f");
        } else {
            self.write_u32(loc.line);
        }
        self.out.push(' ');
        if loc.col == 0 {
            self.out.push_str("#f");
        } else {
            self.write_u32(loc.col);
        }
        self.out.push_str(" #f #f ())");
    }

    /// `(struct k-ref (mod-path name) #:prefab)`
    fn write_kref(&mut self, r: &KRef) {
        self.out.push_str("#s(k-ref ");
        match &r.mod_path {
            Some(mp) => self.write_str(mp),
            None => self.out.push_str("#f"),
        }
        self.out.push(' ');
        self.write_sym(&r.name);
        self.out.push(')');
    }

    // ------------------------------------------------------------------------
    // Index expressions & QF_BV predicates
    // ------------------------------------------------------------------------

    fn write_ix(&mut self, ix: &Ix) {
        match ix {
            Ix::Lit(val, width) => {
                self.out.push_str("#s(ix-lit ");
                self.write_i128(*val);
                self.out.push(' ');
                self.write_u32(*width);
                self.out.push(')');
            }
            Ix::Var(name, width, signed) => {
                self.out.push_str("#s(ix-var ");
                self.write_sym(name);
                self.out.push(' ');
                self.write_u32(*width);
                self.out.push(' ');
                self.write_bool(*signed);
                self.out.push(')');
            }
            Ix::Field(f) => {
                let flat = format!("{}.{}", f.root, f.fields.join("."));
                self.out.push_str("#s(ix-var ");
                self.write_sym(&flat);
                self.out.push(' ');
                self.write_u32(f.width);
                self.out.push(' ');
                self.write_bool(f.signed);
                self.out.push(')');
            }
            Ix::BinOp(op, lhs, rhs, width) => {
                self.out.push_str("#s(ix-binop ");
                let op_sym = match op {
                    IxBinOp::Add => "+",
                    IxBinOp::Sub => "-",
                    IxBinOp::Mul => "*",
                    IxBinOp::BitAnd => "bitand",
                    IxBinOp::BitOr => "bitor",
                    IxBinOp::BitXor => "bitxor",
                    IxBinOp::Shl => "shl",
                    IxBinOp::LShr => "lshr",
                    IxBinOp::AShr => "ashr",
                };
                self.out.push_str(op_sym);
                self.out.push(' ');
                self.write_ix(lhs);
                self.out.push(' ');
                self.write_ix(rhs);
                self.out.push(' ');
                self.write_u32(*width);
                self.out.push(')');
            }
            Ix::UnOp(op, arg, width) => {
                self.out.push_str("#s(ix-unop ");
                let op_sym = match op {
                    IxUnOp::BitNot => "bitnot",
                    IxUnOp::Neg => "neg",
                };
                self.out.push_str(op_sym);
                self.out.push(' ');
                self.write_ix(arg);
                self.out.push(' ');
                self.write_u32(*width);
                self.out.push(')');
            }
            Ix::Cast(op, arg, from_w, to_w) => {
                self.out.push_str("#s(ix-cast ");
                let op_sym = match op {
                    IxCastOp::Zext => "zext",
                    IxCastOp::Sext => "sext",
                    IxCastOp::Trunc => "trunc",
                };
                self.out.push_str(op_sym);
                self.out.push(' ');
                self.write_ix(arg);
                self.out.push(' ');
                self.write_u32(*from_w);
                self.out.push(' ');
                self.write_u32(*to_w);
                self.out.push(')');
            }
            Ix::SizeOf(ty) => {
                self.out.push_str("#s(ix-sizeof ");
                self.write_type(ty);
                self.out.push(')');
            }
        }
    }

    fn write_ip(&mut self, ip: &Ip) {
        match ip {
            Ip::Bool(val) => {
                self.out.push_str("#s(ip-bool ");
                self.write_bool(*val);
                self.out.push(')');
            }
            Ip::Cmp(op, lhs, rhs, signed) => {
                self.out.push_str("#s(ip-cmp ");
                self.out.push_str(op.as_str());
                self.out.push(' ');
                self.write_ix(lhs);
                self.out.push(' ');
                self.write_ix(rhs);
                self.out.push(' ');
                self.write_bool(*signed);
                self.out.push(')');
            }
            Ip::And(preds) => {
                self.out.push_str("#s(ip-and ");
                self.write_list(preds, Self::write_ip);
                self.out.push(')');
            }
            Ip::Or(preds) => {
                self.out.push_str("#s(ip-or ");
                self.write_list(preds, Self::write_ip);
                self.out.push(')');
            }
            Ip::Not(pred) => {
                self.out.push_str("#s(ip-not ");
                self.write_ip(pred);
                self.out.push(')');
            }
            Ip::NoOvf(op, lhs, rhs, width, signed) => {
                self.out.push_str("#s(ip-no-ovf ");
                let op_sym = match op {
                    NoOvfOp::Add => "+",
                    NoOvfOp::Sub => "-",
                    NoOvfOp::Mul => "*",
                };
                self.out.push_str(op_sym);
                self.out.push(' ');
                self.write_ix(lhs);
                self.out.push(' ');
                self.write_ix(rhs);
                self.out.push(' ');
                self.write_u32(*width);
                self.out.push(' ');
                self.write_bool(*signed);
                self.out.push(')');
            }
        }
    }

    // ------------------------------------------------------------------------
    // Types, modes, and descriptor helpers
    // ------------------------------------------------------------------------

    fn write_mode(&mut self, m: Mode) {
        match m {
            Mode::Owned => self.out.push_str("owned"),
            Mode::Ref => self.out.push_str("ref"),
            Mode::Mut => self.out.push_str("mut"),
        }
    }

    fn write_type(&mut self, ty: &Type) {
        match ty {
            Type::Int(width, signed) => {
                self.out.push_str("#s(t-int ");
                self.write_u32(*width);
                self.out.push(' ');
                self.write_bool(*signed);
                self.out.push(')');
            }
            Type::Bool => self.out.push_str("#s(t-bool)"),
            Type::F64 => self.out.push_str("#s(t-f64)"),
            Type::Unit => self.out.push_str("#s(t-unit)"),
            Type::Never => self.out.push_str("#s(t-never)"),
            Type::Var(name) => {
                self.out.push_str("#s(t-var ");
                self.write_sym(name);
                self.out.push(')');
            }
            Type::Array(elem, len) => {
                self.out.push_str("#s(t-array ");
                self.write_type(elem);
                self.out.push(' ');
                self.write_usize(*len);
                self.out.push(')');
            }
            Type::Simd(elem, lanes) => {
                self.out.push_str("#s(t-simd ");
                self.write_type(elem);
                self.out.push(' ');
                self.write_usize(*lanes);
                self.out.push(')');
            }
            Type::Slice(elem, len_ix) => {
                self.out.push_str("#s(t-slice ");
                self.write_type(elem);
                self.out.push(' ');
                self.write_ix(len_ix);
                self.out.push(')');
            }
            Type::Struct(r, type_args) => {
                self.out.push_str("#s(t-struct ");
                self.write_kref(r);
                self.out.push(' ');
                self.write_list(type_args, Self::write_type);
                self.out.push(')');
            }
            Type::Union(r, type_args) => {
                self.out.push_str("#s(t-union ");
                self.write_kref(r);
                self.out.push(' ');
                self.write_list(type_args, Self::write_type);
                self.out.push(')');
            }
            Type::Ptr(elem) => {
                self.out.push_str("#s(t-ptr ");
                self.write_type(elem);
                self.out.push(')');
            }
            Type::Box(elem) => {
                self.out.push_str("#s(t-box ");
                self.write_type(elem);
                self.out.push(')');
            }
            Type::Shared(elem) => {
                self.out.push_str("#s(t-shared ");
                self.write_type(elem);
                self.out.push(')');
            }
            Type::Arena(region) => {
                self.out.push_str("#s(t-arena ");
                self.write_sym(region);
                self.out.push(')');
            }
            Type::In(region, elem) => {
                self.out.push_str("#s(t-in ");
                self.write_sym(region);
                self.out.push(' ');
                self.write_type(elem);
                self.out.push(')');
            }
            Type::AtomicU64 => self.out.push_str("#s(t-atomic-u64)"),
            Type::AtomicPtr(elem) => {
                self.out.push_str("#s(t-atomic-ptr ");
                self.write_type(elem);
                self.out.push(')');
            }
            Type::MaybeUninit(elem) => {
                self.out.push_str("#s(t-maybe-uninit ");
                self.write_type(elem);
                self.out.push(')');
            }
            Type::Actor(r) => {
                self.out.push_str("#s(t-actor ");
                self.write_kref(r);
                self.out.push(')');
            }
            Type::Fn(params, ret, qual) => {
                self.out.push_str("#s(t-fn ");
                self.write_list(params, Self::write_param);
                self.out.push(' ');
                self.write_type(ret);
                self.out.push(' ');
                self.write_bool(qual.no_suspend);
                self.out.push(')');
            }
            Type::CFn(params, ret) => {
                self.out.push_str("#s(t-cfn ");
                self.write_list(params, Self::write_type);
                self.out.push(' ');
                self.write_type(ret);
                self.out.push(')');
            }
            Type::Ref(elem) => {
                self.out.push_str("#s(t-ref ");
                self.write_type(elem);
                self.out.push(')');
            }
            Type::Mut(elem) => {
                self.out.push_str("#s(t-mut ");
                self.write_type(elem);
                self.out.push(')');
            }
        }
    }

    fn write_opt_type(&mut self, ty: Option<&Type>) {
        match ty {
            Some(t) => self.write_type(t),
            None => self.out.push_str("#f"),
        }
    }

    /// `(struct k-param (name mode type) #:prefab)`
    fn write_param(&mut self, p: &KParam) {
        self.out.push_str("#s(k-param ");
        self.write_sym(&p.name);
        self.out.push(' ');
        self.write_mode(p.mode);
        self.out.push(' ');
        self.write_type(&p.ty);
        self.out.push(')');
    }

    /// `(struct k-ghost (name type) #:prefab)`
    fn write_ghost(&mut self, g: &KGhost) {
        self.out.push_str("#s(k-ghost ");
        self.write_sym(&g.name);
        self.out.push(' ');
        self.write_type(&g.ty);
        self.out.push(')');
    }

    /// `(struct k-field (name type align) #:prefab)`
    fn write_field(&mut self, f: &KField) {
        self.out.push_str("#s(k-field ");
        self.write_sym(&f.name);
        self.out.push(' ');
        self.write_type(&f.ty);
        self.out.push(' ');
        match f.align {
            Some(a) if a > 0 => self.write_usize(a),
            _ => self.out.push_str("#f"),
        }
        self.out.push(')');
    }

    /// `(struct k-variant (tag fields) #:prefab)`
    fn write_variant(&mut self, v: &KVariant) {
        self.out.push_str("#s(k-variant ");
        self.write_sym(&v.tag);
        self.out.push(' ');
        self.write_list(&v.fields, Self::write_field);
        self.out.push(')');
    }

    /// `(struct k-drop (var-name ty loc) #:prefab)`
    fn write_drop(&mut self, d: &KDrop) {
        self.out.push_str("#s(k-drop ");
        self.write_sym(&d.var_name);
        self.out.push(' ');
        self.write_type(&d.ty);
        self.out.push(' ');
        self.write_loc(&d.loc);
        self.out.push(')');
    }

    /// `(struct fn-attrs (inline cold? target) #:prefab)`
    fn write_fn_attrs(&mut self, a: &FnAttrs) {
        self.out.push_str("#s(fn-attrs ");
        match a.inline {
            None => self.out.push_str("#f"),
            Some(InlineAttr::Always) => self.out.push_str("always"),
            Some(InlineAttr::Never) => self.out.push_str("never"),
        }
        self.out.push(' ');
        self.write_bool(a.cold);
        self.out.push(' ');
        self.write_list(&a.target, |w, s| w.write_sym(s));
        self.out.push(')');
    }

    /// Immutable `hasheq` for `d-import-c-attrs` matching `bedrock/surface-parse.rkt`.
    fn write_import_c_attrs(&mut self, a: &ImportCAttrs) {
        self.out.push_str("#hasheq(");
        let mut first = true;
        let mut push_entry = |out: &mut String, key: &str| {
            if !first {
                out.push(' ');
            }
            first = false;
            out.push('(');
            out.push_str(key);
            out.push_str(" . #t)");
        };
        if a.nounwind {
            push_entry(&mut self.out, "nounwind?");
        }
        if a.readonly {
            push_entry(&mut self.out, "readonly?");
        }
        if a.pure {
            push_entry(&mut self.out, "pure?");
        }
        if a.alloc {
            push_entry(&mut self.out, "alloc?");
        }
        self.out.push(')');
    }

    // ------------------------------------------------------------------------
    // Top-level declarations
    // ------------------------------------------------------------------------

    /// `(struct d-struct (name forall layout drop-fn fields send? align loc) #:prefab)`
    fn write_d_struct(&mut self, d: &DStruct) {
        self.out.push_str("#s(d-struct ");
        self.write_sym(&d.name);
        self.out.push(' ');
        self.write_list(&d.forall, |w, s| w.write_sym(s));
        self.out.push(' ');
        match d.layout {
            StructLayoutKind::C => self.out.push_str("c"),
            StructLayoutKind::Packed => self.out.push_str("packed"),
            StructLayoutKind::Opaque => self.out.push_str("opaque"),
            StructLayoutKind::Union => self.out.push_str("union"),
        }
        self.out.push(' ');
        match &d.drop_fn {
            Some(r) => self.write_kref(r),
            None => self.out.push_str("#f"),
        }
        self.out.push(' ');
        self.write_list(&d.fields, Self::write_field);
        self.out.push(' ');
        self.write_bool(d.send);
        self.out.push(' ');
        match d.align {
            Some(a) if a > 0 => self.write_usize(a),
            _ => self.out.push_str("#f"),
        }
        self.out.push(' ');
        self.write_loc(&d.loc);
        self.out.push(')');
    }

    /// `(struct d-union (name forall variants loc) #:prefab)`
    fn write_d_union(&mut self, d: &DUnion) {
        self.out.push_str("#s(d-union ");
        self.write_sym(&d.name);
        self.out.push(' ');
        self.write_list(&d.forall, |w, s| w.write_sym(s));
        self.out.push(' ');
        self.write_list(&d.variants, Self::write_variant);
        self.out.push(' ');
        self.write_loc(&d.loc);
        self.out.push(')');
    }

    /// `(struct d-effect (name kind params ret-type loc) #:prefab)`
    fn write_d_effect(&mut self, d: &DEffect) {
        self.out.push_str("#s(d-effect ");
        self.write_sym(&d.name);
        self.out.push(' ');
        match d.kind {
            EffectKind::Abort => self.out.push_str("abort"),
            EffectKind::Call => self.out.push_str("call"),
            EffectKind::Resumable => self.out.push_str("resumable"),
        }
        self.out.push(' ');
        self.write_list(&d.params, Self::write_param);
        self.out.push(' ');
        self.write_type(&d.ret_ty);
        self.out.push(' ');
        self.write_loc(&d.loc);
        self.out.push(')');
    }

    /// `(struct d-const (name type init loc) #:prefab)`
    fn write_d_const(&mut self, d: &DConst) {
        self.out.push_str("#s(d-const ");
        self.write_sym(&d.name);
        self.out.push(' ');
        self.write_type(&d.ty);
        self.out.push(' ');
        self.write_expr(&d.init);
        self.out.push(' ');
        self.write_loc(&d.loc);
        self.out.push(')');
    }

    /// `(struct d-global (name scope type init loc) #:prefab)`
    fn write_d_global(&mut self, d: &DGlobal) {
        self.out.push_str("#s(d-global ");
        self.write_sym(&d.name);
        self.out.push(' ');
        match d.scope {
            GlobalScope::Static => self.out.push_str("static"),
            GlobalScope::ThreadLocal => self.out.push_str("thread-local"),
        }
        self.out.push(' ');
        self.write_type(&d.ty);
        self.out.push(' ');
        match &d.init {
            Some(ie) => self.write_expr(ie),
            None => self.out.push_str("#f"),
        }
        self.out.push(' ');
        self.write_loc(&d.loc);
        self.out.push(')');
    }

    /// `(struct d-dispatch-table (name entries loc) #:prefab)`
    fn write_d_dispatch_table(&mut self, d: &DDispatchTable) {
        self.out.push_str("#s(d-dispatch-table ");
        self.write_sym(&d.name);
        self.out.push(' ');
        self.write_list(&d.entries, Self::write_kref);
        self.out.push(' ');
        self.write_loc(&d.loc);
        self.out.push(')');
    }

    /// `(struct d-fn (name forall regions ghosts params ret-type requires ensures effects body loc attrs) #:prefab)`
    fn write_d_fn(&mut self, d: &DFn) {
        self.out.push_str("#s(d-fn ");
        self.write_sym(&d.name);
        self.out.push(' ');
        self.write_list(&d.forall, |w, s| w.write_sym(s));
        self.out.push(' ');
        self.write_list(&d.regions, |w, s| w.write_sym(s));
        self.out.push(' ');
        self.write_list(&d.ghosts, Self::write_ghost);
        self.out.push(' ');
        self.write_list(&d.params, Self::write_param);
        self.out.push(' ');
        self.write_type(&d.ret_ty);
        self.out.push(' ');
        self.write_list(&d.requires, Self::write_ip);
        self.out.push(' ');
        self.write_list(&d.ensures, Self::write_ip);
        self.out.push(' ');
        self.write_list(&d.effects, Self::write_kref);
        self.out.push(' ');
        self.write_expr(&d.body);
        self.out.push(' ');
        self.write_loc(&d.loc);
        self.out.push(' ');
        self.write_fn_attrs(&d.attrs);
        self.out.push(')');
    }

    /// `(struct d-export-c (name params ret-type body loc attrs) #:prefab)`
    fn write_d_export_c(&mut self, d: &DExportC) {
        self.out.push_str("#s(d-export-c ");
        self.write_sym(&d.name);
        self.out.push(' ');
        self.write_list(&d.params, Self::write_param);
        self.out.push(' ');
        self.write_type(&d.ret_ty);
        self.out.push(' ');
        self.write_expr(&d.body);
        self.out.push(' ');
        self.write_loc(&d.loc);
        self.out.push(' ');
        self.write_fn_attrs(&d.attrs);
        self.out.push(')');
    }

    /// `(struct d-import-c (name c-name params ret-type effects loc attrs) #:prefab)`
    fn write_d_import_c(&mut self, d: &DImportC) {
        self.out.push_str("#s(d-import-c ");
        self.write_sym(&d.name);
        self.out.push(' ');
        self.write_sym(&d.c_name);
        self.out.push(' ');
        self.write_list(&d.params, Self::write_param);
        self.out.push(' ');
        self.write_type(&d.ret_ty);
        self.out.push(' ');
        self.write_list(&d.effects, Self::write_kref);
        self.out.push(' ');
        self.write_loc(&d.loc);
        self.out.push(' ');
        self.write_import_c_attrs(&d.attrs);
        self.out.push(')');
    }

    /// `(struct d-actor (name fields handlers loc) #:prefab)`
    fn write_d_actor(&mut self, d: &DActor) {
        self.out.push_str("#s(d-actor ");
        self.write_sym(&d.name);
        self.out.push(' ');
        self.write_list(&d.fields, Self::write_field);
        self.out.push(' ');
        self.write_list(&d.handlers, Self::write_d_actor_on);
        self.out.push(' ');
        self.write_loc(&d.loc);
        self.out.push(')');
    }

    /// `(struct d-actor-on (msg-name params ret-type effects body loc) #:prefab)`
    fn write_d_actor_on(&mut self, h: &DActorOn) {
        self.out.push_str("#s(d-actor-on ");
        self.write_sym(&h.msg_name);
        self.out.push(' ');
        self.write_list(&h.params, Self::write_param);
        self.out.push(' ');
        self.write_type(&h.ret_ty);
        self.out.push(' ');
        self.write_list(&h.effects, Self::write_kref);
        self.out.push(' ');
        self.write_expr(&h.body);
        self.out.push(' ');
        self.write_loc(&h.loc);
        self.out.push(')');
    }

    /// `(struct d-test (name body loc) #:prefab)`
    fn write_d_test(&mut self, d: &DTest) {
        self.out.push_str("#s(d-test ");
        self.write_sym(&d.name);
        self.out.push(' ');
        self.write_expr(&d.body);
        self.out.push(' ');
        self.write_loc(&d.loc);
        self.out.push(')');
    }

    // ------------------------------------------------------------------------
    // Expressions, views, match arms, and effect clauses
    // ------------------------------------------------------------------------

    fn write_let_binding(&mut self, b: &LetBinding) {
        self.out.push('(');
        self.write_sym(&b.name);
        self.out.push(' ');
        self.write_opt_type(b.ty_ann.as_ref());
        self.out.push(' ');
        self.write_expr(&b.init);
        if b.mode != Mode::Owned {
            self.out.push(' ');
            self.write_mode(b.mode);
        }
        self.out.push(')');
    }

    fn write_view(&mut self, v: &ViewExpr) {
        match v {
            ViewExpr::Field(target, field_name) => {
                self.out.push_str("#s(v-field ");
                self.write_expr(target);
                self.out.push(' ');
                self.write_sym(field_name);
                self.out.push(')');
            }
            ViewExpr::SliceAt(target, index) => {
                self.out.push_str("#s(v-slice-at ");
                self.write_expr(target);
                self.out.push(' ');
                self.write_expr(index);
                self.out.push(')');
            }
            ViewExpr::SubSlice(target, start, len) => {
                self.out.push_str("#s(v-sub-slice ");
                self.write_expr(target);
                self.out.push(' ');
                self.write_expr(start);
                self.out.push(' ');
                self.write_expr(len);
                self.out.push(')');
            }
            ViewExpr::SplitAt(target, k) => {
                self.out.push_str("#s(v-split-at ");
                self.write_expr(target);
                self.out.push(' ');
                self.write_expr(k);
                self.out.push(')');
            }
            ViewExpr::ArraySlice(target) => {
                self.out.push_str("#s(v-array-slice ");
                self.write_expr(target);
                self.out.push(')');
            }
            ViewExpr::BoxDeref(target) => {
                self.out.push_str("#s(v-box-deref ");
                self.write_expr(target);
                self.out.push(')');
            }
            ViewExpr::SharedDeref(target) => {
                self.out.push_str("#s(v-shared-deref ");
                self.write_expr(target);
                self.out.push(')');
            }
            ViewExpr::InDeref(target) => {
                self.out.push_str("#s(v-in-deref ");
                self.write_expr(target);
                self.out.push(')');
            }
            ViewExpr::MaybeUninitDeref(target) => {
                self.out.push_str("#s(v-maybe-uninit-deref ");
                self.write_expr(target);
                self.out.push(')');
            }
            ViewExpr::StaticRef(gref) => {
                self.out.push_str("#s(v-static-ref ");
                self.write_kref(gref);
                self.out.push(')');
            }
            ViewExpr::SliceLit(bs) => {
                self.out.push_str("#s(v-slice-lit #\"");
                for &b in bs {
                    match b {
                        b'\\' => self.out.push_str("\\\\"),
                        b'"' => self.out.push_str("\\\""),
                        0x20..=0x7e => self.out.push(b as char),
                        _ => {
                            let _ = write!(self.out, "\\{:03o}", b);
                        }
                    }
                }
                self.out.push_str("\")");
            }
            ViewExpr::Alias(target) => {
                self.out.push_str("#s(v-alias ");
                self.write_expr(target);
                self.out.push(')');
            }
        }
    }

    /// `(struct k-match-arm (tag vars var-modes var-types body drops loc) #:prefab)`
    fn write_match_arm(&mut self, arm: &MatchArm) {
        self.out.push_str("#s(k-match-arm ");
        match &arm.tag {
            Some(t) => self.write_sym(t),
            None => self.out.push('_'),
        }
        self.out.push(' ');
        self.write_list(&arm.vars, |w, s| w.write_sym(s));
        self.out.push(' ');
        self.write_list(&arm.var_modes, |w, m| w.write_mode(*m));
        self.out.push(' ');
        self.write_list(&arm.var_types, Self::write_type);
        self.out.push(' ');
        self.write_expr(&arm.body);
        self.out.push(' ');
        self.write_list(&arm.drops, Self::write_drop);
        self.out.push(' ');
        self.write_loc(&arm.loc);
        self.out.push(')');
    }

    /// `(struct k-switch-arm (keys body loc) #:prefab)`
    fn write_switch_arm(&mut self, arm: &SwitchArm) {
        self.out.push_str("#s(k-switch-arm ");
        self.write_list(&arm.keys, |w, k| match k {
            SwitchKey::Lit(v) => w.write_i128(*v),
            SwitchKey::Const(r) => w.write_kref(r),
        });
        self.out.push(' ');
        self.write_expr(&arm.body);
        self.out.push(' ');
        self.write_loc(&arm.loc);
        self.out.push(')');
    }

    /// `(struct k-handle-clause (eff-ref vars body captures loc) #:prefab)`
    fn write_handle_clause(&mut self, c: &HandleClause) {
        self.out.push_str("#s(k-handle-clause ");
        self.write_kref(&c.eff_ref);
        self.out.push(' ');
        self.write_list(&c.vars, |w, s| w.write_sym(s));
        self.out.push(' ');
        self.write_expr(&c.body);
        self.out.push(' ');
        self.write_list(&c.captures, Self::write_param);
        self.out.push(' ');
        self.write_loc(&c.loc);
        self.out.push(')');
    }

    fn write_expr_tail(&mut self, e: &Expr) {
        self.out.push(' ');
        self.write_opt_type(e.ty.as_ref());
        self.out.push(' ');
        self.write_loc(&e.loc);
        self.out.push(')');
    }

    fn write_expr(&mut self, e: &Expr) {
        match &e.kind {
            ExprKind::Var { name, top_ref } => {
                self.out.push_str("#s(e-var ");
                self.write_sym(name);
                self.out.push(' ');
                match top_ref {
                    Some(r) => self.write_kref(r),
                    None => self.out.push_str("#f"),
                }
                self.write_expr_tail(e);
            }
            ExprKind::Int(val) => {
                self.out.push_str("#s(e-int ");
                self.write_i128(*val);
                self.write_expr_tail(e);
            }
            ExprKind::Float(val) => {
                self.out.push_str("#s(e-float ");
                self.write_f64(*val);
                self.write_expr_tail(e);
            }
            ExprKind::Bool(val) => {
                self.out.push_str("#s(e-bool ");
                self.write_bool(*val);
                self.write_expr_tail(e);
            }
            ExprKind::Unit => {
                self.out.push_str("#s(e-unit");
                self.write_expr_tail(e);
            }
            ExprKind::Let {
                bindings,
                kind,
                body,
                drops,
            } => {
                self.out.push_str("#s(e-let ");
                self.write_list(bindings, Self::write_let_binding);
                self.out.push(' ');
                match kind {
                    LetKind::Parallel => self.out.push_str("#f"),
                    LetKind::Sequential => self.out.push_str("#t"),
                    LetKind::Var => self.out.push_str("var"),
                }
                self.out.push(' ');
                self.write_expr(body);
                self.out.push(' ');
                self.write_list(drops, Self::write_drop);
                self.write_expr_tail(e);
            }
            ExprKind::If {
                cond,
                then_br,
                else_br,
            } => {
                self.out.push_str("#s(e-if ");
                self.write_expr(cond);
                self.out.push(' ');
                self.write_expr(then_br);
                self.out.push(' ');
                self.write_expr(else_br);
                self.write_expr_tail(e);
            }
            ExprKind::Begin(exprs) => {
                self.out.push_str("#s(e-begin ");
                self.write_list(exprs, Self::write_expr);
                self.write_expr_tail(e);
            }
            ExprKind::Return(expr) => {
                self.out.push_str("#s(e-return ");
                self.write_expr(expr);
                self.write_expr_tail(e);
            }
            ExprKind::Call {
                callee,
                type_args,
                ghost_args,
                args,
            } => {
                self.out.push_str("#s(e-call ");
                match callee {
                    Callee::TopLevel(r) => self.write_kref(r),
                    Callee::Local(name) => self.write_sym(name),
                }
                self.out.push(' ');
                self.write_list(type_args, Self::write_type);
                self.out.push(' ');
                self.write_list(ghost_args, Self::write_ix);
                self.out.push(' ');
                self.write_list(args, Self::write_expr);
                self.write_expr_tail(e);
            }
            ExprKind::TailCall {
                callee,
                type_args,
                args,
            } => {
                // Racket has proper tail calls natively; emit as standard e-call for the model.
                self.out.push_str("#s(e-call ");
                self.write_kref(callee);
                self.out.push(' ');
                self.write_list(type_args, Self::write_type);
                self.out.push_str(" () ");
                self.write_list(args, Self::write_expr);
                self.write_expr_tail(e);
            }
            ExprKind::Dispatch {
                table,
                index,
                args,
                tail,
            } => {
                self.out.push_str("#s(e-dispatch ");
                self.write_kref(table);
                self.out.push(' ');
                self.write_expr(index);
                self.out.push(' ');
                self.write_list(args, Self::write_expr);
                self.out.push(' ');
                self.write_bool(*tail);
                self.write_expr_tail(e);
            }
            ExprKind::Prim {
                op,
                type_arg,
                order,
                args,
            } => {
                self.out.push_str("#s(e-prim ");
                self.write_sym(op);
                self.out.push(' ');
                // In Racket `ast.rkt` / `surface-parse.rkt` / `lower.rkt`, atomic
                // operations store their optional memory-ordering symbol (e.g.
                // `relaxed`, `acquire`, `release`, `acq-rel`, `seq-cst`) in the
                // `type-arg` slot of `e-prim` when `type_arg` is None.
                match (type_arg, order) {
                    (Some(ty), _) => self.write_type(ty),
                    (None, Some(ord)) => self.write_sym(ord),
                    (None, None) => self.out.push_str("#f"),
                }
                self.out.push(' ');
                self.write_list(args, Self::write_expr);
                self.write_expr_tail(e);
            }
            ExprKind::Lambda {
                params,
                body,
                captures,
            } => {
                self.out.push_str("#s(e-lambda ");
                self.write_list(params, Self::write_param);
                self.out.push(' ');
                self.write_expr(body);
                self.out.push(' ');
                self.write_list(captures, Self::write_param);
                self.write_expr_tail(e);
            }
            ExprKind::StructMake {
                struct_ref,
                type_args,
                field_exprs,
                union_field,
            } => {
                if let Some(uf) = union_field {
                    self.out.push_str("#s(e-cunion-make ");
                    self.write_kref(struct_ref);
                    self.out.push(' ');
                    self.write_list(type_args, Self::write_type);
                    self.out.push(' ');
                    self.write_sym(uf);
                    self.out.push(' ');
                    self.write_expr(&field_exprs[0]);
                    self.write_expr_tail(e);
                } else {
                    self.out.push_str("#s(e-struct-make ");
                    self.write_kref(struct_ref);
                    self.out.push(' ');
                    self.write_list(type_args, Self::write_type);
                    self.out.push(' ');
                    self.write_list(field_exprs, Self::write_expr);
                    self.write_expr_tail(e);
                }
            }
            ExprKind::Field { target, field_name } => {
                self.out.push_str("#s(e-field ");
                self.write_expr(target);
                self.out.push(' ');
                self.write_sym(field_name);
                self.write_expr_tail(e);
            }
            ExprKind::SetField {
                target,
                field_name,
                val,
                return_old,
            } => {
                self.out.push_str("#s(e-set-field ");
                self.write_expr(target);
                self.out.push(' ');
                self.write_sym(field_name);
                self.out.push(' ');
                self.write_expr(val);
                self.out.push(' ');
                self.write_bool(*return_old);
                self.write_expr_tail(e);
            }
            ExprKind::ArrayMake(elem_exprs) => {
                self.out.push_str("#s(e-array-make ");
                self.write_list(elem_exprs, Self::write_expr);
                self.write_expr_tail(e);
            }
            ExprKind::ArrayRepeat { val, count } => {
                self.out.push_str("#s(e-array-repeat ");
                self.write_expr(val);
                self.out.push(' ');
                self.write_usize(*count);
                self.write_expr_tail(e);
            }
            ExprKind::ArrayRef { target, index } => {
                self.out.push_str("#s(e-array-ref ");
                self.write_expr(target);
                self.out.push(' ');
                self.write_expr(index);
                self.write_expr_tail(e);
            }
            ExprKind::ArraySet { target, index, val } => {
                self.out.push_str("#s(e-array-set ");
                self.write_expr(target);
                self.out.push(' ');
                self.write_expr(index);
                self.out.push(' ');
                self.write_expr(val);
                self.write_expr_tail(e);
            }
            ExprKind::SliceRef { target, index } => {
                self.out.push_str("#s(e-slice-ref ");
                self.write_expr(target);
                self.out.push(' ');
                self.write_expr(index);
                self.write_expr_tail(e);
            }
            ExprKind::SliceSet { target, index, val } => {
                self.out.push_str("#s(e-slice-set ");
                self.write_expr(target);
                self.out.push(' ');
                self.write_expr(index);
                self.out.push(' ');
                self.write_expr(val);
                self.write_expr_tail(e);
            }
            ExprKind::UnionMake {
                union_ref,
                type_args,
                tag,
                field_exprs,
            } => {
                self.out.push_str("#s(e-union-make ");
                self.write_kref(union_ref);
                self.out.push(' ');
                self.write_list(type_args, Self::write_type);
                self.out.push(' ');
                self.write_sym(tag);
                self.out.push(' ');
                self.write_list(field_exprs, Self::write_expr);
                self.write_expr_tail(e);
            }
            ExprKind::Match {
                target,
                target_mode,
                arms,
            } => {
                self.out.push_str("#s(e-match ");
                self.write_expr(target);
                self.out.push(' ');
                self.write_mode(*target_mode);
                self.out.push(' ');
                self.write_list(arms, Self::write_match_arm);
                self.write_expr_tail(e);
            }
            ExprKind::Switch {
                target,
                arms,
                default,
            } => {
                self.out.push_str("#s(e-switch ");
                self.write_expr(target);
                self.out.push(' ');
                self.write_list(arms, Self::write_switch_arm);
                self.out.push(' ');
                self.write_expr(default);
                self.write_expr_tail(e);
            }
            ExprKind::LetView {
                is_mut,
                names,
                view,
                body,
            } => {
                self.out.push_str("#s(e-let-view ");
                self.write_bool(*is_mut);
                self.out.push(' ');
                self.write_list(names, |w, s| w.write_sym(s));
                self.out.push(' ');
                self.write_view(view);
                self.out.push(' ');
                self.write_expr(body);
                self.write_expr_tail(e);
            }
            ExprKind::LetViewCall {
                callee,
                type_args,
                args,
                names,
                var_modes,
                var_types,
                body,
                drops,
            } => {
                self.out.push_str("#s(e-let-view-call ");
                self.write_kref(callee);
                self.out.push(' ');
                self.write_list(type_args, Self::write_type);
                self.out.push(' ');
                self.write_list(args, Self::write_expr);
                self.out.push(' ');
                self.write_list(names, |w, s| w.write_sym(s));
                self.out.push(' ');
                self.write_list(var_modes, |w, m| w.write_mode(*m));
                self.out.push(' ');
                self.write_list(var_types, Self::write_type);
                self.out.push(' ');
                self.write_expr(body);
                self.out.push(' ');
                self.write_list(drops, Self::write_drop);
                self.write_expr_tail(e);
            }
            ExprKind::ViewJoin { .. } | ExprKind::ViewYield { .. } => {
                unreachable!("internal view-join node should not be emitted in module artifacts")
            }
            ExprKind::ForIndex { var, bound, body } => {
                self.out.push_str("#s(e-for-index ");
                self.write_sym(var);
                self.out.push(' ');
                self.write_expr(bound);
                self.out.push(' ');
                self.write_expr(body);
                self.write_expr_tail(e);
            }
            ExprKind::Loop {
                label,
                bindings,
                invariant,
                decreases: _,
                body,
            } => {
                self.out.push_str("#s(e-loop ");
                match label {
                    Some(l) => self.write_sym(l),
                    None => self.out.push_str("#f"),
                }
                self.out.push(' ');
                self.write_list(bindings, Self::write_let_binding);
                self.out.push(' ');
                match invariant {
                    Some(ip) => self.write_ip(ip),
                    None => self.out.push_str("#f"),
                }
                self.out.push(' ');
                self.write_expr(body);
                self.write_expr_tail(e);
            }
            ExprKind::Recur { label, args } => {
                self.out.push_str("#s(e-recur ");
                match label {
                    Some(l) => self.write_sym(l),
                    None => self.out.push_str("#f"),
                }
                self.out.push(' ');
                self.write_list(args, Self::write_expr);
                self.write_expr_tail(e);
            }
            ExprKind::Break { label, expr } => {
                self.out.push_str("#s(e-break ");
                match label {
                    Some(l) => self.write_sym(l),
                    None => self.out.push_str("#f"),
                }
                self.out.push(' ');
                self.write_expr(expr);
                self.write_expr_tail(e);
            }
            ExprKind::Perform { eff_ref, args } => {
                self.out.push_str("#s(e-perform ");
                self.write_kref(eff_ref);
                self.out.push(' ');
                self.write_list(args, Self::write_expr);
                self.write_expr_tail(e);
            }
            ExprKind::Handle { body, clauses } => {
                self.out.push_str("#s(e-handle ");
                self.write_expr(body);
                self.out.push(' ');
                self.write_list(clauses, Self::write_handle_clause);
                self.write_expr_tail(e);
            }
            ExprKind::Defer { cleanup, body } => {
                self.out.push_str("#s(e-defer ");
                self.write_expr(cleanup);
                self.out.push(' ');
                self.write_expr(body);
                self.write_expr_tail(e);
            }
            ExprKind::Assert(pred) => {
                self.out.push_str("#s(e-assert ");
                self.write_ip(pred);
                self.write_expr_tail(e);
            }
            ExprKind::Unsafe(body) => {
                self.out.push_str("#s(e-unsafe ");
                self.write_expr(body);
                self.write_expr_tail(e);
            }
            ExprKind::WithArena { region, body } => {
                self.out.push_str("#s(e-with-arena ");
                self.write_sym(region);
                self.out.push(' ');
                self.write_expr(body);
                self.write_expr_tail(e);
            }
            ExprKind::WithEpoch(body) => {
                self.out.push_str("#s(e-with-epoch ");
                self.write_expr(body);
                self.write_expr_tail(e);
            }
            ExprKind::ActorSpawn { actor_ref, inits } => {
                self.out.push_str("#s(e-actor-spawn ");
                self.write_kref(actor_ref);
                self.out.push(' ');
                self.write_list(inits, Self::write_expr);
                self.write_expr_tail(e);
            }
            ExprKind::ActorSend { actor, msg, args } => {
                self.out.push_str("#s(e-actor-send ");
                self.write_expr(actor);
                self.out.push(' ');
                self.write_sym(msg);
                self.out.push(' ');
                self.write_list(args, Self::write_expr);
                self.write_expr_tail(e);
            }
            ExprKind::ActorAsk { actor, msg, args } => {
                self.out.push_str("#s(e-actor-ask ");
                self.write_expr(actor);
                self.out.push(' ');
                self.write_sym(msg);
                self.out.push(' ');
                self.write_list(args, Self::write_expr);
                self.write_expr_tail(e);
            }
            ExprKind::ActorAskOr {
                actor,
                msg,
                args,
                timeout,
                fallback,
            } => {
                self.out.push_str("#s(e-actor-ask-or ");
                self.write_expr(actor);
                self.out.push(' ');
                self.write_sym(msg);
                self.out.push(' ');
                self.write_list(args, Self::write_expr);
                self.out.push(' ');
                match timeout {
                    Some(t) => self.write_expr(t),
                    None => self.out.push_str("#f"),
                }
                self.out.push(' ');
                self.write_expr(fallback);
                self.write_expr_tail(e);
            }
            ExprKind::SizeOf(target_ty) => {
                // Target-independent concrete sizeof expressions are folded to
                // `ExprKind::Int` during elaboration; any remaining deferred or
                // target-dependent `SizeOf` maps to Racket's `abi-op` `sizeof`
                // intrinsic (`bedrock/abi/parse.rkt`, `bedrock/compiler/lower-abi.rkt`).
                self.out.push_str("#s(e-prim #s(abi-op sizeof ");
                self.write_type(target_ty);
                self.out.push_str(" ()) ");
                self.write_opt_type(e.ty.as_ref());
                self.out.push_str(" ()");
                self.write_expr_tail(e);
            }
            ExprKind::StructMakeNamed { .. }
            | ExprKind::RichMatch { .. } | ExprKind::LetElse { .. } | ExprKind::Try(_) | ExprKind::TryOr { .. } => {
                unreachable!("parse-only form must be desugared in elaborate")
            }
            ExprKind::StaticRef { global_ref } => {
                self.out.push_str("#s(e-static-ref ");
                self.write_kref(global_ref);
                self.write_expr_tail(e);
            }
            ExprKind::TlsGet { global_ref } => {
                self.out.push_str("#s(e-tls-get ");
                self.write_kref(global_ref);
                self.write_expr_tail(e);
            }
            ExprKind::TlsSet { global_ref, val } => {
                self.out.push_str("#s(e-tls-set ");
                self.write_kref(global_ref);
                self.out.push(' ');
                self.write_expr(val);
                self.write_expr_tail(e);
            }
            ExprKind::DestructStruct {
                struct_ref,
                type_args,
                fields,
                field_types,
                target,
                body,
                drops,
            } => {
                self.out.push_str("#s(e-destruct-struct ");
                self.write_kref(struct_ref);
                self.out.push(' ');
                self.write_list(type_args, Self::write_type);
                self.out.push(' ');
                self.write_list(fields, |w, s| w.write_sym(s));
                self.out.push(' ');
                self.write_list(field_types, Self::write_type);
                self.out.push(' ');
                self.write_expr(target);
                self.out.push(' ');
                self.write_expr(body);
                self.out.push(' ');
                self.write_list(drops, Self::write_drop);
                self.write_expr_tail(e);
            }
            ExprKind::CfnRef { callee } => {
                self.out.push_str("#s(e-cfn-ref ");
                self.write_kref(callee);
                self.write_expr_tail(e);
            }
        }
    }

    // ------------------------------------------------------------------------
    // Obligations, audits, and top-level ModuleArtifact
    // ------------------------------------------------------------------------

    /// `(struct k-obligation (id fn-name vars facts goal reason loc deferred? outcome) #:prefab)`
    fn write_obligation(&mut self, o: &Obligation, id_idx: usize) {
        let mut vars: BTreeMap<&str, (u32, bool)> = BTreeMap::new();
        for f in &o.facts {
            collect_ip_var_infos(f, &mut vars);
        }
        collect_ip_var_infos(&o.goal, &mut vars);

        let id_str = if o.fn_name.is_empty() {
            format!("obl_{}", id_idx)
        } else {
            format!("{}_{}", o.fn_name, id_idx)
        };

        self.out.push_str("#s(k-obligation ");
        self.write_sym(&id_str);
        self.out.push(' ');
        self.write_sym(&o.fn_name);
        self.out.push(' ');

        self.out.push('(');
        for (i, (name, (width, signed))) in vars.iter().enumerate() {
            if i > 0 {
                self.out.push(' ');
            }
            self.out.push('(');
            self.write_sym(name);
            self.out.push(' ');
            self.write_u32(*width);
            self.out.push(' ');
            self.write_bool(*signed);
            self.out.push(')');
        }
        self.out.push(')');

        self.out.push(' ');
        self.write_list(&o.facts, Self::write_ip);
        self.out.push(' ');
        self.write_ip(&o.goal);
        self.out.push(' ');
        self.write_str(&o.reason);
        self.out.push(' ');
        self.write_loc(&o.loc);
        self.out.push(' ');
        self.write_bool(o.deferred);
        self.out.push(' ');
        match o.outcome {
            ObligationOutcome::Pending => self.out.push_str("#f"),
            ObligationOutcome::Proven => self.out.push_str("proven"),
            ObligationOutcome::Refuted => self.out.push_str("refuted"),
            ObligationOutcome::Unknown => self.out.push_str("unknown"),
            ObligationOutcome::Trapped => self.out.push_str("trapped"),
        }
        self.out.push(')');
    }

    /// `(struct k-audit (kind detail loc) #:prefab)`
    fn write_audit(&mut self, a: &AuditEntry) {
        self.out.push_str("#s(k-audit ");
        self.write_sym(&a.kind);
        self.out.push(' ');
        self.write_str(&a.detail);
        self.out.push(' ');
        self.write_loc(&a.loc);
        self.out.push(')');
    }

    /// `(struct k-module-artifact (mod-path imports provides structs unions effects consts fns
    ///   exports-c imports-c actors tests deferred-obls obligations audits solver-version) #:prefab)`
    fn write_module_artifact(&mut self, art: &ModuleArtifact) {
        self.out.push_str("#s(k-module-artifact ");
        self.write_str(&art.mod_path);
        self.out.push(' ');
        self.write_list(&art.imports, |w, s| w.write_str(s));
        self.out.push(' ');
        if art.provide_all {
            self.out.push_str("all");
        } else {
            self.write_list(&art.provides, |w, s| w.write_sym(s));
        }
        self.out.push(' ');
        self.write_list(&art.structs, Self::write_d_struct);
        self.out.push(' ');
        self.write_list(&art.unions, Self::write_d_union);
        self.out.push(' ');
        self.write_list(&art.effects, Self::write_d_effect);
        self.out.push(' ');
        self.write_list(&art.consts, Self::write_d_const);
        self.out.push(' ');
        self.write_list(&art.globals, Self::write_d_global);
        self.out.push(' ');
        self.write_list(&art.dispatch_tables, Self::write_d_dispatch_table);
        self.out.push(' ');
        self.write_list(&art.fns, Self::write_d_fn);
        self.out.push(' ');
        self.write_list(&art.exports_c, Self::write_d_export_c);
        self.out.push(' ');
        self.write_list(&art.imports_c, Self::write_d_import_c);
        self.out.push(' ');
        self.write_list(&art.actors, Self::write_d_actor);
        self.out.push(' ');
        self.write_list(&art.tests, Self::write_d_test);
        self.out.push(' ');

        // Match `bedrock/checker/main.rkt`: `deferred-obls` is the deferred subset
        // and `obligations` contains all obligations (checked + deferred) with
        // matching IDs.
        let checked_len = art.checked_obls.len();
        self.out.push('(');
        for (i, obl) in art.deferred_obls.iter().enumerate() {
            if i > 0 {
                self.out.push(' ');
            }
            self.write_obligation(obl, checked_len + i + 1);
        }
        self.out.push(')');

        self.out.push(' ');
        self.out.push('(');
        for (i, obl) in art.checked_obls.iter().enumerate() {
            if i > 0 {
                self.out.push(' ');
            }
            self.write_obligation(obl, i + 1);
        }
        for (i, obl) in art.deferred_obls.iter().enumerate() {
            if checked_len > 0 || i > 0 {
                self.out.push(' ');
            }
            self.write_obligation(obl, checked_len + i + 1);
        }
        self.out.push(')');

        self.out.push(' ');
        self.write_list(&art.audits, Self::write_audit);
        self.out.push(' ');
        match &art.solver_version {
            Some(v) => self.write_str(v),
            None => self.out.push_str("#f"),
        }
        self.out.push(')');
    }
}

fn is_bare_racket_symbol(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let bytes = s.as_bytes();
    let first = bytes[0];
    if matches!(first, b'#' | b',' | b'\'' | b'`' | b'@' | b'.' | b'0'..=b'9') {
        return false;
    }
    for &b in bytes {
        if !(0x21..=0x7E).contains(&b) {
            return false;
        }
        if matches!(
            b,
            b'(' | b')'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'"'
                | b','
                | b'\''
                | b'`'
                | b';'
                | b'|'
                | b'\\'
                | b'#'
        ) {
            return false;
        }
    }
    if (first == b'+' || first == b'-') && bytes.len() > 1 {
        let rest = &s[1..];
        let b1 = bytes[1];
        if b1.is_ascii_digit()
            || b1 == b'.'
            || rest.eq_ignore_ascii_case("i")
            || (rest.len() >= 4
                && (rest[..4].eq_ignore_ascii_case("inf.")
                    || rest[..4].eq_ignore_ascii_case("nan.")))
        {
            return false;
        }
    }
    if s.eq_ignore_ascii_case("inf.0")
        || s.eq_ignore_ascii_case("nan.0")
        || s.eq_ignore_ascii_case("inf.f")
        || s.eq_ignore_ascii_case("nan.f")
        || s.eq_ignore_ascii_case("inf.t")
        || s.eq_ignore_ascii_case("nan.t")
    {
        return false;
    }
    true
}

fn collect_ix_var_infos<'a>(ix: &'a Ix, out: &mut BTreeMap<&'a str, (u32, bool)>) {
    match ix {
        Ix::Var(name, width, signed) => {
            out.insert(name.as_str(), (*width, *signed));
        }
        Ix::BinOp(_, l, r, _) => {
            collect_ix_var_infos(l, out);
            collect_ix_var_infos(r, out);
        }
        Ix::UnOp(_, a, _) | Ix::Cast(_, a, _, _) => {
            collect_ix_var_infos(a, out);
        }
        Ix::Lit(_, _) | Ix::SizeOf(_) | Ix::Field(_) => {}
    }
}

fn collect_ip_var_infos<'a>(ip: &'a Ip, out: &mut BTreeMap<&'a str, (u32, bool)>) {
    match ip {
        Ip::Bool(_) => {}
        Ip::Cmp(_, l, r, _) | Ip::NoOvf(_, l, r, _, _) => {
            collect_ix_var_infos(l, out);
            collect_ix_var_infos(r, out);
        }
        Ip::And(ps) | Ip::Or(ps) => {
            for p in ps {
                collect_ip_var_infos(p, out);
            }
        }
        Ip::Not(p) => collect_ip_var_infos(p, out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn sample_loc() -> Loc {
        Loc {
            file: Arc::from("/tmp/test.rkt"),
            line: 12,
            col: 5,
        }
    }

    fn emit_sym_str(s: &str) -> String {
        let mut w = SExprWriter::new();
        w.write_sym(s);
        w.out
    }

    fn emit_str_lit(s: &str) -> String {
        let mut w = SExprWriter::new();
        w.write_str(s);
        w.out
    }

    fn emit_f64_lit(v: f64) -> String {
        let mut w = SExprWriter::new();
        w.write_f64(v);
        w.out
    }

    fn emit_expr_str(e: &Expr) -> String {
        let mut w = SExprWriter::new();
        w.write_expr(e);
        w.out
    }

    fn emit_ty_str(t: &Type) -> String {
        let mut w = SExprWriter::new();
        w.write_type(t);
        w.out
    }

    fn empty_artifact() -> ModuleArtifact {
        ModuleArtifact {
            mod_path: "/tmp/mod.rkt".into(),
            pkg_name: None,
            opaque_types: std::collections::HashSet::new(),
            public_effects: std::collections::HashSet::new(),
            imports: Vec::new(),
            provides: Vec::new(),
            provide_all: true,
            structs: Vec::new(),
            unions: Vec::new(),
            effects: Vec::new(),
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
            may_suspend_fns: std::collections::HashMap::new(),
            may_actor_suspend_fns: std::collections::HashSet::new(),
            may_impure_c_fns: std::collections::HashMap::new(),
        }
    }

    #[test]
    fn test_symbol_formatting() {
        // Safe bare symbols
        for bare in [
            "foo",
            "bar-baz_1?",
            "mut-set!",
            "i64->f64",
            "+",
            "-",
            "*",
            "+!",
            "-!",
            "*!",
            "/",
            "=",
            "!=",
            "<",
            "<=",
            ">",
            ">=",
            "->",
            "_",
            "Unit",
            "Suspend",
            "sse4.1",
            "x86-64-v3",
            "__cpu_features",
        ] {
            assert_eq!(emit_sym_str(bare), bare, "expected bare symbol for {bare:?}");
        }

        // Empty, whitespace, delimiters, prefixes, numbers, pipes, backslashes
        assert_eq!(emit_sym_str(""), "||");
        assert_eq!(emit_sym_str("."), "|.|");
        assert_eq!(emit_sym_str(".5"), "|.5|");
        assert_eq!(emit_sym_str("123"), "|123|");
        assert_eq!(emit_sym_str("1/2"), "|1/2|");
        assert_eq!(emit_sym_str("-5"), "|-5|");
        assert_eq!(emit_sym_str("+1"), "|+1|");
        assert_eq!(emit_sym_str("+.5"), "|+.5|");
        assert_eq!(emit_sym_str("+i"), "|+i|");
        assert_eq!(emit_sym_str("-I"), "|-I|");
        assert_eq!(emit_sym_str("+inf.0"), "|+inf.0|");
        assert_eq!(emit_sym_str("-nan.0"), "|-nan.0|");
        assert_eq!(emit_sym_str("inf.0"), "|inf.0|");
        assert_eq!(emit_sym_str("nan.0"), "|nan.0|");
        assert_eq!(emit_sym_str("#foo"), "|#foo|");
        assert_eq!(emit_sym_str("a#b"), "|a#b|");
        assert_eq!(emit_sym_str("@foo"), "|@foo|");
        assert_eq!(emit_sym_str(",foo"), "|,foo|");
        assert_eq!(emit_sym_str("'foo"), "|'foo|");
        assert_eq!(emit_sym_str("`foo"), "|`foo|");
        assert_eq!(emit_sym_str("a b"), "|a b|");
        assert_eq!(emit_sym_str("a(b)"), "|a(b)|");
        assert_eq!(emit_sym_str("a[b]"), "|a[b]|");
        assert_eq!(emit_sym_str("a{b}"), "|a{b}|");
        assert_eq!(emit_sym_str("a;b"), "|a;b|");
        assert_eq!(emit_sym_str("a\"b"), "|a\"b|");
        // Backslash is literal inside Racket `|...|`
        assert_eq!(emit_sym_str("a\\b"), "|a\\b|");
        // Pipes split into `\|` + `|...|` segments for Racket `read`
        assert_eq!(emit_sym_str("|"), "\\|");
        assert_eq!(emit_sym_str("||"), "\\|\\|");
        assert_eq!(emit_sym_str("a|b"), "|a|\\||b|");
        assert_eq!(emit_sym_str("a\\|b"), "|a\\|\\||b|");
        assert_eq!(emit_sym_str("|a|"), "\\||a|\\|");
    }

    #[test]
    fn test_string_formatting() {
        assert_eq!(emit_str_lit("hello"), "\"hello\"");
        assert_eq!(
            emit_str_lit("a\\b\"c\nd\re\tf"),
            "\"a\\\\b\\\"c\\nd\\re\\tf\""
        );
        assert_eq!(emit_str_lit("\x00\x1f\x7f"), "\"\\u0000\\u001F\\u007F\"");
    }

    #[test]
    fn test_float_formatting() {
        assert_eq!(emit_f64_lit(f64::NAN), "+nan.0");
        assert_eq!(emit_f64_lit(f64::INFINITY), "+inf.0");
        assert_eq!(emit_f64_lit(f64::NEG_INFINITY), "-inf.0");
        assert_eq!(emit_f64_lit(0.0), "0.0");
        assert_eq!(emit_f64_lit(-0.0), "-0.0");
        assert_eq!(emit_f64_lit(1.0), "1.0");
        assert_eq!(emit_f64_lit(-42.0), "-42.0");
        let pi = emit_f64_lit(std::f64::consts::PI);
        assert!(pi.contains('.'));
        assert_eq!(pi.parse::<f64>().unwrap(), std::f64::consts::PI);
        let max_s = emit_f64_lit(f64::MAX);
        assert!(max_s.contains('e') || max_s.contains('.'));
        assert_eq!(max_s.parse::<f64>().unwrap(), f64::MAX);
        let sub_s = emit_f64_lit(f64::from_bits(1));
        assert!(sub_s.contains('e') || sub_s.contains('.'));
        assert_eq!(sub_s.parse::<f64>().unwrap().to_bits(), 1);
    }

    #[test]
    fn test_loc_formatting() {
        let mut w = SExprWriter::new();
        w.write_loc(&Loc::unknown());
        assert_eq!(w.out, "#s(k-loc #f #f #f #f #f ())");

        let mut w2 = SExprWriter::new();
        w2.write_loc(&Loc {
            file: Arc::from(""),
            line: 0,
            col: 0,
        });
        assert_eq!(w2.out, "#s(k-loc #f #f #f #f #f ())");

        let mut w3 = SExprWriter::new();
        w3.write_loc(&sample_loc());
        assert_eq!(w3.out, "#s(k-loc \"/tmp/test.rkt\" 12 5 #f #f ())");
    }

    #[test]
    fn test_all_types() {
        assert_eq!(emit_ty_str(&Type::U8), "#s(t-int 8 #f)");
        assert_eq!(emit_ty_str(&Type::I64), "#s(t-int 64 #t)");
        assert_eq!(emit_ty_str(&Type::Bool), "#s(t-bool)");
        assert_eq!(emit_ty_str(&Type::F64), "#s(t-f64)");
        assert_eq!(emit_ty_str(&Type::Unit), "#s(t-unit)");
        assert_eq!(emit_ty_str(&Type::Never), "#s(t-never)");
        assert_eq!(emit_ty_str(&Type::Var("T".into())), "#s(t-var T)");
        assert_eq!(
            emit_ty_str(&Type::Array(Box::new(Type::U8), 16)),
            "#s(t-array #s(t-int 8 #f) 16)"
        );
        assert_eq!(
            emit_ty_str(&Type::Simd(Box::new(Type::U8), 16)),
            "#s(t-simd #s(t-int 8 #f) 16)"
        );
        assert_eq!(
            emit_ty_str(&Type::Slice(
                Box::new(Type::U8),
                Box::new(Ix::Var("n".into(), 64, false))
            )),
            "#s(t-slice #s(t-int 8 #f) #s(ix-var n 64 #f))"
        );
        assert_eq!(
            emit_ty_str(&Type::Struct(
                KRef::qualified("/tmp/a.rkt", "Pair"),
                vec![Type::U64]
            )),
            "#s(t-struct #s(k-ref \"/tmp/a.rkt\" Pair) (#s(t-int 64 #f)))"
        );
        assert_eq!(
            emit_ty_str(&Type::Union(KRef::local("Opt"), vec![Type::I32])),
            "#s(t-union #s(k-ref #f Opt) (#s(t-int 32 #t)))"
        );
        assert_eq!(
            emit_ty_str(&Type::Ptr(Box::new(Type::U8))),
            "#s(t-ptr #s(t-int 8 #f))"
        );
        assert_eq!(
            emit_ty_str(&Type::Box(Box::new(Type::U64))),
            "#s(t-box #s(t-int 64 #f))"
        );
        assert_eq!(
            emit_ty_str(&Type::Shared(Box::new(Type::U64))),
            "#s(t-shared #s(t-int 64 #f))"
        );
        assert_eq!(emit_ty_str(&Type::Arena("a".into())), "#s(t-arena a)");
        assert_eq!(
            emit_ty_str(&Type::In("a".into(), Box::new(Type::U32))),
            "#s(t-in a #s(t-int 32 #f))"
        );
        assert_eq!(emit_ty_str(&Type::AtomicU64), "#s(t-atomic-u64)");
        assert_eq!(
            emit_ty_str(&Type::AtomicPtr(Box::new(Type::U8))),
            "#s(t-atomic-ptr #s(t-int 8 #f))"
        );
        assert_eq!(
            emit_ty_str(&Type::Actor(KRef::local("Counter"))),
            "#s(t-actor #s(k-ref #f Counter))"
        );
        assert_eq!(
            emit_ty_str(&Type::Fn(
                vec![KParam {
                    name: "x".into(),
                    mode: Mode::Ref,
                    ty: Type::I64,
                    scoped_to: None,
                }],
                Box::new(Type::Bool),
                FnQual::NO_SUSPEND,
            )),
            "#s(t-fn (#s(k-param x ref #s(t-int 64 #t))) #s(t-bool) #t)"
        );
    }

    #[test]
    fn test_ix_and_ip_nodes() {
        let ix = Ix::BinOp(
            IxBinOp::Add,
            Box::new(Ix::Cast(
                IxCastOp::Zext,
                Box::new(Ix::UnOp(
                    IxUnOp::BitNot,
                    Box::new(Ix::Var("i".into(), 32, false)),
                    32,
                )),
                32,
                64,
            )),
            Box::new(Ix::SizeOf(Box::new(Type::Ptr(Box::new(Type::U8))))),
            64,
        );
        let ip = Ip::And(vec![
            Ip::Bool(true),
            Ip::Not(Box::new(Ip::Or(vec![
                Ip::Cmp(IxCmpOp::Lt, ix, Ix::Lit(100, 64), false),
                Ip::NoOvf(
                    NoOvfOp::Mul,
                    Ix::BinOp(
                        IxBinOp::LShr,
                        Box::new(Ix::Var("a".into(), 64, false)),
                        Box::new(Ix::Lit(1, 64)),
                        64,
                    ),
                    Ix::BinOp(
                        IxBinOp::AShr,
                        Box::new(Ix::Var("b".into(), 64, true)),
                        Box::new(Ix::Lit(1, 64)),
                        64,
                    ),
                    64,
                    true,
                ),
            ]))),
        ]);
        let mut w = SExprWriter::new();
        w.write_ip(&ip);
        assert_eq!(
            w.out,
            "#s(ip-and (#s(ip-bool #t) #s(ip-not #s(ip-or (#s(ip-cmp < #s(ix-binop + #s(ix-cast zext #s(ix-unop bitnot #s(ix-var i 32 #f) 32) 32 64) #s(ix-sizeof #s(t-ptr #s(t-int 8 #f))) 64) #s(ix-lit 100 64) #f) #s(ip-no-ovf * #s(ix-binop lshr #s(ix-var a 64 #f) #s(ix-lit 1 64) 64) #s(ix-binop ashr #s(ix-var b 64 #t) #s(ix-lit 1 64) 64) 64 #t))))))"
        );
    }

    #[test]
    fn test_expr_atomic_order_and_sizeof_and_views() {
        let loc = Loc::unknown();
        let atomic_load = Expr::new(
            ExprKind::Prim {
                op: "atomic-load".into(),
                type_arg: None,
                order: Some("acquire".into()),
                args: vec![Expr::new(
                    ExprKind::Var {
                        name: "a".into(),
                        top_ref: None,
                    },
                    Some(Type::AtomicU64),
                    loc.clone(),
                )],
            },
            Some(Type::U64),
            loc.clone(),
        );
        assert_eq!(
            emit_expr_str(&atomic_load),
            "#s(e-prim atomic-load acquire (#s(e-var a #f #s(t-atomic-u64) #s(k-loc #f #f #f #f #f ()))) #s(t-int 64 #f) #s(k-loc #f #f #f #f #f ()))"
        );

        let sz = Expr::new(
            ExprKind::SizeOf(Type::Ptr(Box::new(Type::U8))),
            Some(Type::U64),
            loc.clone(),
        );
        assert_eq!(
            emit_expr_str(&sz),
            "#s(e-prim #s(abi-op sizeof #s(t-ptr #s(t-int 8 #f)) ()) #s(t-int 64 #f) () #s(t-int 64 #f) #s(k-loc #f #f #f #f #f ()))"
        );

        let v_var = |name: &str| {
            Box::new(Expr::new(
                ExprKind::Var {
                    name: name.into(),
                    top_ref: None,
                },
                Some(Type::U64),
                loc.clone(),
            ))
        };
        let views = [
            (
                ViewExpr::Field(v_var("s"), "x".into()),
                "#s(v-field #s(e-var s #f #s(t-int 64 #f) #s(k-loc #f #f #f #f #f ())) x)",
            ),
            (
                ViewExpr::SliceAt(v_var("s"), v_var("i")),
                "#s(v-slice-at #s(e-var s #f #s(t-int 64 #f) #s(k-loc #f #f #f #f #f ())) #s(e-var i #f #s(t-int 64 #f) #s(k-loc #f #f #f #f #f ())))",
            ),
            (
                ViewExpr::SubSlice(v_var("s"), v_var("lo"), v_var("len")),
                "#s(v-sub-slice #s(e-var s #f #s(t-int 64 #f) #s(k-loc #f #f #f #f #f ())) #s(e-var lo #f #s(t-int 64 #f) #s(k-loc #f #f #f #f #f ())) #s(e-var len #f #s(t-int 64 #f) #s(k-loc #f #f #f #f #f ())))",
            ),
            (
                ViewExpr::SplitAt(v_var("s"), v_var("k")),
                "#s(v-split-at #s(e-var s #f #s(t-int 64 #f) #s(k-loc #f #f #f #f #f ())) #s(e-var k #f #s(t-int 64 #f) #s(k-loc #f #f #f #f #f ())))",
            ),
            (
                ViewExpr::ArraySlice(v_var("a")),
                "#s(v-array-slice #s(e-var a #f #s(t-int 64 #f) #s(k-loc #f #f #f #f #f ())))",
            ),
            (
                ViewExpr::SliceLit(b"a\x00\"\\z".to_vec()),
                "#s(v-slice-lit #\"a\\000\\\"\\\\z\")",
            ),
            (
                ViewExpr::BoxDeref(v_var("b")),
                "#s(v-box-deref #s(e-var b #f #s(t-int 64 #f) #s(k-loc #f #f #f #f #f ())))",
            ),
            (
                ViewExpr::SharedDeref(v_var("sh")),
                "#s(v-shared-deref #s(e-var sh #f #s(t-int 64 #f) #s(k-loc #f #f #f #f #f ())))",
            ),
            (
                ViewExpr::InDeref(v_var("p")),
                "#s(v-in-deref #s(e-var p #f #s(t-int 64 #f) #s(k-loc #f #f #f #f #f ())))",
            ),
        ];
        for (v, expected) in views {
            let mut w = SExprWriter::new();
            w.write_view(&v);
            assert_eq!(w.out, expected);
        }
    }

    #[test]
    fn test_full_module_artifact_all_decls_and_exprs() {
        let loc = sample_loc();
        let unit_e = Expr::new(ExprKind::Unit, Some(Type::Unit), loc.clone());
        let int_e = |n: i128| Expr::new(ExprKind::Int(n), Some(Type::I64), loc.clone());
        let var_e = |n: &str| {
            Expr::new(
                ExprKind::Var {
                    name: n.into(),
                    top_ref: None,
                },
                Some(Type::I64),
                loc.clone(),
            )
        };

        let mut art = empty_artifact();
        art.imports = vec!["/tmp/dep.rkt".into()];
        art.provide_all = false;
        art.provides = vec!["Point".into(), "add".into()];
        art.solver_version = Some("z3 4.13.0".into());

        art.structs.push(DStruct {
            name: "Point".into(),
            forall: vec!["T".into()],
            layout: StructLayoutKind::C,
            drop_fn: Some(KRef::local("drop-point")),
            linear: false,
            fields: vec![KField {
                name: "x".into(),
                ty: Type::Var("T".into()),
                align: Some(8),
                inline: false,
            }],
            send: true,
            static_zero: false,
            align: Some(16),
            invariant: None,
            derives: Vec::new(),
            loc: loc.clone(),
        });

        art.unions.push(DUnion {
            name: "Opt".into(),
            forall: vec!["T".into()],
            variants: vec![
                KVariant {
                    tag: "None".into(),
                    fields: Vec::new(),
                },
                KVariant {
                    tag: "Some".into(),
                    fields: vec![KField {
                        name: "v".into(),
                        ty: Type::Var("T".into()),
                        align: None,
                        inline: false,
                    }],
                },
            ],
            derives: Vec::new(),
            loc: loc.clone(),
        });

        art.effects.push(DEffect {
            name: "Fail".into(),
            kind: EffectKind::Abort,
            is_taint: false,
            params: vec![KParam {
                name: "code".into(),
                mode: Mode::Owned,
                ty: Type::I64,
                scoped_to: None,
            }],
            ret_ty: Type::Never,
            requires: Vec::new(),
            loc: loc.clone(),
        });

        art.consts.push(DConst {
            name: "K".into(),
            ty: Type::I64,
            init: int_e(42),
            loc: loc.clone(),
        });

        let rich_body = Expr::new(
            ExprKind::Begin(vec![
                Expr::new(ExprKind::Float(1.5), Some(Type::F64), loc.clone()),
                Expr::new(ExprKind::Bool(true), Some(Type::Bool), loc.clone()),
                Expr::new(
                    ExprKind::Let {
                        bindings: vec![LetBinding {
                            name: "y".into(),
                            mode: Mode::Owned,
                            ty_ann: Some(Type::I64),
                            init: int_e(1),
                        }],
                        kind: LetKind::Var,
                        body: Box::new(Expr::new(
                            ExprKind::If {
                                cond: Box::new(Expr::new(
                                    ExprKind::Bool(false),
                                    Some(Type::Bool),
                                    loc.clone(),
                                )),
                                then_br: Box::new(Expr::new(
                                    ExprKind::Return(Box::new(var_e("y"))),
                                    Some(Type::Never),
                                    loc.clone(),
                                )),
                                else_br: Box::new(Expr::new(
                                    ExprKind::Call {
                                        callee: Callee::TopLevel(KRef::local("helper")),
                                        type_args: vec![Type::I64],
                                        ghost_args: vec![Ix::Lit(4, 64)],
                                        args: vec![var_e("y")],
                                    },
                                    Some(Type::I64),
                                    loc.clone(),
                                )),
                            },
                            Some(Type::I64),
                            loc.clone(),
                        )),
                        drops: vec![KDrop {
                            var_name: "y".into(),
                            ty: Type::I64,
                            loc: loc.clone(),
                        }],
                    },
                    Some(Type::I64),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::Call {
                        callee: Callee::Local("cb".into()),
                        type_args: Vec::new(),
                        ghost_args: Vec::new(),
                        args: Vec::new(),
                    },
                    Some(Type::Unit),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::Lambda {
                        params: vec![KParam {
                            name: "p".into(),
                            mode: Mode::Owned,
                            ty: Type::I64,
                            scoped_to: None,
                        }],
                        body: Box::new(var_e("p")),
                        captures: vec![KParam {
                            name: "c".into(),
                            mode: Mode::Ref,
                            ty: Type::I64,
                            scoped_to: None,
                        }],
                    },
                    Some(Type::Fn(
                        vec![KParam {
                            name: "p".into(),
                            mode: Mode::Owned,
                            ty: Type::I64,
                            scoped_to: None,
                        }],
                        Box::new(Type::I64),
                        FnQual::NONE,
                    )),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::StructMake {
                        struct_ref: KRef::local("Point"),
                        type_args: vec![Type::I64],
                        field_exprs: vec![int_e(3)],
                        union_field: None,
                    },
                    Some(Type::Struct(KRef::local("Point"), vec![Type::I64])),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::Field {
                        target: Box::new(var_e("pt")),
                        field_name: "x".into(),
                    },
                    Some(Type::I64),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::SetField {
                        target: Box::new(var_e("pt")),
                        field_name: "x".into(),
                        val: Box::new(int_e(9)),
                        return_old: true,
                    },
                    Some(Type::I64),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::ArrayMake(vec![int_e(1), int_e(2)]),
                    Some(Type::Array(Box::new(Type::I64), 2)),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::ArrayRepeat {
                        val: Box::new(int_e(0)),
                        count: 4,
                    },
                    Some(Type::Array(Box::new(Type::I64), 4)),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::ArrayRef {
                        target: Box::new(var_e("a")),
                        index: Box::new(int_e(0)),
                    },
                    Some(Type::I64),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::ArraySet {
                        target: Box::new(var_e("a")),
                        index: Box::new(int_e(0)),
                        val: Box::new(int_e(5)),
                    },
                    Some(Type::Unit),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::SliceRef {
                        target: Box::new(var_e("s")),
                        index: Box::new(int_e(0)),
                    },
                    Some(Type::I64),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::SliceSet {
                        target: Box::new(var_e("s")),
                        index: Box::new(int_e(0)),
                        val: Box::new(int_e(5)),
                    },
                    Some(Type::Unit),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::UnionMake {
                        union_ref: KRef::local("Opt"),
                        type_args: vec![Type::I64],
                        tag: "Some".into(),
                        field_exprs: vec![int_e(7)],
                    },
                    Some(Type::Union(KRef::local("Opt"), vec![Type::I64])),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::Match {
                        target: Box::new(var_e("o")),
                        target_mode: Mode::Ref,
                        arms: vec![
                            MatchArm {
                                tag: Some("Some".into()),
                                vars: vec!["v".into()],
                                var_modes: vec![Mode::Ref],
                                var_types: vec![Type::I64],
                                body: var_e("v"),
                                drops: Vec::new(),
                                loc: loc.clone(),
                            },
                            MatchArm {
                                tag: None,
                                vars: Vec::new(),
                                var_modes: Vec::new(),
                                var_types: Vec::new(),
                                body: int_e(0),
                                drops: Vec::new(),
                                loc: loc.clone(),
                            },
                        ],
                    },
                    Some(Type::I64),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::LetView {
                        is_mut: true,
                        names: vec!["lo".into(), "hi".into()],
                        view: ViewExpr::SplitAt(Box::new(var_e("s")), Box::new(int_e(2))),
                        body: Box::new(unit_e.clone()),
                    },
                    Some(Type::Unit),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::ForIndex {
                        var: "i".into(),
                        bound: Box::new(int_e(10)),
                        body: Box::new(unit_e.clone()),
                    },
                    Some(Type::Unit),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::Loop {
                        label: Some("outer".into()),
                        bindings: vec![LetBinding {
                            name: "k".into(),
                            mode: Mode::Owned,
                            ty_ann: None,
                            init: int_e(0),
                        }],
                        invariant: Some(Ip::Bool(true)),
                        decreases: None,
                        body: Box::new(Expr::new(
                            ExprKind::If {
                                cond: Box::new(Expr::new(
                                    ExprKind::Bool(true),
                                    Some(Type::Bool),
                                    loc.clone(),
                                )),
                                then_br: Box::new(Expr::new(
                                    ExprKind::Break {
                                        label: Some("outer".into()),
                                        expr: Box::new(var_e("k")),
                                    },
                                    Some(Type::Never),
                                    loc.clone(),
                                )),
                                else_br: Box::new(Expr::new(
                                    ExprKind::Recur {
                                        label: Some("outer".into()),
                                        args: vec![var_e("k")],
                                    },
                                    Some(Type::Never),
                                    loc.clone(),
                                )),
                            },
                            Some(Type::I64),
                            loc.clone(),
                        )),
                    },
                    Some(Type::I64),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::Handle {
                        body: Box::new(Expr::new(
                            ExprKind::Perform {
                                eff_ref: KRef::local("Fail"),
                                args: vec![int_e(1)],
                            },
                            Some(Type::Never),
                            loc.clone(),
                        )),
                        clauses: vec![HandleClause {
                            eff_ref: KRef::local("Fail"),
                            vars: vec!["code".into()],
                            body: var_e("code"),
                            captures: Vec::new(),
                            loc: loc.clone(),
                        }],
                    },
                    Some(Type::I64),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::Defer {
                        cleanup: Box::new(unit_e.clone()),
                        body: Box::new(int_e(0)),
                    },
                    Some(Type::I64),
                    loc.clone(),
                ),
                Expr::new(ExprKind::Assert(Ip::Bool(true)), Some(Type::Unit), loc.clone()),
                Expr::new(ExprKind::Unsafe(Box::new(unit_e.clone())), Some(Type::Unit), loc.clone()),
                Expr::new(
                    ExprKind::WithArena {
                        region: "r".into(),
                        body: Box::new(unit_e.clone()),
                    },
                    Some(Type::Unit),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::WithEpoch(Box::new(unit_e.clone())),
                    Some(Type::Unit),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::ActorSpawn {
                        actor_ref: KRef::local("Counter"),
                        inits: vec![int_e(0)],
                    },
                    Some(Type::Actor(KRef::local("Counter"))),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::ActorSend {
                        actor: Box::new(var_e("ac")),
                        msg: "inc".into(),
                        args: vec![int_e(1)],
                    },
                    Some(Type::Unit),
                    loc.clone(),
                ),
                Expr::new(
                    ExprKind::ActorAsk {
                        actor: Box::new(var_e("ac")),
                        msg: "get".into(),
                        args: Vec::new(),
                    },
                    Some(Type::I64),
                    loc.clone(),
                ),
            ]),
            Some(Type::I64),
            loc.clone(),
        );

        art.fns.push(DFn {
            name: "add".into(),
            forall: vec!["T".into()],
            send_tyvars: Vec::new(),
            linear_tyvars: Vec::new(),
            regions: vec!["r".into()],
            ghosts: vec![KGhost {
                name: "n".into(),
                ty: Type::U64,
            }],
            params: vec![KParam {
                name: "x".into(),
                mode: Mode::Owned,
                ty: Type::I64,
                scoped_to: None,
            }],
            ret_ty: Type::I64,
            borrow_from: None,
            requires: vec![Ip::Bool(true)],
            ensures: vec![Ip::Bool(true)],
            effects: vec![KRef::local("Fail")],
            body: rich_body,
            loc: loc.clone(),
            attrs: FnAttrs {
                inline: Some(InlineAttr::Always),
                cold: true,
                target: vec!["avx2".into()],
                cc: CallConv::Default,
                no_suspend: false,
            },
            derived_for: None,
        });

        art.exports_c.push(DExportC {
            name: "c_add".into(),
            params: vec![KParam {
                name: "x".into(),
                mode: Mode::Owned,
                ty: Type::I64,
                scoped_to: None,
            }],
            ret_ty: Type::I64,
            body: var_e("x"),
            loc: loc.clone(),
            attrs: FnAttrs {
                inline: Some(InlineAttr::Never),
                cold: false,
                target: Vec::new(),
                cc: CallConv::Default,
                no_suspend: false,
            },
        });

        art.imports_c.push(DImportC {
            name: "my_strlen".into(),
            c_name: "strlen".into(),
            params: vec![KParam {
                name: "p".into(),
                mode: Mode::Owned,
                ty: Type::Ptr(Box::new(Type::U8)),
                scoped_to: None,
            }],
            ret_ty: Type::U64,
            effects: Vec::new(),
            loc: loc.clone(),
            attrs: ImportCAttrs {
                nounwind: true,
                readonly: true,
                pure: false,
                alloc: false,
            },
        });

        art.actors.push(DActor {
            name: "Counter".into(),
            fields: vec![KField {
                name: "n".into(),
                ty: Type::I64,
                align: None,
                inline: false,
            }],
            handlers: vec![DActorOn {
                msg_name: "get".into(),
                params: Vec::new(),
                ret_ty: Type::I64,
                effects: Vec::new(),
                no_suspend: false,
                body: var_e("n"),
                loc: loc.clone(),
            }],
            loc: loc.clone(),
        });

        art.tests.push(DTest {
            name: "t1".into(),
            prop_param: None,
            deterministic: false,
            max_allocs: None,
            max_bytes: None,
            body: Expr::new(ExprKind::Bool(true), Some(Type::Bool), loc.clone()),
            loc: loc.clone(),
        });

        art.checked_obls.push(Obligation {
            goal: Ip::Cmp(
                IxCmpOp::Lt,
                Ix::Var("i".into(), 64, false),
                Ix::Var("n".into(), 64, false),
                false,
            ),
            facts: vec![Ip::Cmp(
                IxCmpOp::Eq,
                Ix::Var("i".into(), 64, false),
                Ix::Lit(0, 64),
                false,
            )],
            reason: "bounds check".into(),
            fn_name: "add".into(),
            loc: loc.clone(),
            deferred: false,
            outcome: ObligationOutcome::Proven,
            canon_key: String::new(),
            tier: ProofTier::Tier1,
            z3_ms: 0.0,
        });

        art.deferred_obls.push(Obligation {
            goal: Ip::Cmp(
                IxCmpOp::Ge,
                Ix::SizeOf(Box::new(Type::Var("T".into()))),
                Ix::Lit(1, 64),
                false,
            ),
            facts: Vec::new(),
            reason: "generic sizeof".into(),
            fn_name: "add".into(),
            loc: loc.clone(),
            deferred: true,
            outcome: ObligationOutcome::Pending,
            canon_key: String::new(),
            tier: ProofTier::Pending,
            z3_ms: 0.0,
        });

        art.audits.push(AuditEntry {
            kind: "unsafe-block".into(),
            detail: "used unsafe".into(),
            loc,
        });

        let sexpr = emit_module_artifact_sexpr(&art);
        assert!(sexpr.starts_with("#s(k-module-artifact \"/tmp/mod.rkt\" (\"/tmp/dep.rkt\") (Point add) "));
        assert!(sexpr.contains("#hasheq((nounwind? . #t) (readonly? . #t))"));
        assert!(sexpr.contains("#s(fn-attrs always #t (avx2))"));
        assert!(sexpr.contains("#s(fn-attrs never #f ())"));
        assert!(sexpr.contains("#s(k-obligation add_1 add ((i 64 #f) (n 64 #f))"));
        assert!(sexpr.contains("#s(k-obligation add_2 add () ()"));
        assert!(sexpr.contains("#s(k-audit unsafe-block \"used unsafe\""));
        assert!(sexpr.ends_with("\"z3 4.13.0\")"));
    }
}
