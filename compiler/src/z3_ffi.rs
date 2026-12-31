//! Zero-crate dynamic FFI to `libz3` (via POSIX `dlopen`) for in-process `QF_BV` proving,
//! with automatic fallback to the `z3` CLI executable (`z3 -in -smt2`) when `libz3` is not
//! dynamically loadable (e.g. Linux environments using `pip install z3-solver`).
//!
//! `libz3` (or `z3`) is loaded lazily on the first Tier-3 obligation miss, so builds with
//! 100% Tier-1/Tier-2 hits (and all `#lang bedrock/abi` builds) pay 0ms for Z3!
//!
//! `bedrockc` compiled to WebAssembly can do neither, so it uses `bitblast.rs` instead.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::io::{BufRead, BufReader, Write};
use std::os::raw::{c_char, c_int, c_uint, c_void};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::OnceLock;

use crate::kernel::ast::{Ip, Ix, IxBinOp, IxCastOp, IxCmpOp, IxUnOp, NoOvfOp};

#[repr(transparent)]
#[derive(Copy, Clone)]
struct Z3Config(*mut c_void);
#[repr(transparent)]
#[derive(Copy, Clone)]
struct Z3Context(*mut c_void);
#[repr(transparent)]
#[derive(Copy, Clone)]
struct Z3Params(*mut c_void);
#[repr(transparent)]
#[derive(Copy, Clone)]
struct Z3Symbol(*mut c_void);
#[repr(transparent)]
#[derive(Copy, Clone)]
struct Z3Sort(*mut c_void);
#[repr(transparent)]
#[derive(Copy, Clone)]
struct Z3Ast(*mut c_void);
#[repr(transparent)]
#[derive(Copy, Clone)]
struct Z3Solver(*mut c_void);
#[repr(transparent)]
#[derive(Copy, Clone)]
struct Z3Model(*mut c_void);

type Z3ErrorHandler = extern "C" fn(Z3Context, c_int);

const Z3_L_FALSE: c_int = -1;
#[allow(dead_code)]
const Z3_L_UNDEF: c_int = 0;
const Z3_L_TRUE: c_int = 1;

const RTLD_LAZY: c_int = 0x1;

use crate::dl::{dlopen, dlsym};

extern "C" fn silent_z3_error_handler(_ctx: Z3Context, _code: c_int) {
    // Prevent Z3's default error handler from calling exit(1); we check Z3_get_error_code instead.
}

#[allow(non_snake_case)]
struct Z3Api {
    Z3_get_version: unsafe extern "C" fn(*mut c_uint, *mut c_uint, *mut c_uint, *mut c_uint),
    Z3_mk_config: unsafe extern "C" fn() -> Z3Config,
    Z3_del_config: unsafe extern "C" fn(Z3Config),
    Z3_set_param_value: unsafe extern "C" fn(Z3Config, *const c_char, *const c_char),
    Z3_mk_context: unsafe extern "C" fn(Z3Config) -> Z3Context,
    Z3_del_context: unsafe extern "C" fn(Z3Context),
    Z3_set_error_handler: unsafe extern "C" fn(Z3Context, Z3ErrorHandler),
    Z3_get_error_code: unsafe extern "C" fn(Z3Context) -> c_int,
    Z3_mk_params: unsafe extern "C" fn(Z3Context) -> Z3Params,
    Z3_params_inc_ref: unsafe extern "C" fn(Z3Context, Z3Params),
    Z3_params_dec_ref: unsafe extern "C" fn(Z3Context, Z3Params),
    Z3_params_set_uint: unsafe extern "C" fn(Z3Context, Z3Params, Z3Symbol, c_uint),
    Z3_mk_string_symbol: unsafe extern "C" fn(Z3Context, *const c_char) -> Z3Symbol,
    Z3_mk_bv_sort: unsafe extern "C" fn(Z3Context, c_uint) -> Z3Sort,
    Z3_mk_const: unsafe extern "C" fn(Z3Context, Z3Symbol, Z3Sort) -> Z3Ast,
    Z3_mk_unsigned_int64: unsafe extern "C" fn(Z3Context, u64, Z3Sort) -> Z3Ast,
    Z3_mk_true: unsafe extern "C" fn(Z3Context) -> Z3Ast,
    Z3_mk_false: unsafe extern "C" fn(Z3Context) -> Z3Ast,
    Z3_mk_eq: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_not: unsafe extern "C" fn(Z3Context, Z3Ast) -> Z3Ast,
    Z3_mk_and: unsafe extern "C" fn(Z3Context, c_uint, *const Z3Ast) -> Z3Ast,
    Z3_mk_or: unsafe extern "C" fn(Z3Context, c_uint, *const Z3Ast) -> Z3Ast,
    Z3_mk_bvnot: unsafe extern "C" fn(Z3Context, Z3Ast) -> Z3Ast,
    Z3_mk_bvneg: unsafe extern "C" fn(Z3Context, Z3Ast) -> Z3Ast,
    Z3_mk_bvadd: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvsub: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvmul: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvand: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvor: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvxor: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvshl: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvlshr: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvashr: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvult: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvule: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvugt: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvuge: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvslt: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvsle: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvsgt: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvsge: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_extract: unsafe extern "C" fn(Z3Context, c_uint, c_uint, Z3Ast) -> Z3Ast,
    Z3_mk_zero_ext: unsafe extern "C" fn(Z3Context, c_uint, Z3Ast) -> Z3Ast,
    Z3_mk_sign_ext: unsafe extern "C" fn(Z3Context, c_uint, Z3Ast) -> Z3Ast,
    Z3_mk_bvadd_no_overflow: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast, bool) -> Z3Ast,
    Z3_mk_bvadd_no_underflow: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvsub_no_overflow: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_bvsub_no_underflow: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast, bool) -> Z3Ast,
    Z3_mk_bvmul_no_overflow: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast, bool) -> Z3Ast,
    Z3_mk_bvmul_no_underflow: unsafe extern "C" fn(Z3Context, Z3Ast, Z3Ast) -> Z3Ast,
    Z3_mk_solver_for_logic: unsafe extern "C" fn(Z3Context, Z3Symbol) -> Z3Solver,
    Z3_solver_inc_ref: unsafe extern "C" fn(Z3Context, Z3Solver),
    Z3_solver_dec_ref: unsafe extern "C" fn(Z3Context, Z3Solver),
    Z3_solver_set_params: unsafe extern "C" fn(Z3Context, Z3Solver, Z3Params),
    Z3_solver_assert: unsafe extern "C" fn(Z3Context, Z3Solver, Z3Ast),
    Z3_solver_check: unsafe extern "C" fn(Z3Context, Z3Solver) -> c_int,
    Z3_solver_get_model: unsafe extern "C" fn(Z3Context, Z3Solver) -> Z3Model,
    Z3_model_inc_ref: unsafe extern "C" fn(Z3Context, Z3Model),
    Z3_model_dec_ref: unsafe extern "C" fn(Z3Context, Z3Model),
    Z3_model_to_string: unsafe extern "C" fn(Z3Context, Z3Model) -> *const c_char,
}

unsafe impl Send for Z3Api {}
unsafe impl Sync for Z3Api {}

enum Z3Backend {
    Lib(Z3Api),
    Cli { exe: PathBuf, version: String },
    /// `bitblast.rs`, for `bedrockc` compiled to WebAssembly.
    Builtin,
}

static Z3_BACKEND: OnceLock<Result<Z3Backend, String>> = OnceLock::new();

fn discover_venv_libz3(z3_exe: &Path) -> Vec<String> {
    let mut out = Vec::new();
    // E.g. `/tmp/z3-venv/bin/z3` -> `/tmp/z3-venv/lib/python3.*/site-packages/z3/lib/libz3.{so,dylib}`
    if let Some(bin_dir) = z3_exe.parent() {
        if let Some(prefix) = bin_dir.parent() {
            let lib_dir = prefix.join("lib");
            if let Ok(entries) = std::fs::read_dir(&lib_dir) {
                for ent in entries.flatten() {
                    let p = ent.path();
                    let name = ent.file_name().to_string_lossy().to_string();
                    if name.starts_with("python") {
                        for libname in &["libz3.so", "libz3.dylib"] {
                            let cand = p.join("site-packages").join("z3").join("lib").join(libname);
                            if cand.is_file() {
                                out.push(cand.to_string_lossy().to_string());
                            }
                        }
                    }
                }
            }
            for libname in &["libz3.so", "libz3.so.4", "libz3.dylib"] {
                let cand = lib_dir.join(libname);
                if cand.is_file() {
                    out.push(cand.to_string_lossy().to_string());
                }
            }
        }
    }
    out
}

fn try_load_z3_api() -> Result<Z3Api, String> {
    if std::env::var("BEDROCK_Z3_CLI").as_deref() == Ok("1") {
        return Err("BEDROCK_Z3_CLI=1 forced CLI fallback".to_string());
    }
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(p) = std::env::var("BEDROCK_LIBZ3") {
        if !p.trim().is_empty() {
            candidates.push(p);
        }
    }
    // Check sibling lib directory of `z3` executable on PATH (handles pip/venv z3-solver on Linux CI!)
    if let Some(z3_exe) = crate::target::find_in_path("z3") {
        candidates.extend(discover_venv_libz3(&z3_exe));
    }
    #[cfg(target_os = "macos")]
    {
        candidates.push("/opt/homebrew/lib/libz3.dylib".to_string());
        candidates.push("/usr/local/lib/libz3.dylib".to_string());
        candidates.push("libz3.dylib".to_string());
    }
    #[cfg(not(target_os = "macos"))]
    {
        candidates.push("libz3.so".to_string());
        candidates.push("libz3.so.4".to_string());
        candidates.push("/usr/lib/x86_64-linux-gnu/libz3.so.4".to_string());
        candidates.push("/usr/lib/aarch64-linux-gnu/libz3.so.4".to_string());
    }

    let mut handle: *mut c_void = std::ptr::null_mut();
    for c in &candidates {
        if let Ok(cs) = CString::new(c.as_str()) {
            let h = unsafe { dlopen(cs.as_ptr(), RTLD_LAZY) };
            if !h.is_null() {
                handle = h;
                break;
            }
        }
    }
    if handle.is_null() {
        return Err(format!("could not load libz3 (tried {:?})", candidates));
    }

    macro_rules! sym {
        ($name:ident) => {{
            let cname = CString::new(stringify!($name)).unwrap();
            let ptr = unsafe { dlsym(handle, cname.as_ptr()) };
            if ptr.is_null() {
                return Err(format!("libz3 missing symbol {}", stringify!($name)));
            }
            unsafe { std::mem::transmute(ptr) }
        }};
    }

    Ok(Z3Api {
        Z3_get_version: sym!(Z3_get_version),
        Z3_mk_config: sym!(Z3_mk_config),
        Z3_del_config: sym!(Z3_del_config),
        Z3_set_param_value: sym!(Z3_set_param_value),
        Z3_mk_context: sym!(Z3_mk_context),
        Z3_del_context: sym!(Z3_del_context),
        Z3_set_error_handler: sym!(Z3_set_error_handler),
        Z3_get_error_code: sym!(Z3_get_error_code),
        Z3_mk_params: sym!(Z3_mk_params),
        Z3_params_inc_ref: sym!(Z3_params_inc_ref),
        Z3_params_dec_ref: sym!(Z3_params_dec_ref),
        Z3_params_set_uint: sym!(Z3_params_set_uint),
        Z3_mk_string_symbol: sym!(Z3_mk_string_symbol),
        Z3_mk_bv_sort: sym!(Z3_mk_bv_sort),
        Z3_mk_const: sym!(Z3_mk_const),
        Z3_mk_unsigned_int64: sym!(Z3_mk_unsigned_int64),
        Z3_mk_true: sym!(Z3_mk_true),
        Z3_mk_false: sym!(Z3_mk_false),
        Z3_mk_eq: sym!(Z3_mk_eq),
        Z3_mk_not: sym!(Z3_mk_not),
        Z3_mk_and: sym!(Z3_mk_and),
        Z3_mk_or: sym!(Z3_mk_or),
        Z3_mk_bvnot: sym!(Z3_mk_bvnot),
        Z3_mk_bvneg: sym!(Z3_mk_bvneg),
        Z3_mk_bvadd: sym!(Z3_mk_bvadd),
        Z3_mk_bvsub: sym!(Z3_mk_bvsub),
        Z3_mk_bvmul: sym!(Z3_mk_bvmul),
        Z3_mk_bvand: sym!(Z3_mk_bvand),
        Z3_mk_bvor: sym!(Z3_mk_bvor),
        Z3_mk_bvxor: sym!(Z3_mk_bvxor),
        Z3_mk_bvshl: sym!(Z3_mk_bvshl),
        Z3_mk_bvlshr: sym!(Z3_mk_bvlshr),
        Z3_mk_bvashr: sym!(Z3_mk_bvashr),
        Z3_mk_bvult: sym!(Z3_mk_bvult),
        Z3_mk_bvule: sym!(Z3_mk_bvule),
        Z3_mk_bvugt: sym!(Z3_mk_bvugt),
        Z3_mk_bvuge: sym!(Z3_mk_bvuge),
        Z3_mk_bvslt: sym!(Z3_mk_bvslt),
        Z3_mk_bvsle: sym!(Z3_mk_bvsle),
        Z3_mk_bvsgt: sym!(Z3_mk_bvsgt),
        Z3_mk_bvsge: sym!(Z3_mk_bvsge),
        Z3_mk_extract: sym!(Z3_mk_extract),
        Z3_mk_zero_ext: sym!(Z3_mk_zero_ext),
        Z3_mk_sign_ext: sym!(Z3_mk_sign_ext),
        Z3_mk_bvadd_no_overflow: sym!(Z3_mk_bvadd_no_overflow),
        Z3_mk_bvadd_no_underflow: sym!(Z3_mk_bvadd_no_underflow),
        Z3_mk_bvsub_no_overflow: sym!(Z3_mk_bvsub_no_overflow),
        Z3_mk_bvsub_no_underflow: sym!(Z3_mk_bvsub_no_underflow),
        Z3_mk_bvmul_no_overflow: sym!(Z3_mk_bvmul_no_overflow),
        Z3_mk_bvmul_no_underflow: sym!(Z3_mk_bvmul_no_underflow),
        Z3_mk_solver_for_logic: sym!(Z3_mk_solver_for_logic),
        Z3_solver_inc_ref: sym!(Z3_solver_inc_ref),
        Z3_solver_dec_ref: sym!(Z3_solver_dec_ref),
        Z3_solver_set_params: sym!(Z3_solver_set_params),
        Z3_solver_assert: sym!(Z3_solver_assert),
        Z3_solver_check: sym!(Z3_solver_check),
        Z3_solver_get_model: sym!(Z3_solver_get_model),
        Z3_model_inc_ref: sym!(Z3_model_inc_ref),
        Z3_model_dec_ref: sym!(Z3_model_dec_ref),
        Z3_model_to_string: sym!(Z3_model_to_string),
    })
}

fn load_backend() -> Result<&'static Z3Backend, String> {
    let res = Z3_BACKEND.get_or_init(|| {
        if cfg!(target_family = "wasm") {
            return Ok(Z3Backend::Builtin);
        }
        if let Ok(api) = try_load_z3_api() {
            return Ok(Z3Backend::Lib(api));
        }
        // Fallback to `z3` executable on PATH
        let exe = crate::target::find_in_path("z3")
            .or_else(|| {
                let p = PathBuf::from("/opt/homebrew/bin/z3");
                if p.is_file() { Some(p) } else { None }
            })
            .or_else(|| {
                let p = PathBuf::from("/usr/bin/z3");
                if p.is_file() { Some(p) } else { None }
            })
            .ok_or_else(|| {
                "could not load libz3 or find `z3` executable on PATH (set BEDROCK_LIBZ3 or install z3)"
                    .to_string()
            })?;
        let out = Command::new(&exe)
            .arg("--version")
            .output()
            .map_err(|e| format!("failed to run {} --version: {}", exe.display(), e))?;
        let ver = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .unwrap_or("Z3")
            .trim()
            .to_string();
        Ok(Z3Backend::Cli { exe, version: ver })
    });
    res.as_ref().map_err(|e| e.clone())
}

pub fn z3_version_string() -> Result<String, String> {
    match load_backend()? {
        Z3Backend::Lib(api) => {
            let (mut maj, mut min, mut bld, mut rev) = (0u32, 0u32, 0u32, 0u32);
            unsafe { (api.Z3_get_version)(&mut maj, &mut min, &mut bld, &mut rev) };
            Ok(if rev != 0 {
                format!("Z3 version {}.{}.{}.{}", maj, min, bld, rev)
            } else {
                format!("Z3 version {}.{}.{}", maj, min, bld)
            })
        }
        Z3Backend::Cli { version, .. } => Ok(version.clone()),
        Z3Backend::Builtin => Ok("bedrockc built-in QF_BV solver".to_string()),
    }
}

/// Short solver name for summaries.
pub const SOLVER_NAME: &str = if cfg!(target_family = "wasm") { "built-in solver" } else { "Z3" };

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Z3Verdict {
    Proven,
    Refuted(String),
    Unknown,
}

fn lit_fits_width(v: i128, w: u32, signed: bool) -> bool {
    if w >= 128 {
        return true;
    }
    if signed {
        let min = -(1i128 << (w - 1));
        let max = (1i128 << (w - 1)) - 1;
        v >= min && v <= max
    } else {
        v >= 0 && (v as u128) <= ((1u128 << w) - 1)
    }
}

pub fn ix_is_signed(ix: &Ix) -> bool {
    match ix {
        Ix::Var(_, _, s) => *s,
        Ix::Field(f) => f.signed,
        Ix::Lit(v, _) => *v < 0,
        Ix::Cast(IxCastOp::Sext, _, _, _) => true,
        Ix::Cast(_, _, _, _) => false,
        Ix::UnOp(_, a, _) => ix_is_signed(a),
        Ix::BinOp(_, l, r, _) => ix_is_signed(l) || ix_is_signed(r),
        Ix::SizeOf(_) => false,
    }
}

pub fn cmp_width(l: &Ix, r: &Ix, signed: bool) -> u32 {
    let lw = l.width();
    let rw = r.width();
    if lw == rw {
        return lw;
    }
    if let Ix::Lit(v, _) = r {
        if lit_fits_width(*v, lw, signed) {
            return lw;
        }
    }
    if let Ix::Lit(v, _) = l {
        if lit_fits_width(*v, rw, signed) {
            return rw;
        }
    }
    lw.max(rw)
}

/// Reusable per-thread Z3 QF_BV worker (in-process libz3, or persistent `z3 -in -smt2` subprocess).
pub enum Z3Worker {
    Lib(LibZ3Worker),
    Cli(CliZ3Worker),
    Builtin { rlimit: u32 },
}

pub struct LibZ3Worker {
    api: &'static Z3Api,
    rlimit: u32,
}

struct LibZ3Session {
    api: &'static Z3Api,
    ctx: Z3Context,
    solver: Z3Solver,
}

pub struct CliZ3Worker {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    rlimit: u32,
}

impl Z3Worker {
    pub fn new(rlimit: u32) -> Result<Self, String> {
        match load_backend()? {
            Z3Backend::Lib(api) => Ok(Z3Worker::Lib(LibZ3Worker::new(api, rlimit))),
            Z3Backend::Cli { exe, .. } => Ok(Z3Worker::Cli(CliZ3Worker::new(exe, rlimit)?)),
            Z3Backend::Builtin => Ok(Z3Worker::Builtin { rlimit }),
        }
    }

    pub fn check_obligation(&mut self, facts: &[Ip], goal: &Ip) -> Result<Z3Verdict, String> {
        match self {
            Z3Worker::Lib(w) => w.check_obligation(facts, goal),
            Z3Worker::Cli(w) => w.check_obligation(facts, goal),
            Z3Worker::Builtin { rlimit } => {
                crate::bitblast::check_obligation(facts, goal, *rlimit)
            }
        }
    }
}

impl LibZ3Worker {
    fn new(api: &'static Z3Api, rlimit: u32) -> Self {
        Self { api, rlimit }
    }

    fn check_obligation(&mut self, facts: &[Ip], goal: &Ip) -> Result<Z3Verdict, String> {
        // Fresh Z3_context + Z3_solver per obligation ensures deterministic SAT
        // heuristics and rlimit behavior across worker counts and query orders
        // (Z3_solver_reset retains context-level AST IDs and internal state).
        let mut session = LibZ3Session::new(self.api, self.rlimit);
        session.check_obligation(facts, goal)
    }
}

impl LibZ3Session {
    fn new(api: &'static Z3Api, rlimit: u32) -> Self {
        unsafe {
            let cfg = (api.Z3_mk_config)();
            let k_model = CString::new("model").unwrap();
            let v_true = CString::new("true").unwrap();
            (api.Z3_set_param_value)(cfg, k_model.as_ptr(), v_true.as_ptr());
            let ctx = (api.Z3_mk_context)(cfg);
            (api.Z3_del_config)(cfg);
            (api.Z3_set_error_handler)(ctx, silent_z3_error_handler);

            let qfbv = CString::new("QF_BV").unwrap();
            let logic_sym = (api.Z3_mk_string_symbol)(ctx, qfbv.as_ptr());
            let solver = (api.Z3_mk_solver_for_logic)(ctx, logic_sym);
            (api.Z3_solver_inc_ref)(ctx, solver);

            let params = (api.Z3_mk_params)(ctx);
            (api.Z3_params_inc_ref)(ctx, params);
            let k_rlimit = CString::new("rlimit").unwrap();
            let sym_rlimit = (api.Z3_mk_string_symbol)(ctx, k_rlimit.as_ptr());
            (api.Z3_params_set_uint)(ctx, params, sym_rlimit, rlimit);
            (api.Z3_solver_set_params)(ctx, solver, params);
            (api.Z3_params_dec_ref)(ctx, params);

            Self { api, ctx, solver }
        }
    }

    fn check_obligation(&mut self, facts: &[Ip], goal: &Ip) -> Result<Z3Verdict, String> {
        unsafe {
            let mut vars: HashMap<(String, u32), Z3Ast> = HashMap::new();
            let mut sorts: HashMap<u32, Z3Sort> = HashMap::new();

            for f in facts {
                let ast = self.build_ip(f, &mut vars, &mut sorts)?;
                (self.api.Z3_solver_assert)(self.ctx, self.solver, ast);
            }
            let g_ast = self.build_ip(goal, &mut vars, &mut sorts)?;
            let neg_g = (self.api.Z3_mk_not)(self.ctx, g_ast);
            (self.api.Z3_solver_assert)(self.ctx, self.solver, neg_g);

            let err = (self.api.Z3_get_error_code)(self.ctx);
            if err != 0 {
                return Err(format!("Z3 API error code {} while building obligation", err));
            }

            let status = (self.api.Z3_solver_check)(self.ctx, self.solver);
            match status {
                Z3_L_FALSE => Ok(Z3Verdict::Proven),
                Z3_L_TRUE => {
                    let m = (self.api.Z3_solver_get_model)(self.ctx, self.solver);
                    let cex = if !m.0.is_null() {
                        (self.api.Z3_model_inc_ref)(self.ctx, m);
                        let cstr = (self.api.Z3_model_to_string)(self.ctx, m);
                        let s = if cstr.is_null() {
                            "<unavailable>".to_string()
                        } else {
                            CStr::from_ptr(cstr)
                                .to_string_lossy()
                                .lines()
                                .map(|l| l.trim())
                                .filter(|l| !l.is_empty())
                                .map(|l| {
                                    if let Some((lhs, rhs)) = l.split_once("->") {
                                        let name = crate::kernel::ast::display_ix_key(
                                            lhs.trim().trim_matches('|'),
                                        );
                                        let val_s = rhs.trim();
                                        let parsed = if let Some(hex) = val_s.strip_prefix("#x") {
                                            u128::from_str_radix(hex.trim(), 16).ok()
                                        } else if let Some(bin) = val_s.strip_prefix("#b") {
                                            u128::from_str_radix(bin.trim(), 2).ok()
                                        } else {
                                            None
                                        };
                                        if let Some(u) = parsed {
                                            format!("{} = {}", name, u)
                                        } else {
                                            format!("{} = {}", name, val_s)
                                        }
                                    } else {
                                        l.to_string()
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        (self.api.Z3_model_dec_ref)(self.ctx, m);
                        s
                    } else {
                        "<unavailable>".to_string()
                    };
                    Ok(Z3Verdict::Refuted(cex))
                }
                _ => Ok(Z3Verdict::Unknown),
            }
        }
    }

    unsafe fn bv_sort(&self, width: u32, sorts: &mut HashMap<u32, Z3Sort>) -> Z3Sort {
        *sorts
            .entry(width)
            .or_insert_with(|| (self.api.Z3_mk_bv_sort)(self.ctx, width as c_uint))
    }

    unsafe fn coerce_bv(&self, ast: Z3Ast, from_w: u32, to_w: u32, signed: bool) -> Z3Ast {
        if from_w == to_w {
            ast
        } else if to_w > from_w {
            if signed {
                (self.api.Z3_mk_sign_ext)(self.ctx, (to_w - from_w) as c_uint, ast)
            } else {
                (self.api.Z3_mk_zero_ext)(self.ctx, (to_w - from_w) as c_uint, ast)
            }
        } else {
            (self.api.Z3_mk_extract)(self.ctx, (to_w - 1) as c_uint, 0, ast)
        }
    }

    unsafe fn build_ix(
        &self,
        ix: &Ix,
        target_w: Option<u32>,
        signed_hint: bool,
        vars: &mut HashMap<(String, u32), Z3Ast>,
        sorts: &mut HashMap<u32, Z3Sort>,
    ) -> Result<Z3Ast, String> {
        let raw_w = ix.width();
        let src_signed = ix_is_signed(ix) || signed_hint;
        let ast = match ix {
            Ix::Lit(val, w) => {
                let use_w = target_w.unwrap_or(*w);
                let sort = self.bv_sort(use_w, sorts);
                let u = if use_w >= 64 {
                    *val as u64
                } else {
                    (*val as u64) & ((1u64 << use_w) - 1)
                };
                return Ok((self.api.Z3_mk_unsigned_int64)(self.ctx, u, sort));
            }
            Ix::Var(name, w, _) => {
                let vkey = crate::kernel::ast::ix_var_key(name);
                let key = (vkey.clone(), *w);
                if let Some(&existing) = vars.get(&key) {
                    existing
                } else {
                    let sort = self.bv_sort(*w, sorts);
                    let cname =
                        CString::new(vkey.as_str()).unwrap_or_else(|_| CString::new("v").unwrap());
                    let sym = (self.api.Z3_mk_string_symbol)(self.ctx, cname.as_ptr());
                    let c = (self.api.Z3_mk_const)(self.ctx, sym, sort);
                    vars.insert(key, c);
                    c
                }
            }
            Ix::Field(f) => {
                let fname = crate::kernel::ast::ix_field_key(f);
                let key = (fname.clone(), f.width);
                if let Some(&existing) = vars.get(&key) {
                    existing
                } else {
                    let sort = self.bv_sort(f.width, sorts);
                    let cname =
                        CString::new(fname.as_str()).unwrap_or_else(|_| CString::new("v").unwrap());
                    let sym = (self.api.Z3_mk_string_symbol)(self.ctx, cname.as_ptr());
                    let c = (self.api.Z3_mk_const)(self.ctx, sym, sort);
                    vars.insert(key, c);
                    c
                }
            }
            Ix::BinOp(op, l, r, w) => {
                let la = self.build_ix(l, Some(*w), signed_hint, vars, sorts)?;
                let ra = self.build_ix(r, Some(*w), signed_hint, vars, sorts)?;
                match op {
                    IxBinOp::Add => (self.api.Z3_mk_bvadd)(self.ctx, la, ra),
                    IxBinOp::Sub => (self.api.Z3_mk_bvsub)(self.ctx, la, ra),
                    IxBinOp::Mul => (self.api.Z3_mk_bvmul)(self.ctx, la, ra),
                    IxBinOp::BitAnd => (self.api.Z3_mk_bvand)(self.ctx, la, ra),
                    IxBinOp::BitOr => (self.api.Z3_mk_bvor)(self.ctx, la, ra),
                    IxBinOp::BitXor => (self.api.Z3_mk_bvxor)(self.ctx, la, ra),
                    IxBinOp::Shl => (self.api.Z3_mk_bvshl)(self.ctx, la, ra),
                    IxBinOp::LShr => (self.api.Z3_mk_bvlshr)(self.ctx, la, ra),
                    IxBinOp::AShr => (self.api.Z3_mk_bvashr)(self.ctx, la, ra),
                }
            }
            Ix::UnOp(op, a, w) => {
                let aa = self.build_ix(a, Some(*w), signed_hint, vars, sorts)?;
                match op {
                    IxUnOp::BitNot => (self.api.Z3_mk_bvnot)(self.ctx, aa),
                    IxUnOp::Neg => (self.api.Z3_mk_bvneg)(self.ctx, aa),
                }
            }
            Ix::Cast(op, a, from_w, to_w) => {
                let aa = self.build_ix(a, Some(*from_w), matches!(op, IxCastOp::Sext), vars, sorts)?;
                match op {
                    IxCastOp::Zext => self.coerce_bv(aa, *from_w, *to_w, false),
                    IxCastOp::Sext => self.coerce_bv(aa, *from_w, *to_w, true),
                    IxCastOp::Trunc => self.coerce_bv(aa, *from_w, *to_w, false),
                }
            }
            Ix::SizeOf(_) => {
                return Err("unresolved symbolic sizeof reached Z3".to_string());
            }
        };
        if let Some(tw) = target_w {
            Ok(self.coerce_bv(ast, raw_w, tw, src_signed))
        } else {
            Ok(ast)
        }
    }

    unsafe fn build_ip(
        &self,
        ip: &Ip,
        vars: &mut HashMap<(String, u32), Z3Ast>,
        sorts: &mut HashMap<u32, Z3Sort>,
    ) -> Result<Z3Ast, String> {
        match ip {
            Ip::Bool(true) => Ok((self.api.Z3_mk_true)(self.ctx)),
            Ip::Bool(false) => Ok((self.api.Z3_mk_false)(self.ctx)),
            Ip::Cmp(op, l, r, signed) => {
                let w = cmp_width(l, r, *signed);
                let la = self.build_ix(l, Some(w), *signed, vars, sorts)?;
                let ra = self.build_ix(r, Some(w), *signed, vars, sorts)?;
                let ast = match (op, *signed) {
                    (IxCmpOp::Eq, _) => (self.api.Z3_mk_eq)(self.ctx, la, ra),
                    (IxCmpOp::Ne, _) => {
                        let eq = (self.api.Z3_mk_eq)(self.ctx, la, ra);
                        (self.api.Z3_mk_not)(self.ctx, eq)
                    }
                    (IxCmpOp::Lt, false) => (self.api.Z3_mk_bvult)(self.ctx, la, ra),
                    (IxCmpOp::Le, false) => (self.api.Z3_mk_bvule)(self.ctx, la, ra),
                    (IxCmpOp::Gt, false) => (self.api.Z3_mk_bvugt)(self.ctx, la, ra),
                    (IxCmpOp::Ge, false) => (self.api.Z3_mk_bvuge)(self.ctx, la, ra),
                    (IxCmpOp::Lt, true) => (self.api.Z3_mk_bvslt)(self.ctx, la, ra),
                    (IxCmpOp::Le, true) => (self.api.Z3_mk_bvsle)(self.ctx, la, ra),
                    (IxCmpOp::Gt, true) => (self.api.Z3_mk_bvsgt)(self.ctx, la, ra),
                    (IxCmpOp::Ge, true) => (self.api.Z3_mk_bvsge)(self.ctx, la, ra),
                };
                Ok(ast)
            }
            Ip::And(ps) => {
                if ps.is_empty() {
                    return Ok((self.api.Z3_mk_true)(self.ctx));
                }
                let mut args = Vec::with_capacity(ps.len());
                for p in ps {
                    args.push(self.build_ip(p, vars, sorts)?);
                }
                Ok((self.api.Z3_mk_and)(
                    self.ctx,
                    args.len() as c_uint,
                    args.as_ptr(),
                ))
            }
            Ip::Or(ps) => {
                if ps.is_empty() {
                    return Ok((self.api.Z3_mk_false)(self.ctx));
                }
                let mut args = Vec::with_capacity(ps.len());
                for p in ps {
                    args.push(self.build_ip(p, vars, sorts)?);
                }
                Ok((self.api.Z3_mk_or)(
                    self.ctx,
                    args.len() as c_uint,
                    args.as_ptr(),
                ))
            }
            Ip::Not(p) => {
                let pa = self.build_ip(p, vars, sorts)?;
                Ok((self.api.Z3_mk_not)(self.ctx, pa))
            }
            Ip::NoOvf(op, l, r, w, signed) => {
                let la = self.build_ix(l, Some(*w), *signed, vars, sorts)?;
                let ra = self.build_ix(r, Some(*w), *signed, vars, sorts)?;
                match (op, *signed) {
                    (NoOvfOp::Add, false) => {
                        Ok((self.api.Z3_mk_bvadd_no_overflow)(self.ctx, la, ra, false))
                    }
                    (NoOvfOp::Add, true) => {
                        let a = (self.api.Z3_mk_bvadd_no_overflow)(self.ctx, la, ra, true);
                        let b = (self.api.Z3_mk_bvadd_no_underflow)(self.ctx, la, ra);
                        let pair = [a, b];
                        Ok((self.api.Z3_mk_and)(self.ctx, 2, pair.as_ptr()))
                    }
                    (NoOvfOp::Sub, false) => {
                        Ok((self.api.Z3_mk_bvsub_no_underflow)(self.ctx, la, ra, false))
                    }
                    (NoOvfOp::Sub, true) => {
                        let a = (self.api.Z3_mk_bvsub_no_overflow)(self.ctx, la, ra);
                        let b = (self.api.Z3_mk_bvsub_no_underflow)(self.ctx, la, ra, true);
                        let pair = [a, b];
                        Ok((self.api.Z3_mk_and)(self.ctx, 2, pair.as_ptr()))
                    }
                    (NoOvfOp::Mul, false) => {
                        Ok((self.api.Z3_mk_bvmul_no_overflow)(self.ctx, la, ra, false))
                    }
                    (NoOvfOp::Mul, true) => {
                        let a = (self.api.Z3_mk_bvmul_no_overflow)(self.ctx, la, ra, true);
                        let b = (self.api.Z3_mk_bvmul_no_underflow)(self.ctx, la, ra);
                        let pair = [a, b];
                        Ok((self.api.Z3_mk_and)(self.ctx, 2, pair.as_ptr()))
                    }
                }
            }
        }
    }
}

impl Drop for LibZ3Session {
    fn drop(&mut self) {
        unsafe {
            (self.api.Z3_solver_dec_ref)(self.ctx, self.solver);
            (self.api.Z3_del_context)(self.ctx);
        }
    }
}

// ============================================================================
// Persistent `z3 -in -smt2` CLI Subprocess Fallback
// ============================================================================

impl CliZ3Worker {
    fn new(exe: &Path, rlimit: u32) -> Result<Self, String> {
        let mut child = Command::new(exe)
            .args(["-in", "-smt2"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to spawn {}: {}", exe.display(), e))?;
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Ok(Self {
            child,
            stdin,
            stdout,
            rlimit,
        })
    }

    fn check_obligation(&mut self, facts: &[Ip], goal: &Ip) -> Result<Z3Verdict, String> {
        let mut decls: BTreeMap<(String, u32), String> = BTreeMap::new();
        let mut used_syms: HashSet<String> = HashSet::new();
        let mut q = String::new();
        q.push_str("(reset)\n");
        q.push_str(&format!("(set-option :rlimit {})\n", self.rlimit));
        q.push_str("(set-logic QF_BV)\n");
        let mut asserts = Vec::new();
        for f in facts {
            asserts.push(smt2_ip(f, &mut decls, &mut used_syms)?);
        }
        let g = smt2_ip(goal, &mut decls, &mut used_syms)?;
        for ((_, w), sym) in &decls {
            q.push_str(&format!("(declare-const {} (_ BitVec {}))\n", sym, w));
        }
        for a in &asserts {
            q.push_str(&format!("(assert {})\n", a));
        }
        q.push_str(&format!("(assert (not {}))\n", g));
        q.push_str("(check-sat)\n");
        q.push_str("(echo \"__END__\")\n");

        self.stdin
            .write_all(q.as_bytes())
            .map_err(|e| format!("failed writing to z3 stdin: {}", e))?;
        self.stdin
            .flush()
            .map_err(|e| format!("failed flushing z3 stdin: {}", e))?;

        let mut verdict_line = String::new();
        loop {
            let mut line = String::new();
            let n = self
                .stdout
                .read_line(&mut line)
                .map_err(|e| format!("failed reading z3 stdout: {}", e))?;
            if n == 0 {
                return Err("z3 subprocess terminated unexpectedly".to_string());
            }
            let t = line.trim();
            if t == "__END__" {
                break;
            }
            if verdict_line.is_empty()
                && (matches!(t, "unsat" | "sat" | "unknown") || t.starts_with("(error"))
            {
                verdict_line = t.to_string();
            }
        }

        match verdict_line.as_str() {
            "unsat" => Ok(Z3Verdict::Proven),
            "sat" => {
                let _ = self.stdin.write_all(b"(get-model)\n(echo \"__MODEL_END__\")\n");
                let _ = self.stdin.flush();
                let mut m = Vec::new();
                loop {
                    let mut line = String::new();
                    if self.stdout.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let t = line.trim();
                    if t == "__MODEL_END__" {
                        break;
                    }
                    if !t.is_empty() {
                        m.push(t.to_string());
                    }
                }
                Ok(Z3Verdict::Refuted(m.join(" ")))
            }
            _ => Ok(Z3Verdict::Unknown),
        }
    }
}

impl Drop for CliZ3Worker {
    fn drop(&mut self) {
        let _ = self.stdin.write_all(b"(exit)\n");
        let _ = self.stdin.flush();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn smt2_coerce(expr: String, from_w: u32, to_w: u32, signed: bool) -> String {
    if from_w == to_w {
        expr
    } else if to_w > from_w {
        let ext = if signed { "sign_extend" } else { "zero_extend" };
        format!("((_ {} {}) {})", ext, to_w - from_w, expr)
    } else {
        format!("((_ extract {} 0) {})", to_w - 1, expr)
    }
}

fn smt2_ix(
    ix: &Ix,
    target_w: Option<u32>,
    signed_hint: bool,
    decls: &mut BTreeMap<(String, u32), String>,
    used_syms: &mut HashSet<String>,
) -> Result<String, String> {
    let raw_w = ix.width();
    let src_signed = ix_is_signed(ix) || signed_hint;
    let s = match ix {
        Ix::Lit(v, w) => {
            let uw = target_w.unwrap_or(*w);
            let u = if uw >= 128 {
                *v as u128
            } else {
                (*v as u128) & ((1u128 << uw) - 1)
            };
            return Ok(format!("(_ bv{} {})", u, uw));
        }
        Ix::Var(name, w, _) => {
            let vkey = crate::kernel::ast::ix_var_key(name);
            let key = (vkey.clone(), *w);
            if let Some(sym) = decls.get(&key) {
                sym.clone()
            } else {
                let sym = alloc_smt_sym(&vkey, *w, used_syms);
                decls.insert(key, sym.clone());
                sym
            }
        }
        Ix::Field(f) => {
            let fname = crate::kernel::ast::ix_field_key(f);
            let key = (fname.clone(), f.width);
            if let Some(sym) = decls.get(&key) {
                sym.clone()
            } else {
                let sym = alloc_smt_sym(&fname, f.width, used_syms);
                decls.insert(key, sym.clone());
                sym
            }
        }
        Ix::BinOp(op, l, r, w) => {
            let ls = smt2_ix(l, Some(*w), signed_hint, decls, used_syms)?;
            let rs = smt2_ix(r, Some(*w), signed_hint, decls, used_syms)?;
            let op_s = match op {
                IxBinOp::Add => "bvadd",
                IxBinOp::Sub => "bvsub",
                IxBinOp::Mul => "bvmul",
                IxBinOp::BitAnd => "bvand",
                IxBinOp::BitOr => "bvor",
                IxBinOp::BitXor => "bvxor",
                IxBinOp::Shl => "bvshl",
                IxBinOp::LShr => "bvlshr",
                IxBinOp::AShr => "bvashr",
            };
            format!("({} {} {})", op_s, ls, rs)
        }
        Ix::UnOp(op, a, w) => {
            let a_s = smt2_ix(a, Some(*w), signed_hint, decls, used_syms)?;
            let op_s = match op {
                IxUnOp::BitNot => "bvnot",
                IxUnOp::Neg => "bvneg",
            };
            format!("({} {})", op_s, a_s)
        }
        Ix::Cast(op, a, fw, tw) => {
            let a_s = smt2_ix(a, Some(*fw), matches!(op, IxCastOp::Sext), decls, used_syms)?;
            smt2_coerce(a_s, *fw, *tw, matches!(op, IxCastOp::Sext))
        }
        Ix::SizeOf(_) => return Err("unresolved symbolic sizeof reached Z3".to_string()),
    };
    if let Some(tw) = target_w {
        Ok(smt2_coerce(s, raw_w, tw, src_signed))
    } else {
        Ok(s)
    }
}

fn smt2_ip(
    ip: &Ip,
    decls: &mut BTreeMap<(String, u32), String>,
    used_syms: &mut HashSet<String>,
) -> Result<String, String> {
    match ip {
        Ip::Bool(true) => Ok("true".to_string()),
        Ip::Bool(false) => Ok("false".to_string()),
        Ip::Cmp(op, l, r, signed) => {
            let w = cmp_width(l, r, *signed);
            let ls = smt2_ix(l, Some(w), *signed, decls, used_syms)?;
            let rs = smt2_ix(r, Some(w), *signed, decls, used_syms)?;
            Ok(match (op, *signed) {
                (IxCmpOp::Eq, _) => format!("(= {} {})", ls, rs),
                (IxCmpOp::Ne, _) => format!("(not (= {} {}))", ls, rs),
                (IxCmpOp::Lt, false) => format!("(bvult {} {})", ls, rs),
                (IxCmpOp::Le, false) => format!("(bvule {} {})", ls, rs),
                (IxCmpOp::Gt, false) => format!("(bvugt {} {})", ls, rs),
                (IxCmpOp::Ge, false) => format!("(bvuge {} {})", ls, rs),
                (IxCmpOp::Lt, true) => format!("(bvslt {} {})", ls, rs),
                (IxCmpOp::Le, true) => format!("(bvsle {} {})", ls, rs),
                (IxCmpOp::Gt, true) => format!("(bvsgt {} {})", ls, rs),
                (IxCmpOp::Ge, true) => format!("(bvsge {} {})", ls, rs),
            })
        }
        Ip::And(ps) => {
            if ps.is_empty() {
                return Ok("true".to_string());
            }
            let parts: Result<Vec<_>, _> = ps.iter().map(|p| smt2_ip(p, decls, used_syms)).collect();
            Ok(format!("(and {})", parts?.join(" ")))
        }
        Ip::Or(ps) => {
            if ps.is_empty() {
                return Ok("false".to_string());
            }
            let parts: Result<Vec<_>, _> = ps.iter().map(|p| smt2_ip(p, decls, used_syms)).collect();
            Ok(format!("(or {})", parts?.join(" ")))
        }
        Ip::Not(p) => Ok(format!("(not {})", smt2_ip(p, decls, used_syms)?)),
        Ip::NoOvf(op, l, r, w, signed) => {
            let ls = smt2_ix(l, Some(*w), *signed, decls, used_syms)?;
            let rs = smt2_ix(r, Some(*w), *signed, decls, used_syms)?;
            // Encode exact bitvector overflow predicates in standard QF_BV
            let ext_w = *w + 1;
            let ext = if *signed { "sign_extend" } else { "zero_extend" };
            match (op, *signed) {
                (NoOvfOp::Add, false) => {
                    let le = format!("((_ zero_extend 1) {})", ls);
                    let re = format!("((_ zero_extend 1) {})", rs);
                    Ok(format!(
                        "(= ((_ extract {} {}) (bvadd {} {})) (_ bv0 1))",
                        w, w, le, re
                    ))
                }
                (NoOvfOp::Add, true) => {
                    let le = format!("((_ sign_extend 1) {})", ls);
                    let re = format!("((_ sign_extend 1) {})", rs);
                    let sum = format!("(bvadd {} {})", le, re);
                    let sum_ext = format!("((_ sign_extend 1) (bvadd {} {}))", ls, rs);
                    Ok(format!("(= {} {})", sum, sum_ext))
                }
                (NoOvfOp::Sub, false) => Ok(format!("(bvuge {} {})", ls, rs)),
                (NoOvfOp::Sub, true) => {
                    let le = format!("((_ sign_extend 1) {})", ls);
                    let re = format!("((_ sign_extend 1) {})", rs);
                    let diff = format!("(bvsub {} {})", le, re);
                    let diff_ext = format!("((_ sign_extend 1) (bvsub {} {}))", ls, rs);
                    Ok(format!("(= {} {})", diff, diff_ext))
                }
                (NoOvfOp::Mul, false) => {
                    let le = format!("((_ zero_extend {}) {})", w, ls);
                    let re = format!("((_ zero_extend {}) {})", w, rs);
                    Ok(format!(
                        "(= ((_ extract {} {}) (bvmul {} {})) (_ bv0 {}))",
                        2 * w - 1,
                        w,
                        le,
                        re,
                        w
                    ))
                }
                (NoOvfOp::Mul, true) => {
                    let _ = (ext_w, ext);
                    let le = format!("((_ sign_extend {}) {})", w, ls);
                    let re = format!("((_ sign_extend {}) {})", w, rs);
                    let prod = format!("(bvmul {} {})", le, re);
                    let prod_ext = format!("((_ sign_extend {}) (bvmul {} {}))", w, ls, rs);
                    Ok(format!("(= {} {})", prod, prod_ext))
                }
            }
        }
    }
}

fn is_smt_reserved(s: &str) -> bool {
    matches!(
        s,
        "and" | "or" | "not" | "xor" | "true" | "false" | "let" | "assert" | "forall" | "exists"
            | "as" | "par" | "match" | "div" | "mod" | "rem" | "abs" | "ite" | "select" | "store"
            | "concat" | "extract" | "repeat" | "zero_extend" | "sign_extend" | "rotate_left"
            | "rotate_right" | "Bool" | "Int" | "Real" | "BitVec" | "Array" | "check-sat"
            | "get-model" | "declare-const" | "declare-fun" | "define-fun" | "set-logic"
            | "set-option" | "exit" | "distinct" | "bvnot" | "bvneg" | "bvand" | "bvor" | "bvxor"
            | "bvadd" | "bvsub" | "bvmul" | "bvudiv" | "bvurem" | "bvsdiv" | "bvsrem" | "bvsmod"
            | "bvshl" | "bvlshr" | "bvashr" | "bvult" | "bvule" | "bvugt" | "bvuge" | "bvslt"
            | "bvsle" | "bvsgt" | "bvsge" | "bvnand" | "bvnor" | "bvxnor" | "bvcomp"
    ) || (s.starts_with("bv") && s[2..].bytes().next().map_or(false, |b| b.is_ascii_digit()))
}

fn alloc_smt_sym(raw: &str, width: u32, used: &mut HashSet<String>) -> String {
    let mut base: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '$') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if base.is_empty()
        || !base
            .bytes()
            .next()
            .map_or(false, |b| b.is_ascii_alphabetic() || b == b'_')
        || is_smt_reserved(&base)
    {
        base = format!("v_{}", base);
    }
    if used.insert(base.clone()) {
        return base;
    }
    let with_w = format!("{}_w{}", base, width);
    if used.insert(with_w.clone()) {
        return with_w;
    }
    let mut idx = 1usize;
    loop {
        let cand = format!("{}_{}", with_w, idx);
        if used.insert(cand.clone()) {
            return cand;
        }
        idx += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_libz3_fresh_context_determinism_under_tight_rlimit() {
        // Regression test: reusing a Z3_context across Z3_solver_reset calls causes
        // non-deterministic rlimit spikes on tight QF_BV obligations like sha256-transform-slice!.
        let off = Ix::Var("off".to_string(), 64, false);
        let blen = Ix::Var("blen".to_string(), 64, false);
        let i = Ix::Var("i".to_string(), 64, false);
        let pos = Ix::Var("pos".to_string(), 64, false);
        let facts = vec![
            Ip::Cmp(IxCmpOp::Le, off.clone(), blen.clone(), false),
            Ip::Cmp(
                IxCmpOp::Ge,
                Ix::BinOp(IxBinOp::Sub, Box::new(blen.clone()), Box::new(off.clone()), 64),
                Ix::Lit(64, 64),
                false,
            ),
            Ip::Cmp(IxCmpOp::Le, i.clone(), Ix::Lit(16, 64), false),
            Ip::Cmp(IxCmpOp::Lt, i.clone(), Ix::Lit(16, 64), false),
            Ip::Cmp(
                IxCmpOp::Eq,
                pos.clone(),
                Ix::BinOp(
                    IxBinOp::Add,
                    Box::new(off),
                    Box::new(Ix::BinOp(
                        IxBinOp::Mul,
                        Box::new(i),
                        Box::new(Ix::Lit(4, 64)),
                        64,
                    )),
                    64,
                ),
                false,
            ),
        ];
        let goal = Ip::Cmp(
            IxCmpOp::Le,
            pos,
            Ix::BinOp(IxBinOp::Sub, Box::new(blen), Box::new(Ix::Lit(4, 64)), 64),
            false,
        );
        let Ok(mut w) = Z3Worker::new(500_000) else {
            return; // skip if z3 is unavailable in unit-test environment
        };
        for iter in 0..8 {
            let v = w.check_obligation(&facts, &goal).unwrap();
            assert_eq!(
                v,
                Z3Verdict::Proven,
                "expected deterministic Proven on iteration {}",
                iter
            );
        }
    }
}
