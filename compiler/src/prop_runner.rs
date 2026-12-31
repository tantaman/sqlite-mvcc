//! Property testing runner, deterministic 3-stage shrinker, multi-signal coverage-guided
//! Deterministic Simulation Testing (DST) fuzzer, AST wrapper synthesis, and native C
//! test-harness emitter for `bedrockc test`.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::kernel::ast::{
    Callee, DExportC, DFn, DImportC, DTest, Expr, ExprKind, FnAttrs, ImportCAttrs, Ix, KDrop,
    KParam, KRef, LetBinding, LetKind, Mode, Type,
};
use crate::kernel::core_interp::{InterpOptions, InterpResult, InterpSession, InterpVal};
use crate::kernel::core_ir::{CoreProg, CoreType};
use crate::sexpr::Loc;

pub const PROP_MAX_CHOICES: usize = 2048;
pub const PROP_MAX_SHRINK_EVALS: usize = 4096;
const PROP_MAX_SHRINK_PASSES: usize = 16;
const PROP_CORPUS_CAP: usize = 4096;

#[derive(Clone, Debug)]
pub enum PropFuzzMode {
    Iters(u64),
    DurationMs(u64),
}

#[derive(Clone, Debug)]
pub enum PropReplay {
    Seed(u64),
    Tape(Vec<u64>),
}

#[derive(Clone, Debug)]
pub struct PropRunConfig {
    pub root_seed_override: Option<u64>,
    pub seeds: u64,
    pub fuzz: Option<PropFuzzMode>,
    pub replay: Option<PropReplay>,
    pub trace: bool,
    pub corpus_dir: Option<PathBuf>,
    pub fuzz_jobs: usize,
    pub verbose: bool,
}

#[derive(Clone, Debug)]
pub struct PropTestReport {
    pub passed: bool,
    pub fail_msg: Option<String>,
    pub info_lines: Vec<String>,
}

// ============================================================================
// CLI Parsers, Seed Mixing, Swarm Mask, & Tape Hex Encoding
// ============================================================================

pub fn parse_u64_dec_or_hex(s: &str, flag: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid hex integer for {}: `{}`", flag, s))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|_| format!("invalid integer for {}: `{}`", flag, s))
    }
}

pub fn parse_fuzz_mode(s: &str) -> Result<PropFuzzMode, String> {
    let trimmed = s.trim();
    if let Some(ms_str) = trimmed.strip_suffix("ms") {
        let n: u64 = ms_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid --fuzz duration `{}`", s))?;
        if n == 0 {
            return Err("--fuzz duration must be > 0".to_string());
        }
        return Ok(PropFuzzMode::DurationMs(n));
    }
    if let Some(sec_str) = trimmed.strip_suffix('s') {
        let n: u64 = sec_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid --fuzz duration `{}`", s))?;
        if n == 0 {
            return Err("--fuzz duration must be > 0".to_string());
        }
        return Ok(PropFuzzMode::DurationMs(n.saturating_mul(1000)));
    }
    if let Some(min_str) = trimmed.strip_suffix('m') {
        let n: u64 = min_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid --fuzz duration `{}`", s))?;
        if n == 0 {
            return Err("--fuzz duration must be > 0".to_string());
        }
        return Ok(PropFuzzMode::DurationMs(n.saturating_mul(60_000)));
    }
    let n: u64 = trimmed
        .parse()
        .map_err(|_| format!("invalid --fuzz value `{}` (expected <N> or <N>s)", s))?;
    if n == 0 {
        return Err("--fuzz iteration count must be > 0".to_string());
    }
    Ok(PropFuzzMode::Iters(n))
}

pub fn decode_tape_hex(raw: &str) -> Result<Vec<u64>, String> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix("tape:").unwrap_or(trimmed).trim();
    let hex = stripped
        .strip_prefix("0x")
        .or_else(|| stripped.strip_prefix("0X"))
        .unwrap_or(stripped);
    if hex.len() % 16 != 0 {
        return Err(format!(
            "invalid tape hex length {} (must be a multiple of 16 hex chars per u64)",
            hex.len()
        ));
    }
    let mut words = Vec::with_capacity(hex.len() / 16);
    let bytes = hex.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let mut le = [0u8; 8];
        for b in &mut le {
            let hi = hex_nibble(bytes[i])
                .ok_or_else(|| format!("invalid hex digit in tape `{}`", raw))?;
            let lo = hex_nibble(bytes[i + 1])
                .ok_or_else(|| format!("invalid hex digit in tape `{}`", raw))?;
            *b = (hi << 4) | lo;
            i += 2;
        }
        words.push(u64::from_le_bytes(le));
    }
    Ok(words)
}

pub fn parse_replay_spec(s: &str) -> Result<PropReplay, String> {
    let trimmed = s.trim();
    if let Some(raw_hex) = trimmed.strip_prefix("seed:") {
        let hex = raw_hex
            .trim()
            .strip_prefix("0x")
            .or_else(|| raw_hex.trim().strip_prefix("0X"))
            .unwrap_or(raw_hex.trim());
        let seed = u64::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid --replay seed hex `{}`", s))?;
        return Ok(PropReplay::Seed(seed));
    }
    if let Some(raw_hex) = trimmed.strip_prefix("tape:") {
        let words = decode_tape_hex(raw_hex)
            .map_err(|e| format!("invalid --replay `{}`: {}", s, e))?;
        return Ok(PropReplay::Tape(words));
    }
    Err(format!(
        "invalid --replay `{}` (expected `seed:<HEX>` or `tape:<HEX>`)",
        s
    ))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn encode_tape_hex(words: &[u64]) -> String {
    let mut s = String::with_capacity(words.len() * 16);
    for &w in words {
        for b in w.to_le_bytes() {
            let _ = write!(&mut s, "{:02x}", b);
        }
    }
    s
}

#[inline]
pub fn prop_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Deterministic 64-bit swarm feature mask for `bedrock_dst_swarm_mask()`.
/// Returns `u64::MAX` on tape replay, and on seeded trials produces ~25% all-enabled
/// and ~75% sparse/medium/dense non-zero masks derived deterministically from `seed`.
#[inline]
pub fn compute_swarm_mask(seed: u64, replaying: bool) -> u64 {
    if replaying {
        return u64::MAX;
    }
    let r0 = prop_splitmix64(seed ^ 0x57A2_4D15_C0DE_BEEF);
    if (r0 & 3) == 0 {
        return u64::MAX;
    }
    let r1 = prop_splitmix64(r0);
    let bit = 1u64 << (r0 & 63);
    let mask = match (r0 >> 2) & 3 {
        0 => {
            let r2 = prop_splitmix64(r1);
            let r3 = prop_splitmix64(r2);
            (r1 & r2 & r3) | bit
        }
        1 => {
            let r2 = prop_splitmix64(r1);
            (r1 & r2) | bit
        }
        2 => r1 | bit,
        _ => {
            let r2 = prop_splitmix64(r1);
            (r1 | r2) | bit
        }
    };
    if mask == 0 {
        1
    } else {
        mask
    }
}

pub fn default_prop_seed(test_name: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in test_name.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    prop_splitmix64(h ^ 0xB3D2_0C50_9209_5EED)
}

pub fn effective_root_seed(cfg: &PropRunConfig, test_name: &str) -> u64 {
    cfg.root_seed_override
        .unwrap_or_else(|| default_prop_seed(test_name))
}

#[inline]
fn afl_bucket(c: u8) -> u8 {
    match c {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        4..=7 => 8,
        8..=15 => 16,
        16..=31 => 32,
        32..=127 => 64,
        128..=255 => 128,
    }
}

fn sanitize_test_filename(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("test");
    }
    out
}

fn load_corpus_dir(dir: &Path) -> Result<Vec<Vec<u64>>, String> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut paths: Vec<PathBuf> = Vec::new();
    let rd = std::fs::read_dir(dir)
        .map_err(|e| format!("failed to read --corpus-dir `{}`: {}", dir.display(), e))?;
    for ent in rd {
        let ent = ent.map_err(|e| e.to_string())?;
        let p = ent.path();
        if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
            if !fname.starts_with('.') && fname.ends_with(".tape") && p.is_file() {
                paths.push(p);
            }
        }
    }
    paths.sort();
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        if let Ok(content) = std::fs::read_to_string(&p) {
            if let Ok(mut words) = decode_tape_hex(&content) {
                words.truncate(PROP_MAX_CHOICES);
                out.push(words);
            }
        }
    }
    Ok(out)
}

fn save_corpus_tape(dir: &Path, test_name: &str, tag: &str, words: &[u64]) {
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let h = hash_tape(words);
    let safe = sanitize_test_filename(test_name);
    let final_path = dir.join(format!("{}_{}_{:016x}.tape", safe, tag, h));
    if final_path.exists() {
        return;
    }
    let tmp_path = dir.join(format!(".tmp_{}_{:016x}.tape", std::process::id(), h));
    let mut content = encode_tape_hex(words);
    content.push('\n');
    if std::fs::write(&tmp_path, content.as_bytes()).is_ok() {
        let _ = std::fs::rename(&tmp_path, &final_path);
    }
}

// ============================================================================
// AST Wrapper Synthesis for Parameterized `define-test` / `define-dst`
// ============================================================================

pub fn make_alloc_stats_imports(loc: &Loc) -> Vec<DImportC> {
    let u64_ty = Type::Int(64, false);
    vec![
        DImportC {
            name: "__bedrock_test_alloc_stats_reset".into(),
            c_name: "bedrock_alloc_stats_reset".into(),
            params: Vec::new(),
            ret_ty: Type::Unit,
            effects: Vec::new(),
            loc: loc.clone(),
            attrs: ImportCAttrs::default(),
        },
        DImportC {
            name: "__bedrock_test_alloc_stats_count".into(),
            c_name: "bedrock_alloc_stats_count".into(),
            params: Vec::new(),
            ret_ty: u64_ty.clone(),
            effects: Vec::new(),
            loc: loc.clone(),
            attrs: ImportCAttrs::default(),
        },
        DImportC {
            name: "__bedrock_test_alloc_stats_bytes".into(),
            c_name: "bedrock_alloc_stats_bytes".into(),
            params: Vec::new(),
            ret_ty: u64_ty,
            effects: Vec::new(),
            loc: loc.clone(),
            attrs: ImportCAttrs::default(),
        },
    ]
}

pub fn make_actor_sim_imports(loc: &Loc) -> Vec<DImportC> {
    let u64_ty = Type::Int(64, false);
    vec![
        DImportC {
            name: "__bedrock_test_actor_sim_begin".into(),
            c_name: "bedrock_actor_sim_begin".into(),
            params: vec![KParam {
                name: "seed".into(),
                mode: Mode::Owned,
                ty: u64_ty,
                scoped_to: None,
            }],
            ret_ty: Type::Unit,
            effects: Vec::new(),
            loc: loc.clone(),
            attrs: ImportCAttrs::default(),
        },
        DImportC {
            name: "__bedrock_test_actor_sim_end".into(),
            c_name: "bedrock_actor_sim_end".into(),
            params: Vec::new(),
            ret_ty: Type::Unit,
            effects: Vec::new(),
            loc: loc.clone(),
            attrs: ImportCAttrs::default(),
        },
    ]
}

/// Synthesize:
///   1. A helper `DFn` `__bedrock_prop_body_{run_idx}([param : (Mut Tape)]) -> <body_ty>`
///      containing the user's test body verbatim (preserving early `return`s and local drops).
///   2. A `DExportC` wrapper `__bedrock_test_{run_idx}` taking `(seed, replaying, replay,
///      rlen, trace, out_choices, out_span_starts, out_span_lens, cap, out_nc, out_ns,
///      out_allocs, out_bytes) -> i32`, which builds `Tape`, resets alloc counters, runs
///      the test body, records alloc stats, exports choices & spans, drops `Tape`, and
///      returns `1=PASS, 0=FAIL, 2=DISCARD, 3=OVERRUN`.
pub fn synthesize_prop_test_wrapper(
    entry_mod_path: &str,
    run_idx: usize,
    test: &DTest,
    prop_param: &KParam,
    enable_actor_sim: bool,
) -> Result<(DFn, DExportC, String), String> {
    let prop_mod_path = match &prop_param.ty {
        Type::Struct(r, _) => r.mod_path.as_deref().ok_or_else(|| {
            format!(
                "internal error: Tape type in define-test `{}` has no module path",
                test.name
            )
        })?,
        other => {
            return Err(format!(
                "internal error: expected Tape struct type in define-test `{}`, got {}",
                test.name, other
            ))
        }
    };

    let loc = test.loc.clone();
    let ty_u64 = Type::Int(64, false);
    let ty_i32 = Type::Int(32, true);
    let tape_ty = prop_param.ty.clone();
    let body_fn_name = format!("__bedrock_prop_body_{}", run_idx);
    let body_ret_ty = test.body.ty_ref().clone();

    let body_fn = DFn {
        name: body_fn_name.clone(),
        forall: Vec::new(),
        send_tyvars: Vec::new(),
        linear_tyvars: Vec::new(),
        regions: Vec::new(),
        ghosts: Vec::new(),
        params: vec![prop_param.clone()],
        ret_ty: body_ret_ty.clone(),
        borrow_from: None,
        requires: Vec::new(),
        ensures: Vec::new(),
        effects: Vec::new(),
        body: test.body.clone(),
        loc: loc.clone(),
        attrs: FnAttrs::default(),
        derived_for: None,
    };

    let slice_rlen_ty = Type::Slice(
        Box::new(ty_u64.clone()),
        Box::new(Ix::Var("rlen".into(), 64, false)),
    );
    let slice_cap_ty = Type::Slice(
        Box::new(ty_u64.clone()),
        Box::new(Ix::Var("cap".into(), 64, false)),
    );

    let var_e = |name: &str, ty: Type| {
        Expr::new(
            ExprKind::Var {
                name: name.to_string(),
                top_ref: None,
            },
            Some(ty),
            loc.clone(),
        )
    };
    let call_e = |mod_path: &str, fn_name: &str, args: Vec<Expr>, ret_ty: Type| {
        Expr::new(
            ExprKind::Call {
                callee: Callee::TopLevel(KRef::qualified(mod_path, fn_name)),
                type_args: Vec::new(),
                ghost_args: Vec::new(),
                args,
            },
            Some(ret_ty),
            loc.clone(),
        )
    };

    let init_call = call_e(
        prop_mod_path,
        "tape-init-from-runner",
        vec![
            var_e("seed", ty_u64.clone()),
            var_e("replaying", ty_u64.clone()),
            var_e("replay", slice_rlen_ty.clone()),
            var_e("rlen", ty_u64.clone()),
            var_e("cap", ty_u64.clone()),
            var_e("trace", ty_u64.clone()),
        ],
        tape_ty.clone(),
    );

    let reset_call = call_e(
        entry_mod_path,
        "__bedrock_test_alloc_stats_reset",
        Vec::new(),
        Type::Unit,
    );

    let body_call = call_e(
        entry_mod_path,
        &body_fn_name,
        vec![var_e("__prop_tape", tape_ty.clone())],
        body_ret_ty.clone(),
    );

    let ok_expr = if body_ret_ty == Type::Bool {
        body_call
    } else {
        Expr::new(
            ExprKind::Begin(vec![
                body_call,
                Expr::new(ExprKind::Bool(true), Some(Type::Bool), loc.clone()),
            ]),
            Some(Type::Bool),
            loc.clone(),
        )
    };

    let set_allocs = Expr::new(
        ExprKind::Prim {
            op: "mut-set!".into(),
            type_arg: None,
            order: None,
            args: vec![
                var_e("out_allocs", ty_u64.clone()),
                call_e(
                    entry_mod_path,
                    "__bedrock_test_alloc_stats_count",
                    Vec::new(),
                    ty_u64.clone(),
                ),
            ],
        },
        Some(Type::Unit),
        loc.clone(),
    );

    let set_bytes = Expr::new(
        ExprKind::Prim {
            op: "mut-set!".into(),
            type_arg: None,
            order: None,
            args: vec![
                var_e("out_bytes", ty_u64.clone()),
                call_e(
                    entry_mod_path,
                    "__bedrock_test_alloc_stats_bytes",
                    Vec::new(),
                    ty_u64.clone(),
                ),
            ],
        },
        Some(Type::Unit),
        loc.clone(),
    );

    let export_call = call_e(
        prop_mod_path,
        "tape-export-results",
        vec![
            var_e("__prop_tape", tape_ty.clone()),
            var_e("__prop_ok", Type::Bool),
            var_e("out_choices", slice_cap_ty.clone()),
            var_e("out_span_starts", slice_cap_ty.clone()),
            var_e("out_span_lens", slice_cap_ty.clone()),
            var_e("cap", ty_u64.clone()),
            var_e("out_nc", ty_u64.clone()),
            var_e("out_ns", ty_u64.clone()),
        ],
        ty_i32.clone(),
    );

    let mut post_body_exprs = Vec::new();
    if enable_actor_sim {
        post_body_exprs.push(call_e(
            entry_mod_path,
            "__bedrock_test_actor_sim_end",
            Vec::new(),
            Type::Unit,
        ));
    }
    post_body_exprs.push(set_allocs);
    post_body_exprs.push(set_bytes);
    post_body_exprs.push(export_call);

    let inner_let = Expr::new(
        ExprKind::Let {
            bindings: vec![LetBinding {
                name: "__prop_ok".into(),
                mode: Mode::Owned,
                ty_ann: Some(Type::Bool),
                init: ok_expr,
            }],
            kind: LetKind::Sequential,
            body: Box::new(Expr::new(
                ExprKind::Begin(post_body_exprs),
                Some(ty_i32.clone()),
                loc.clone(),
            )),
            drops: Vec::new(),
        },
        Some(ty_i32.clone()),
        loc.clone(),
    );

    let mut pre_body_exprs = Vec::new();
    if enable_actor_sim {
        let sim_seed_call = call_e(
            prop_mod_path,
            "prop-draw!",
            vec![
                var_e("__prop_tape", tape_ty.clone()),
                Expr::new(
                    ExprKind::Int(u64::MAX as i128),
                    Some(ty_u64.clone()),
                    loc.clone(),
                ),
            ],
            ty_u64.clone(),
        );
        pre_body_exprs.push(call_e(
            entry_mod_path,
            "__bedrock_test_actor_sim_begin",
            vec![sim_seed_call],
            Type::Unit,
        ));
    }
    pre_body_exprs.push(reset_call);
    pre_body_exprs.push(inner_let);

    let wrapper_body = Expr::new(
        ExprKind::Let {
            bindings: vec![LetBinding {
                name: "__prop_tape".into(),
                mode: Mode::Owned,
                ty_ann: Some(tape_ty.clone()),
                init: init_call,
            }],
            kind: LetKind::Sequential,
            body: Box::new(Expr::new(
                ExprKind::Begin(pre_body_exprs),
                Some(ty_i32.clone()),
                loc.clone(),
            )),
            drops: vec![KDrop {
                var_name: "__prop_tape".into(),
                ty: tape_ty,
                loc: loc.clone(),
            }],
        },
        Some(ty_i32.clone()),
        loc.clone(),
    );

    let export_c = DExportC {
        name: format!("__bedrock_test_{}", run_idx),
        params: vec![
            KParam {
                name: "seed".into(),
                mode: Mode::Owned,
                ty: ty_u64.clone(),
                scoped_to: None,
            },
            KParam {
                name: "replaying".into(),
                mode: Mode::Owned,
                ty: ty_u64.clone(),
                scoped_to: None,
            },
            KParam {
                name: "replay".into(),
                mode: Mode::Ref,
                ty: slice_rlen_ty,
                scoped_to: None,
            },
            KParam {
                name: "rlen".into(),
                mode: Mode::Owned,
                ty: ty_u64.clone(),
                scoped_to: None,
            },
            KParam {
                name: "trace".into(),
                mode: Mode::Owned,
                ty: ty_u64.clone(),
                scoped_to: None,
            },
            KParam {
                name: "out_choices".into(),
                mode: Mode::Mut,
                ty: slice_cap_ty.clone(),
                scoped_to: None,
            },
            KParam {
                name: "out_span_starts".into(),
                mode: Mode::Mut,
                ty: slice_cap_ty.clone(),
                scoped_to: None,
            },
            KParam {
                name: "out_span_lens".into(),
                mode: Mode::Mut,
                ty: slice_cap_ty,
                scoped_to: None,
            },
            KParam {
                name: "cap".into(),
                mode: Mode::Owned,
                ty: ty_u64.clone(),
                scoped_to: None,
            },
            KParam {
                name: "out_nc".into(),
                mode: Mode::Mut,
                ty: ty_u64.clone(),
                scoped_to: None,
            },
            KParam {
                name: "out_ns".into(),
                mode: Mode::Mut,
                ty: ty_u64.clone(),
                scoped_to: None,
            },
            KParam {
                name: "out_allocs".into(),
                mode: Mode::Mut,
                ty: ty_u64.clone(),
                scoped_to: None,
            },
            KParam {
                name: "out_bytes".into(),
                mode: Mode::Mut,
                ty: ty_u64,
                scoped_to: None,
            },
        ],
        ret_ty: ty_i32,
        body: wrapper_body,
        loc,
        attrs: FnAttrs::default(),
    };

    Ok((body_fn, export_c, body_fn_name))
}

// ============================================================================
// Core IR Interpreter Property/DST Runner, 3-Stage Shrinker, & Coverage Fuzzer
// ============================================================================

#[derive(Clone, Debug)]
enum PropOutcomeKind {
    Pass,
    Fail(String),
    AllocFail(String),
    Trap(String),
    Discard,
    Overrun,
}

impl PropOutcomeKind {
    fn is_failure(&self) -> bool {
        matches!(
            self,
            PropOutcomeKind::Fail(_) | PropOutcomeKind::AllocFail(_) | PropOutcomeKind::Trap(_)
        )
    }

    fn failure_text(&self) -> String {
        match self {
            PropOutcomeKind::Fail(s) => s.clone(),
            PropOutcomeKind::AllocFail(s) => format!("ALLOC_FAIL ({})", s),
            PropOutcomeKind::Trap(s) => format!("TRAP: {}", s),
            PropOutcomeKind::Pass => "pass".to_string(),
            PropOutcomeKind::Discard => "discard".to_string(),
            PropOutcomeKind::Overrun => "overrun".to_string(),
        }
    }
}

#[derive(Clone, Debug)]
struct PropEval {
    kind: PropOutcomeKind,
    choices: Vec<u64>,
    spans: Vec<(u64, u64)>,
    dst_events: Vec<(u64, u64, String, i64, i64)>,
}

struct CampaignCov {
    virgin_edges: Vec<u8>,
    global_cmp_best: Vec<u8>,
    global_state_map: Vec<u8>,
    global_max: HashMap<u64, u64>,
    global_min: HashMap<u64, u64>,
    cmp_dict: Vec<u64>,
    cmp_dict_set: HashSet<u64>,
    cmp_pairs: Vec<(u64, u64)>,
    unique_edges: u64,
    cmp_sites: u64,
    unique_states: u64,
    execs: u64,
}

impl CampaignCov {
    fn new() -> Self {
        Self {
            virgin_edges: vec![0u8; 65536],
            global_cmp_best: vec![0u8; 4096],
            global_state_map: vec![0u8; 16384],
            global_max: HashMap::new(),
            global_min: HashMap::new(),
            cmp_dict: Vec::new(),
            cmp_dict_set: HashSet::new(),
            cmp_pairs: Vec::new(),
            unique_edges: 0,
            cmp_sites: 0,
            unique_states: 0,
            execs: 0,
        }
    }

    fn record_cmp_operand(&mut self, v: u64) {
        if v <= 1 {
            return;
        }
        if self.cmp_dict_set.insert(v) {
            if self.cmp_dict.len() < 256 {
                self.cmp_dict.push(v);
            } else {
                let slot = (self.execs as usize) & 255;
                self.cmp_dict_set.remove(&self.cmp_dict[slot]);
                self.cmp_dict[slot] = v;
            }
        }
    }

    /// Evaluate all 5 novelty signals from the most recent interpreter trial.
    /// Returns a positive novelty energy weight iff at least one signal strictly improved.
    fn score_and_merge(&mut self, sess: &InterpSession<'_>) -> u32 {
        let mut novelty: u32 = 0;

        // 1. AFL++ log2 edge-hit buckets
        let cov = sess.cov_map();
        if cov.len() == 65536 {
            for (i, &c) in cov.iter().enumerate() {
                if c == 0 {
                    continue;
                }
                let b = afl_bucket(c);
                let v = self.virgin_edges[i];
                if (b & !v) != 0 {
                    if v == 0 {
                        self.unique_edges += 1;
                        novelty = novelty.saturating_add(32);
                    } else {
                        novelty = novelty.saturating_add(8);
                    }
                    self.virgin_edges[i] = v | b;
                }
            }
        }

        // 2. Comparison-distance progress + CmpLog auto-dictionary / I2S operand capture
        let cmp = sess.cmp_map();
        if cmp.len() == 4096 {
            for (i, &s) in cmp.iter().enumerate() {
                if s > self.global_cmp_best[i] {
                    if self.global_cmp_best[i] == 0 {
                        self.cmp_sites += 1;
                    }
                    let delta = (s - self.global_cmp_best[i]) as u32;
                    self.global_cmp_best[i] = s;
                    novelty = novelty.saturating_add(24 + delta * 2);
                }
            }
        }
        if !sess.cmp_log().is_empty() {
            for &(a, b) in sess.cmp_log() {
                self.record_cmp_operand(a);
                self.record_cmp_operand(b);
                if self.cmp_pairs.len() < 128 {
                    self.cmp_pairs.push((a, b));
                } else {
                    let slot = (self.execs as usize) & 127;
                    self.cmp_pairs[slot] = (a, b);
                }
            }
        }

        // 3. Protocol state coverage (`bedrock_dst_state`)
        let states = sess.dst_state_map();
        if states.len() == 16384 {
            for (i, &s) in states.iter().enumerate() {
                if s != 0 && self.global_state_map[i] == 0 {
                    self.global_state_map[i] = 1;
                    self.unique_states += 1;
                    novelty = novelty.saturating_add(40);
                }
            }
        }

        // 4. Watermarks (`bedrock_dst_maximize` / `bedrock_dst_minimize`)
        for (&site, &val) in sess.dst_max_map() {
            match self.global_max.get_mut(&site) {
                Some(best) => {
                    if val > *best {
                        *best = val;
                        novelty = novelty.saturating_add(32);
                    }
                }
                None => {
                    self.global_max.insert(site, val);
                    novelty = novelty.saturating_add(32);
                }
            }
        }
        for (&site, &val) in sess.dst_min_map() {
            match self.global_min.get_mut(&site) {
                Some(best) => {
                    if val < *best {
                        *best = val;
                        novelty = novelty.saturating_add(32);
                    }
                }
                None => {
                    self.global_min.insert(site, val);
                    novelty = novelty.saturating_add(32);
                }
            }
        }

        // 5. New SOMETIMES / REACHABLE hit
        if sess.dst_new_hit_trial() {
            novelty = novelty.saturating_add(64);
        }

        novelty
    }

    fn summary_line(&self, corpus_len: usize, sess: &InterpSession<'_>) -> String {
        let total_sites = sess.dst_expected().len();
        let hit_sites = sess
            .dst_expected()
            .keys()
            .filter(|id| sess.dst_seen_true().contains(id))
            .count();
        format!(
            "  Coverage: edges={} cmp={} states={} corpus={} execs={} sometimes={}/{}",
            self.unique_edges,
            self.cmp_sites,
            self.unique_states,
            corpus_len,
            self.execs,
            hit_sites,
            total_sites
        )
    }
}

#[derive(Clone, Debug)]
struct CorpusEntry {
    hash: u64,
    choices: Vec<u64>,
    spans: Vec<(u64, u64)>,
    energy: u32,
    discovered_iter: u64,
    fuzz_count: u32,
}

impl CorpusEntry {
    fn effective_score(&self, cur_iter: u64) -> u64 {
        let recency_bonus = if cur_iter.saturating_sub(self.discovered_iter) < 256 {
            2u64
        } else {
            1u64
        };
        let denom = (self.choices.len() as u64 + 8) * (1 + (self.fuzz_count as u64) / 4);
        ((self.energy as u64).max(1) * 1024 * recency_bonus) / denom.max(1)
    }
}

fn read_u64_le(sess: &InterpSession<'_>, addr: u64) -> Result<u64, String> {
    let bs = sess.read_bytes(addr, 8)?;
    let arr: [u8; 8] = bs
        .try_into()
        .map_err(|_| "internal error: short u64 read".to_string())?;
    Ok(u64::from_le_bytes(arr))
}

fn read_u64_vec(sess: &InterpSession<'_>, addr: u64, len: usize) -> Result<Vec<u64>, String> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let bs = sess.read_bytes(addr, len * 8)?;
    let mut out = Vec::with_capacity(len);
    for chunk in bs.chunks_exact(8) {
        let arr: [u8; 8] = chunk.try_into().unwrap();
        out.push(u64::from_le_bytes(arr));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn eval_prop_trial_interp(
    sess: &mut InterpSession<'_>,
    cname: &str,
    seed: u64,
    replaying: bool,
    replay: &[u64],
    trace: bool,
    max_allocs: Option<u64>,
    max_bytes: Option<u64>,
) -> Result<PropEval, String> {
    sess.reset();
    sess.set_dst_trace(trace);
    sess.set_dst_swarm_mask(compute_swarm_mask(seed, replaying));

    let rlen = replay.len();
    let mut replay_bytes = Vec::with_capacity(rlen.max(1) * 8);
    if replay.is_empty() {
        replay_bytes.extend_from_slice(&0u64.to_le_bytes());
    } else {
        for &w in replay {
            replay_bytes.extend_from_slice(&w.to_le_bytes());
        }
    }
    let replay_ptr = sess.alloc_bytes(replay_bytes.len(), 8, &replay_bytes)?;
    let cap_bytes = PROP_MAX_CHOICES * 8;
    let out_choices_ptr = sess.alloc_bytes(cap_bytes, 8, &[])?;
    let out_span_starts_ptr = sess.alloc_bytes(cap_bytes, 8, &[])?;
    let out_span_lens_ptr = sess.alloc_bytes(cap_bytes, 8, &[])?;
    let out_nc_ptr = sess.alloc_bytes(8, 8, &[])?;
    let out_ns_ptr = sess.alloc_bytes(8, 8, &[])?;
    let out_allocs_ptr = sess.alloc_bytes(8, 8, &[])?;
    let out_bytes_ptr = sess.alloc_bytes(8, 8, &[])?;

    let args = [
        InterpVal::Int(seed as i128, CoreType::I64),
        InterpVal::Int(if replaying { 1 } else { 0 }, CoreType::I64),
        InterpVal::Ptr(replay_ptr),
        InterpVal::Int(rlen as i128, CoreType::I64),
        InterpVal::Int(if trace { 1 } else { 0 }, CoreType::I64),
        InterpVal::Ptr(out_choices_ptr),
        InterpVal::Ptr(out_span_starts_ptr),
        InterpVal::Ptr(out_span_lens_ptr),
        InterpVal::Int(PROP_MAX_CHOICES as i128, CoreType::I64),
        InterpVal::Ptr(out_nc_ptr),
        InterpVal::Ptr(out_ns_ptr),
        InterpVal::Ptr(out_allocs_ptr),
        InterpVal::Ptr(out_bytes_ptr),
    ];

    match sess.call(cname, &args)? {
        InterpResult::Trap(msg) => {
            let dst_events = if trace {
                sess.dst_events().to_vec()
            } else {
                Vec::new()
            };
            let kind = match sess.take_dst_assert_fail() {
                Some(am) => PropOutcomeKind::Fail(am),
                None => PropOutcomeKind::Trap(msg),
            };
            Ok(PropEval {
                kind,
                choices: replay.to_vec(),
                spans: Vec::new(),
                dst_events,
            })
        }
        InterpResult::Values(vs) => {
            let rc = match vs.first() {
                Some(InterpVal::Int(n, _)) => *n as i32,
                _ => 0,
            };
            let nc = (read_u64_le(sess, out_nc_ptr)? as usize).min(PROP_MAX_CHOICES);
            let ns = (read_u64_le(sess, out_ns_ptr)? as usize).min(PROP_MAX_CHOICES);
            let allocs = read_u64_le(sess, out_allocs_ptr)?;
            let bytes = read_u64_le(sess, out_bytes_ptr)?;
            let choices = read_u64_vec(sess, out_choices_ptr, nc)?;
            let sstarts = read_u64_vec(sess, out_span_starts_ptr, ns)?;
            let slens = read_u64_vec(sess, out_span_lens_ptr, ns)?;
            let spans: Vec<(u64, u64)> = sstarts.into_iter().zip(slens).collect();
            let dst_events = if trace {
                sess.dst_events().to_vec()
            } else {
                Vec::new()
            };

            let kind = if let Some(am) = sess.take_dst_assert_fail() {
                PropOutcomeKind::Fail(am)
            } else {
                match rc {
                    2 => PropOutcomeKind::Discard,
                    3 => PropOutcomeKind::Overrun,
                    0 => PropOutcomeKind::Fail("test returned #f".to_string()),
                    1 => {
                        if let Some(lim) = max_allocs {
                            if allocs > lim {
                                PropOutcomeKind::AllocFail(format!(
                                    "got {} allocs, limit {}",
                                    allocs, lim
                                ))
                            } else if let Some(blim) = max_bytes {
                                if bytes > blim {
                                    PropOutcomeKind::AllocFail(format!(
                                        "got {} bytes, limit {}",
                                        bytes, blim
                                    ))
                                } else {
                                    PropOutcomeKind::Pass
                                }
                            } else {
                                PropOutcomeKind::Pass
                            }
                        } else if let Some(blim) = max_bytes {
                            if bytes > blim {
                                PropOutcomeKind::AllocFail(format!(
                                    "got {} bytes, limit {}",
                                    bytes, blim
                                ))
                            } else {
                                PropOutcomeKind::Pass
                            }
                        } else {
                            PropOutcomeKind::Pass
                        }
                    }
                    other => PropOutcomeKind::Fail(format!("unexpected test status {}", other)),
                }
            };

            Ok(PropEval {
                kind,
                choices,
                spans,
                dst_events,
            })
        }
    }
}

fn check_dst_vacuity_interp(sess: &InterpSession<'_>) -> Option<String> {
    let mut unreached: Vec<(u64, &str)> = Vec::new();
    for (&site_id, &(_, ref name)) in sess.dst_expected() {
        if !sess.dst_seen_true().contains(&site_id) {
            unreached.push((site_id, name.as_str()));
        }
    }
    if unreached.is_empty() {
        return None;
    }
    unreached.sort_by(|a, b| a.1.cmp(b.1).then(a.0.cmp(&b.0)));
    let names: Vec<&str> = unreached.into_iter().map(|(_, n)| n).collect();
    Some(format!(
        "dst vacuity failure: unreached sometimes/reachable site(s): {}",
        names.join(", ")
    ))
}

fn is_strictly_better_tape(cand: &[u64], best: &[u64]) -> bool {
    cand.len() < best.len() || (cand.len() == best.len() && cand < best)
}

fn valid_spans(spans: &[(u64, u64)], nc: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for &(s, l) in spans {
        let su = s as usize;
        let lu = l as usize;
        if lu > 0 && su.checked_add(lu).is_some_and(|e| e <= nc) {
            out.push((su, lu));
        }
    }
    out
}

fn shrink_prop_interp(
    sess: &mut InterpSession<'_>,
    cname: &str,
    mut best: PropEval,
    max_allocs: Option<u64>,
    max_bytes: Option<u64>,
) -> Result<PropEval, String> {
    let mut evals = 0usize;

    let mut try_cand =
        |best: &mut PropEval, evals: &mut usize, cand: &[u64]| -> Result<bool, String> {
            if *evals >= PROP_MAX_SHRINK_EVALS {
                return Ok(false);
            }
            *evals += 1;
            let ev = eval_prop_trial_interp(
                sess, cname, 0, true, cand, false, max_allocs, max_bytes,
            )?;
            if ev.kind.is_failure() && is_strictly_better_tape(&ev.choices, &best.choices) {
                *best = ev;
                return Ok(true);
            }
            Ok(false)
        };

    for _pass in 0..PROP_MAX_SHRINK_PASSES {
        if evals >= PROP_MAX_SHRINK_EVALS {
            break;
        }
        let mut progressed = false;

        // Stage 1: Span deletion (ddmin over recorded `(span_start, span_len)` spans)
        let mut spans = valid_spans(&best.spans, best.choices.len());
        if !spans.is_empty() {
            let mut chunk = spans.len().div_ceil(2).max(1);
            while chunk >= 1 && !spans.is_empty() && evals < PROP_MAX_SHRINK_EVALS {
                let mut idx = 0usize;
                while idx < spans.len() && evals < PROP_MAX_SHRINK_EVALS {
                    let end = (idx + chunk).min(spans.len());
                    let nc = best.choices.len();
                    let mut mask = vec![false; nc];
                    for &(s, l) in &spans[idx..end] {
                        for m in &mut mask[s..(s + l).min(nc)] {
                            *m = true;
                        }
                    }
                    let cand: Vec<u64> = best
                        .choices
                        .iter()
                        .enumerate()
                        .filter(|&(k, _)| !mask[k])
                        .map(|(_, &v)| v)
                        .collect();
                    if cand.len() < nc && try_cand(&mut best, &mut evals, &cand)? {
                        progressed = true;
                        spans = valid_spans(&best.spans, best.choices.len());
                        if spans.is_empty() {
                            break;
                        }
                        if chunk > spans.len() {
                            chunk = spans.len();
                        }
                        continue;
                    }
                    idx += chunk;
                }
                if chunk <= 1 {
                    break;
                }
                chunk /= 2;
            }
        }

        // Stage 2: Choice deletion & suffix truncation (ddmin over raw choices)
        if !best.choices.is_empty() && evals < PROP_MAX_SHRINK_EVALS {
            if try_cand(&mut best, &mut evals, &[])? {
                progressed = true;
            }
        }
        if !best.choices.is_empty() && evals < PROP_MAX_SHRINK_EVALS {
            let mut chunk = (best.choices.len() / 2).max(1);
            while chunk >= 1 && !best.choices.is_empty() && evals < PROP_MAX_SHRINK_EVALS {
                let mut idx = 0usize;
                while idx < best.choices.len() && evals < PROP_MAX_SHRINK_EVALS {
                    let nc = best.choices.len();
                    let end = (idx + chunk).min(nc);
                    let mut cand = Vec::with_capacity(nc - (end - idx));
                    cand.extend_from_slice(&best.choices[..idx]);
                    cand.extend_from_slice(&best.choices[end..]);
                    if try_cand(&mut best, &mut evals, &cand)? {
                        progressed = true;
                        if best.choices.is_empty() {
                            break;
                        }
                        if chunk > best.choices.len() {
                            chunk = best.choices.len();
                        }
                        continue;
                    }
                    idx += chunk;
                }
                if chunk <= 1 {
                    break;
                }
                chunk /= 2;
            }
        }

        // Stage 3: Binary search each remaining `choice[i]` toward `0`
        let mut i = 0usize;
        while i < best.choices.len() && evals < PROP_MAX_SHRINK_EVALS {
            let cur = best.choices[i];
            if cur == 0 {
                i += 1;
                continue;
            }
            let mut cand = best.choices.clone();
            cand[i] = 0;
            if try_cand(&mut best, &mut evals, &cand)? {
                progressed = true;
                i += 1;
                continue;
            }
            let mut lo: u64 = 0;
            let mut hi: u64 = if i < best.choices.len() {
                best.choices[i]
            } else {
                break;
            };
            while hi > lo + 1 && evals < PROP_MAX_SHRINK_EVALS {
                let mid = lo + (hi - lo) / 2;
                let mut cand2 = best.choices.clone();
                if i >= cand2.len() {
                    break;
                }
                cand2[i] = mid;
                if try_cand(&mut best, &mut evals, &cand2)? {
                    progressed = true;
                    if i >= best.choices.len() {
                        break;
                    }
                    hi = best.choices[i];
                    if hi <= lo {
                        break;
                    }
                } else {
                    lo = mid;
                }
            }
            i += 1;
        }

        if !progressed {
            break;
        }
    }

    Ok(best)
}

fn hash_tape(words: &[u64]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ (words.len() as u64);
    for &w in words {
        h = prop_splitmix64(h ^ w);
    }
    h
}

const FUZZ_EDGE_CONSTANTS: &[u64] = &[
    0,
    1,
    2,
    3,
    5,
    6,
    7,
    8,
    15,
    16,
    17,
    31,
    32,
    63,
    64,
    127,
    128,
    255,
    256,
    65535,
    u32::MAX as u64,
    i64::MAX as u64,
    i64::MIN as u64,
    u64::MAX,
];

fn select_corpus_index(corpus: &mut [CorpusEntry], cur_iter: u64, rng: &mut u64) -> usize {
    let n = corpus.len();
    if n <= 1 {
        if n == 1 {
            corpus[0].fuzz_count = corpus[0].fuzz_count.saturating_add(1);
        }
        return 0;
    }
    let mut next_u64 = || -> u64 {
        *rng = prop_splitmix64(*rng);
        *rng
    };
    // 40% frontier focus on the most recently discovered entries, otherwise tournament of 4
    let pick = next_u64() % 5;
    if pick < 2 {
        let win = n.min(8);
        let idx = n - 1 - ((next_u64() as usize) % win);
        corpus[idx].fuzz_count = corpus[idx].fuzz_count.saturating_add(1);
        return idx;
    }
    let mut best_idx = (next_u64() as usize) % n;
    let mut best_score = corpus[best_idx].effective_score(cur_iter);
    for _ in 0..3 {
        let cand = (next_u64() as usize) % n;
        let sc = corpus[cand].effective_score(cur_iter);
        if sc > best_score {
            best_score = sc;
            best_idx = cand;
        }
    }
    corpus[best_idx].fuzz_count = corpus[best_idx].fuzz_count.saturating_add(1);
    best_idx
}

fn apply_single_mutation(
    op: u64,
    out: &mut Vec<u64>,
    spans: &[(usize, usize)],
    corpus: &[CorpusEntry],
    cmp_dict: &[u64],
    cmp_pairs: &[(u64, u64)],
    rng: &mut u64,
) {
    let mut next_u64 = || -> u64 {
        *rng = prop_splitmix64(*rng);
        *rng
    };
    match op {
        0 => {
            // Op 0: bit-width-aware word bit-flip / +/-delta / byte-xor
            if !out.is_empty() {
                let k = (next_u64() as usize) % out.len();
                let cur = out[k];
                let width_bits: u64 = if cur <= 0xFFFF && (next_u64() & 3) != 0 {
                    16
                } else if cur <= 0xFFFF_FFFF && (next_u64() & 3) != 0 {
                    32
                } else {
                    64
                };
                let sub = next_u64() % 5;
                match sub {
                    0 => {
                        let bit = next_u64() % width_bits;
                        out[k] ^= 1u64 << bit;
                    }
                    1 => {
                        let delta = (next_u64() & 31).wrapping_add(1);
                        out[k] = out[k].wrapping_add(delta);
                    }
                    2 => {
                        let delta = (next_u64() & 31).wrapping_add(1);
                        out[k] = out[k].wrapping_sub(delta);
                    }
                    3 => {
                        let max_bytes = (width_bits / 8).max(1);
                        let shift = (next_u64() % max_bytes) * 8;
                        let mask = (next_u64() & 0xFF) << shift;
                        out[k] ^= mask;
                    }
                    _ => {
                        let max_halves = (width_bits / 16).max(1);
                        let shift = (next_u64() % max_halves) * 16;
                        let delta = (next_u64() & 0xFFFF).wrapping_add(1) << shift;
                        if (next_u64() & 1) == 0 {
                            out[k] = out[k].wrapping_add(delta);
                        } else {
                            out[k] = out[k].wrapping_sub(delta);
                        }
                    }
                }
            } else {
                out.push(next_u64());
            }
        }
        1 => {
            // Op 1: I2S / CmpLog dictionary / interesting edge constant substitution
            if !out.is_empty() && !cmp_pairs.is_empty() && (next_u64() & 1) == 0 {
                // Direct Input-to-State (I2S): if out[k] matches a logged cmp operand, replace with peer!
                let k = (next_u64() as usize) % out.len();
                let v = out[k];
                for &(a, b) in cmp_pairs {
                    if v == a {
                        out[k] = match next_u64() % 3 {
                            0 => b,
                            1 => b.wrapping_add(1),
                            _ => b.wrapping_sub(1),
                        };
                        return;
                    } else if v == b {
                        out[k] = match next_u64() % 3 {
                            0 => a,
                            1 => a.wrapping_add(1),
                            _ => a.wrapping_sub(1),
                        };
                        return;
                    }
                }
            }
            let val = if !cmp_dict.is_empty() && (next_u64() & 1) == 0 {
                let d = cmp_dict[(next_u64() as usize) % cmp_dict.len()];
                match next_u64() & 3 {
                    0 => d.wrapping_add(1),
                    1 => d.wrapping_sub(1),
                    _ => d,
                }
            } else {
                FUZZ_EDGE_CONSTANTS[(next_u64() as usize) % FUZZ_EDGE_CONSTANTS.len()]
            };
            if !out.is_empty() && (next_u64() & 3) != 0 {
                let k = (next_u64() as usize) % out.len();
                out[k] = val;
            } else if out.len() < PROP_MAX_CHOICES {
                let pos = if out.is_empty() {
                    0
                } else {
                    (next_u64() as usize) % (out.len() + 1)
                };
                out.insert(pos, val);
            }
        }
        2 => {
            // Op 2: span deletion (cleanly remove one whole `prop-span` slice)
            if !spans.is_empty() {
                let (s, l) = spans[(next_u64() as usize) % spans.len()];
                if s + l <= out.len() {
                    out.drain(s..s + l);
                    return;
                }
            }
            if !out.is_empty() {
                let k = (next_u64() as usize) % out.len();
                let del = 1 + ((next_u64() as usize) % (out.len() - k).min(4));
                out.drain(k..k + del);
            }
        }
        3 => {
            // Op 3: span duplication (duplicate one whole `prop-span` slice)
            if !spans.is_empty() {
                let (s, l) = spans[(next_u64() as usize) % spans.len()];
                if s + l <= out.len() && out.len() + l <= PROP_MAX_CHOICES {
                    let slice: Vec<u64> = out[s..s + l].to_vec();
                    let insert_at = if (next_u64() & 1) == 0 {
                        s + l
                    } else {
                        spans[(next_u64() as usize) % spans.len()].0.min(out.len())
                    };
                    out.splice(insert_at..insert_at, slice);
                    return;
                }
            }
            if !out.is_empty() && out.len() < PROP_MAX_CHOICES {
                let k = (next_u64() as usize) % out.len();
                let cnt = (1 + ((next_u64() as usize) % (out.len() - k).min(4)))
                    .min(PROP_MAX_CHOICES - out.len());
                let slice: Vec<u64> = out[k..k + cnt].to_vec();
                out.splice(k + cnt..k + cnt, slice);
            }
        }
        4 => {
            // Op 4: span swap (swap two non-overlapping `prop-span` slices to reorder ops)
            if spans.len() >= 2 {
                let i = (next_u64() as usize) % spans.len();
                let j = (next_u64() as usize) % spans.len();
                let (a, b) = if spans[i].0 <= spans[j].0 {
                    (spans[i], spans[j])
                } else {
                    (spans[j], spans[i])
                };
                if a.0 + a.1 <= b.0 && b.0 + b.1 <= out.len() {
                    let mut swapped = Vec::with_capacity(out.len());
                    swapped.extend_from_slice(&out[..a.0]);
                    swapped.extend_from_slice(&out[b.0..b.0 + b.1]);
                    swapped.extend_from_slice(&out[a.0 + a.1..b.0]);
                    swapped.extend_from_slice(&out[a.0..a.0 + a.1]);
                    swapped.extend_from_slice(&out[b.0 + b.1..]);
                    *out = swapped;
                    return;
                }
            }
            if out.len() >= 2 {
                let a = (next_u64() as usize) % out.len();
                let b = (next_u64() as usize) % out.len();
                out.swap(a, b);
            }
        }
        _ => {
            // Op 5: span-aligned splice (crossover two corpus tapes at span boundaries)
            let other = &corpus[(next_u64() as usize) % corpus.len()];
            let cut1 = if !spans.is_empty() && (next_u64() & 3) != 0 {
                let (s, l) = spans[(next_u64() as usize) % spans.len()];
                if (next_u64() & 1) == 0 {
                    s.min(out.len())
                } else {
                    (s + l).min(out.len())
                }
            } else if out.is_empty() {
                0
            } else {
                (next_u64() as usize) % (out.len() + 1)
            };
            let ospans = valid_spans(&other.spans, other.choices.len());
            let cut2 = if !ospans.is_empty() && (next_u64() & 3) != 0 {
                let (s, l) = ospans[(next_u64() as usize) % ospans.len()];
                if (next_u64() & 1) == 0 {
                    s.min(other.choices.len())
                } else {
                    (s + l).min(other.choices.len())
                }
            } else if other.choices.is_empty() {
                0
            } else {
                (next_u64() as usize) % (other.choices.len() + 1)
            };
            let mut spliced =
                Vec::with_capacity((cut1 + (other.choices.len() - cut2)).min(PROP_MAX_CHOICES));
            spliced.extend_from_slice(&out[..cut1]);
            for &w in &other.choices[cut2..] {
                if spliced.len() >= PROP_MAX_CHOICES {
                    break;
                }
                spliced.push(w);
            }
            *out = spliced;
        }
    }
}

fn mutate_tape_structural(
    corpus: &mut [CorpusEntry],
    cmp_dict: &[u64],
    cmp_pairs: &[(u64, u64)],
    cur_iter: u64,
    rng: &mut u64,
) -> Vec<u64> {
    let base_idx = select_corpus_index(corpus, cur_iter, rng);
    let mut out = corpus[base_idx].choices.clone();
    let spans = valid_spans(&corpus[base_idx].spans, out.len());

    *rng = prop_splitmix64(*rng);
    let op = if spans.is_empty() {
        // Favor word/dict/havoc ops when tape has no structural spans
        match *rng % 10 {
            0..=3 => 0,
            4..=6 => 1,
            7 => 5,
            8 => 2,
            _ => 6,
        }
    } else {
        *rng % 7
    };
    if op < 6 {
        apply_single_mutation(op, &mut out, &spans, corpus, cmp_dict, cmp_pairs, rng);
    } else {
        // Op 6: havoc — stack 2..=6 mutations to escape local minima
        *rng = prop_splitmix64(*rng);
        let stack_n = 2 + ((*rng as usize) % 5);
        for step in 0..stack_n {
            *rng = prop_splitmix64(*rng);
            let sub_op = if step == 0 { *rng % 6 } else { *rng % 2 };
            let cur_spans: &[(usize, usize)] = if step == 0 { &spans } else { &[] };
            apply_single_mutation(sub_op, &mut out, cur_spans, corpus, cmp_dict, cmp_pairs, rng);
        }
    }
    out
}

fn insert_corpus_entry(
    corpus: &mut Vec<CorpusEntry>,
    corpus_hashes: &mut HashSet<u64>,
    choices: Vec<u64>,
    spans: Vec<(u64, u64)>,
    energy: u32,
    discovered_iter: u64,
) -> bool {
    let h = hash_tape(&choices);
    if !corpus_hashes.insert(h) {
        return false;
    }
    let entry = CorpusEntry {
        hash: h,
        choices,
        spans,
        energy: energy.max(1),
        discovered_iter,
        fuzz_count: 0,
    };
    if corpus.len() < PROP_CORPUS_CAP {
        corpus.push(entry);
    } else {
        // Replace lowest-scoring entry when corpus is full
        let mut worst_idx = 0usize;
        let mut worst_score = corpus[0].effective_score(discovered_iter);
        for (i, e) in corpus.iter().enumerate().skip(1) {
            let sc = e.effective_score(discovered_iter);
            if sc < worst_score {
                worst_score = sc;
                worst_idx = i;
            }
        }
        corpus_hashes.remove(&corpus[worst_idx].hash);
        corpus[worst_idx] = entry;
    }
    true
}

fn format_choices_preview(choices: &[u64]) -> String {
    let mut s = String::from("[");
    let show = choices.len().min(32);
    for (i, &v) in choices[..show].iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        let _ = write!(&mut s, "{}", v);
    }
    if choices.len() > show {
        let _ = write!(&mut s, ", ... ({} more)", choices.len() - show);
    }
    s.push(']');
    s
}

fn build_trace_lines(choices: &[u64], spans: &[(u64, u64)]) -> Vec<String> {
    let mut lines = Vec::with_capacity(choices.len() + 1);
    lines.push(format!(
        "  Trace ({} choice(s), {} span(s)):",
        choices.len(),
        spans.len()
    ));
    for (i, &v) in choices.iter().enumerate() {
        let mut span_note = String::new();
        for (si, &(st, ln)) in spans.iter().enumerate() {
            if st as usize == i {
                let _ = write!(&mut span_note, " [span#{} {}..{}]", si, st, st + ln);
            }
        }
        lines.push(format!("    choice[{}] = {}{}", i, v, span_note));
    }
    lines
}

fn build_dst_timeline_lines(events: &[(u64, u64, String, i64, i64)]) -> Vec<String> {
    if events.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::with_capacity(events.len() + 1);
    lines.push(format!("  DST Timeline ({} event(s)):", events.len()));
    for (ts_ns, node, kind, a, b) in events {
        let ms = (*ts_ns as f64) / 1_000_000.0;
        lines.push(format!(
            "    [t={:.1}ms node={} {} a={} b={}]",
            ms, node, kind, a, b
        ));
    }
    lines
}

fn format_replay_cmd(entry: &Path, test_name: &str, choices: &[u64]) -> String {
    format!(
        "  Replay: bedrockc test {} --filter {} --replay tape:{} --trace",
        entry.display(),
        test_name,
        encode_tape_hex(choices)
    )
}

pub fn run_prop_test_interp(
    core_prog: &CoreProg,
    iopts: &InterpOptions,
    cname: &str,
    entry: &Path,
    test: &DTest,
    cfg: &PropRunConfig,
) -> Result<PropTestReport, String> {
    let mut sess = InterpSession::new(core_prog, iopts)?;
    sess.set_cov_enabled(cfg.fuzz.is_some());
    sess.reset_dst_campaign();
    let root_seed = effective_root_seed(cfg, &test.name);

    // 1. Direct --replay mode (no shrinking, no vacuity check)
    if let Some(ref replay) = cfg.replay {
        let ev = match replay {
            PropReplay::Seed(s) => eval_prop_trial_interp(
                &mut sess,
                cname,
                *s,
                false,
                &[],
                cfg.trace,
                test.max_allocs,
                test.max_bytes,
            )?,
            PropReplay::Tape(words) => eval_prop_trial_interp(
                &mut sess,
                cname,
                0,
                true,
                words,
                cfg.trace,
                test.max_allocs,
                test.max_bytes,
            )?,
        };
        let mut info_lines = Vec::new();
        if cfg.trace {
            info_lines.extend(build_trace_lines(&ev.choices, &ev.spans));
            info_lines.extend(build_dst_timeline_lines(&ev.dst_events));
        }
        if ev.kind.is_failure() {
            if let PropReplay::Seed(s) = replay {
                info_lines.push(format!("  Failing seed: 0x{:016x}", s));
            }
            info_lines.push(format!(
                "  Choices ({}): {}",
                ev.choices.len(),
                format_choices_preview(&ev.choices)
            ));
            info_lines.push(format_replay_cmd(entry, &test.name, &ev.choices));
            return Ok(PropTestReport {
                passed: false,
                fail_msg: Some(ev.kind.failure_text()),
                info_lines,
            });
        }
        return Ok(PropTestReport {
            passed: true,
            fail_msg: None,
            info_lines,
        });
    }

    // 2. --fuzz mode (multi-signal coverage-guided fuzz loop)
    if let Some(ref fuzz_mode) = cfg.fuzz {
        let start = Instant::now();
        let mut cov = CampaignCov::new();
        let mut corpus: Vec<CorpusEntry> = Vec::new();
        let mut corpus_hashes: HashSet<u64> = HashSet::new();
        let mut mut_rng = prop_splitmix64(root_seed ^ 0xF022_1234_5678_9ABC);
        let mut iter: u64 = 0;

        // Load initial seeds from --corpus-dir if provided
        if let Some(ref cdir) = cfg.corpus_dir {
            let initial_seeds = load_corpus_dir(cdir)?;
            for seed_words in initial_seeds {
                cov.execs += 1;
                let ev = eval_prop_trial_interp(
                    &mut sess,
                    cname,
                    0,
                    true,
                    &seed_words,
                    false,
                    test.max_allocs,
                    test.max_bytes,
                )?;
                if ev.kind.is_failure() {
                    let shrunk =
                        shrink_prop_interp(&mut sess, cname, ev, test.max_allocs, test.max_bytes)?;
                    save_corpus_tape(cdir, &test.name, "fail", &shrunk.choices);
                    let mut info_lines = Vec::new();
                    info_lines.push(format!(
                        "  Corpus seed failed (--corpus-dir {})",
                        cdir.display()
                    ));
                    info_lines.push(format!(
                        "  Shrunk choices ({}): {}",
                        shrunk.choices.len(),
                        format_choices_preview(&shrunk.choices)
                    ));
                    if cfg.trace {
                        let traced = eval_prop_trial_interp(
                            &mut sess,
                            cname,
                            0,
                            true,
                            &shrunk.choices,
                            true,
                            test.max_allocs,
                            test.max_bytes,
                        )?;
                        info_lines.extend(build_trace_lines(&traced.choices, &traced.spans));
                        info_lines.extend(build_dst_timeline_lines(&traced.dst_events));
                    }
                    info_lines.push(format_replay_cmd(entry, &test.name, &shrunk.choices));
                    return Ok(PropTestReport {
                        passed: false,
                        fail_msg: Some(shrunk.kind.failure_text()),
                        info_lines,
                    });
                }
                let novelty = cov.score_and_merge(&sess);
                if matches!(ev.kind, PropOutcomeKind::Pass) {
                    insert_corpus_entry(
                        &mut corpus,
                        &mut corpus_hashes,
                        ev.choices,
                        ev.spans,
                        novelty.max(4),
                        0,
                    );
                }
            }
        }

        loop {
            match fuzz_mode {
                PropFuzzMode::Iters(limit) => {
                    if iter >= *limit {
                        break;
                    }
                }
                PropFuzzMode::DurationMs(ms) => {
                    if iter > 0 && start.elapsed().as_millis() as u64 >= *ms {
                        break;
                    }
                }
            }

            let use_fresh = corpus.is_empty() || iter < 16 || (iter & 7) == 0;
            cov.execs += 1;
            let (trial_seed_opt, ev) = if use_fresh {
                let ts = if iter == 0 {
                    root_seed
                } else {
                    prop_splitmix64(root_seed.wrapping_add(iter))
                };
                (
                    Some(ts),
                    eval_prop_trial_interp(
                        &mut sess,
                        cname,
                        ts,
                        false,
                        &[],
                        false,
                        test.max_allocs,
                        test.max_bytes,
                    )?,
                )
            } else {
                let cand = mutate_tape_structural(
                    &mut corpus,
                    &cov.cmp_dict,
                    &cov.cmp_pairs,
                    iter,
                    &mut mut_rng,
                );
                (
                    None,
                    eval_prop_trial_interp(
                        &mut sess,
                        cname,
                        0,
                        true,
                        &cand,
                        false,
                        test.max_allocs,
                        test.max_bytes,
                    )?,
                )
            };

            if ev.kind.is_failure() {
                let shrunk =
                    shrink_prop_interp(&mut sess, cname, ev, test.max_allocs, test.max_bytes)?;
                if let Some(ref cdir) = cfg.corpus_dir {
                    save_corpus_tape(cdir, &test.name, "fail", &shrunk.choices);
                }
                let mut info_lines = Vec::new();
                if let Some(ts) = trial_seed_opt {
                    info_lines.push(format!("  Failing seed: 0x{:016x} (fuzz iter {})", ts, iter));
                } else {
                    info_lines.push(format!(
                        "  Root seed: 0x{:016x} (fuzz mutation iter {})",
                        root_seed, iter
                    ));
                }
                info_lines.push(format!(
                    "  Shrunk choices ({}): {}",
                    shrunk.choices.len(),
                    format_choices_preview(&shrunk.choices)
                ));
                if cfg.trace {
                    let traced = eval_prop_trial_interp(
                        &mut sess,
                        cname,
                        0,
                        true,
                        &shrunk.choices,
                        true,
                        test.max_allocs,
                        test.max_bytes,
                    )?;
                    info_lines.extend(build_trace_lines(&traced.choices, &traced.spans));
                    info_lines.extend(build_dst_timeline_lines(&traced.dst_events));
                }
                info_lines.push(cov.summary_line(corpus.len(), &sess));
                info_lines.push(format_replay_cmd(entry, &test.name, &shrunk.choices));
                return Ok(PropTestReport {
                    passed: false,
                    fail_msg: Some(shrunk.kind.failure_text()),
                    info_lines,
                });
            }

            let novelty = cov.score_and_merge(&sess);
            if matches!(ev.kind, PropOutcomeKind::Pass) && (novelty > 0 || corpus.len() < 8) {
                let inserted = insert_corpus_entry(
                    &mut corpus,
                    &mut corpus_hashes,
                    ev.choices.clone(),
                    ev.spans,
                    novelty.max(1),
                    iter,
                );
                if inserted && novelty > 0 {
                    if let Some(ref cdir) = cfg.corpus_dir {
                        save_corpus_tape(cdir, &test.name, "cov", &ev.choices);
                    }
                }
            }
            iter += 1;
        }

        let summary = cov.summary_line(corpus.len(), &sess);
        if let Some(vacuity_err) = check_dst_vacuity_interp(&sess) {
            return Ok(PropTestReport {
                passed: false,
                fail_msg: Some(vacuity_err),
                info_lines: vec![summary],
            });
        }

        return Ok(PropTestReport {
            passed: true,
            fail_msg: None,
            info_lines: vec![summary],
        });
    }

    // 3. Default / --seeds N mode
    let target_passes = cfg.seeds.max(1);
    let max_attempts = target_passes.saturating_mul(10).saturating_add(100);
    let mut passed_trials: u64 = 0;
    let mut discards: u64 = 0;
    let mut attempt: u64 = 0;
    let mut cov = CampaignCov::new();

    // Also run any seed files in --corpus-dir if provided in --seeds mode
    if let Some(ref cdir) = cfg.corpus_dir {
        let initial_seeds = load_corpus_dir(cdir)?;
        for seed_words in initial_seeds {
            cov.execs += 1;
            let ev = eval_prop_trial_interp(
                &mut sess,
                cname,
                0,
                true,
                &seed_words,
                false,
                test.max_allocs,
                test.max_bytes,
            )?;
            if ev.kind.is_failure() {
                let shrunk =
                    shrink_prop_interp(&mut sess, cname, ev, test.max_allocs, test.max_bytes)?;
                save_corpus_tape(cdir, &test.name, "fail", &shrunk.choices);
                let mut info_lines = Vec::new();
                info_lines.push(format!(
                    "  Corpus seed failed (--corpus-dir {})",
                    cdir.display()
                ));
                info_lines.push(format!(
                    "  Shrunk choices ({}): {}",
                    shrunk.choices.len(),
                    format_choices_preview(&shrunk.choices)
                ));
                if cfg.trace {
                    let traced = eval_prop_trial_interp(
                        &mut sess,
                        cname,
                        0,
                        true,
                        &shrunk.choices,
                        true,
                        test.max_allocs,
                        test.max_bytes,
                    )?;
                    info_lines.extend(build_trace_lines(&traced.choices, &traced.spans));
                    info_lines.extend(build_dst_timeline_lines(&traced.dst_events));
                }
                info_lines.push(format_replay_cmd(entry, &test.name, &shrunk.choices));
                return Ok(PropTestReport {
                    passed: false,
                    fail_msg: Some(shrunk.kind.failure_text()),
                    info_lines,
                });
            }
            let _ = cov.score_and_merge(&sess);
        }
    }

    while passed_trials < target_passes && attempt < max_attempts {
        let trial_seed = if attempt == 0 {
            root_seed
        } else {
            prop_splitmix64(root_seed.wrapping_add(attempt))
        };
        cov.execs += 1;
        let ev = eval_prop_trial_interp(
            &mut sess,
            cname,
            trial_seed,
            false,
            &[],
            false,
            test.max_allocs,
            test.max_bytes,
        )?;
        match ev.kind {
            PropOutcomeKind::Pass => {
                let _ = cov.score_and_merge(&sess);
                passed_trials += 1;
            }
            PropOutcomeKind::Discard | PropOutcomeKind::Overrun => discards += 1,
            PropOutcomeKind::Fail(_) | PropOutcomeKind::AllocFail(_) | PropOutcomeKind::Trap(_) => {
                let shrunk =
                    shrink_prop_interp(&mut sess, cname, ev, test.max_allocs, test.max_bytes)?;
                if let Some(ref cdir) = cfg.corpus_dir {
                    save_corpus_tape(cdir, &test.name, "fail", &shrunk.choices);
                }
                let mut info_lines = Vec::new();
                info_lines.push(format!("  Failing seed: 0x{:016x}", trial_seed));
                info_lines.push(format!(
                    "  Shrunk choices ({}): {}",
                    shrunk.choices.len(),
                    format_choices_preview(&shrunk.choices)
                ));
                if cfg.trace {
                    let traced = eval_prop_trial_interp(
                        &mut sess,
                        cname,
                        0,
                        true,
                        &shrunk.choices,
                        true,
                        test.max_allocs,
                        test.max_bytes,
                    )?;
                    info_lines.extend(build_trace_lines(&traced.choices, &traced.spans));
                    info_lines.extend(build_dst_timeline_lines(&traced.dst_events));
                }
                info_lines.push(format_replay_cmd(entry, &test.name, &shrunk.choices));
                return Ok(PropTestReport {
                    passed: false,
                    fail_msg: Some(shrunk.kind.failure_text()),
                    info_lines,
                });
            }
        }
        attempt += 1;
    }

    if passed_trials == 0 && discards > 0 {
        return Ok(PropTestReport {
            passed: false,
            fail_msg: Some(format!(
                "all {} property trials were discarded (prop-assume! never satisfied)",
                discards
            )),
            info_lines: Vec::new(),
        });
    }

    let mut info_lines = Vec::new();
    if cfg.verbose {
        info_lines.push(cov.summary_line(0, &sess));
    }

    if let Some(vacuity_err) = check_dst_vacuity_interp(&sess) {
        return Ok(PropTestReport {
            passed: false,
            fail_msg: Some(vacuity_err),
            info_lines,
        });
    }

    Ok(PropTestReport {
        passed: true,
        fail_msg: None,
        info_lines,
    })
}

// ============================================================================
// Native C DST Runtime Prelude (Strong Harness Definitions for `test_main.c`)
// ============================================================================

pub const C_DST_RUNTIME_PRELUDE: &str = r#"
#define BEDROCK_DST_HARNESS_PROVIDED 1

/* Coverage instrumentation maps referenced by LLVM IR when coverage_guided == true */
uint8_t __bedrock_cov_map[65536];
uint32_t __bedrock_cov_prev = 0;

static uint8_t g_cov_cmp_map[4096];
static int g_cov_cmp_dirty = 0;
typedef struct CovCmpPair { uint64_t a; uint64_t b; } CovCmpPair;
static CovCmpPair g_cov_cmp_log[64];
static uint32_t g_cov_cmp_log_cnt = 0;
static uint8_t g_dst_state_map[16384];
static int g_dst_state_dirty = 0;

#define DST_WM_SLOTS 1024
#define DST_WM_MASK 1023U
typedef struct DstWmSlot {
    uint8_t used;
    uint64_t key;
    uint64_t val;
} DstWmSlot;

static DstWmSlot g_dst_trial_max[DST_WM_SLOTS];
static uint32_t g_dst_trial_max_cnt = 0;
static DstWmSlot g_dst_trial_min[DST_WM_SLOTS];
static uint32_t g_dst_trial_min_cnt = 0;

#define DST_MAX_SITES 1024
typedef struct DstSite {
    uint64_t site_id;
    int32_t kind;
    int32_t seen_true;
    char name[128];
} DstSite;

static DstSite g_dst_sites[DST_MAX_SITES];
static uint32_t g_dst_site_cnt = 0;
static int g_dst_assert_failed = 0;
static char g_dst_assert_reason[256];
static int g_dst_new_hit_trial = 0;

#define DST_MAX_EVENTS 4096
typedef struct DstEvent {
    uint64_t ts_ns;
    uint64_t node;
    int64_t detail_a;
    int64_t detail_b;
    char kind[64];
} DstEvent;

static DstEvent *g_dst_events = NULL;
static uint32_t g_dst_event_cnt = 0;
static int g_dst_trace_enabled = 0;
static uint64_t g_dst_swarm_mask = ~0ULL;

static inline uint64_t dst_splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

static inline uint8_t bedrock_cmp_proximity(uint64_t a, uint64_t b) {
    uint64_t x = a ^ b;
    if (x == 0) return 128;
    uint32_t matching = 64u - (uint32_t)__builtin_popcountll(x);
    uint32_t prefix = (uint32_t)__builtin_clzll(x);
    uint64_t diff = (a >= b) ? (a - b) : (b - a);
    uint32_t close = (diff == 0) ? 64u : (uint32_t)__builtin_clzll(diff);
    uint32_t best_hi = (prefix > close) ? prefix : close;
    uint32_t score = matching + best_hi;
    if (score > 126u) score = 126u;
    return (uint8_t)(score + 1u);
}

void bedrock_cov_cmp(int32_t site_id, uint64_t a, uint64_t b) {
    uint32_t idx = ((uint32_t)site_id) & 4095u;
    uint8_t sc = bedrock_cmp_proximity(a, b);
    if (sc > g_cov_cmp_map[idx]) {
        g_cov_cmp_map[idx] = sc;
        g_cov_cmp_dirty = 1;
        if (a != b && g_cov_cmp_log_cnt < 64u) {
            g_cov_cmp_log[g_cov_cmp_log_cnt].a = a;
            g_cov_cmp_log[g_cov_cmp_log_cnt].b = b;
            g_cov_cmp_log_cnt++;
        }
    }
}

void bedrock_dst_state(uint64_t tag, uint64_t state_hash) {
    uint64_t h = dst_splitmix64(tag * 0x9E3779B97F4A7C15ULL ^ state_hash);
    g_dst_state_map[h & 16383ULL] = 1;
    g_dst_state_dirty = 1;
}

static void dst_wm_update(DstWmSlot *tbl, uint32_t *cnt, uint64_t key, uint64_t val, int is_max) {
    uint32_t idx = (uint32_t)(dst_splitmix64(key) & DST_WM_MASK);
    for (uint32_t p = 0; p < DST_WM_SLOTS; p++) {
        DstWmSlot *s = &tbl[(idx + p) & DST_WM_MASK];
        if (!s->used) {
            s->used = 1;
            s->key = key;
            s->val = val;
            (*cnt)++;
            return;
        }
        if (s->key == key) {
            if ((is_max && val > s->val) || (!is_max && val < s->val)) {
                s->val = val;
            }
            return;
        }
    }
}

void bedrock_dst_maximize(uint64_t site_id, uint64_t val) {
    dst_wm_update(g_dst_trial_max, &g_dst_trial_max_cnt, site_id, val, 1);
}

void bedrock_dst_minimize(uint64_t site_id, uint64_t val) {
    dst_wm_update(g_dst_trial_min, &g_dst_trial_min_cnt, site_id, val, 0);
}

static void dst_copy_name(char *dst, size_t cap, const uint8_t *src, uint64_t len, uint64_t site_id) {
    if (src && len > 0) {
        size_t n = (size_t)len;
        if (n >= cap) n = cap - 1;
        memcpy(dst, src, n);
        dst[n] = '\0';
    } else {
        snprintf(dst, cap, "site#%llu", (unsigned long long)site_id);
    }
}

static DstSite *dst_find_or_add_site(uint64_t site_id, int32_t kind, const uint8_t *name, uint64_t name_len) {
    for (uint32_t i = 0; i < g_dst_site_cnt; i++) {
        if (g_dst_sites[i].site_id == site_id) {
            return &g_dst_sites[i];
        }
    }
    if (g_dst_site_cnt >= DST_MAX_SITES) return NULL;
    DstSite *s = &g_dst_sites[g_dst_site_cnt++];
    s->site_id = site_id;
    s->kind = kind;
    s->seen_true = 0;
    dst_copy_name(s->name, sizeof(s->name), name, name_len, site_id);
    return s;
}

void bedrock_dst_assert(uint64_t site_id, int32_t kind, int32_t cond,
                        const uint8_t *name, uint64_t name_len) {
    if (kind == 0) {
        /* ALWAYS */
        if (cond == 0 && !g_dst_assert_failed) {
            char nm[128];
            dst_copy_name(nm, sizeof(nm), name, name_len, site_id);
            g_dst_assert_failed = 1;
            snprintf(g_dst_assert_reason, sizeof(g_dst_assert_reason),
                     "dst-always failed: %s", nm);
        }
    } else if (kind == 1) {
        /* SOMETIMES */
        DstSite *s = dst_find_or_add_site(site_id, 1, name, name_len);
        if (s && cond != 0 && !s->seen_true) {
            s->seen_true = 1;
            g_dst_new_hit_trial = 1;
        }
    } else if (kind == 2) {
        /* REACHABLE */
        DstSite *s = dst_find_or_add_site(site_id, 2, name, name_len);
        if (s && !s->seen_true) {
            s->seen_true = 1;
            g_dst_new_hit_trial = 1;
        }
    } else if (kind == 3) {
        /* UNREACHABLE */
        if (!g_dst_assert_failed) {
            char nm[128];
            dst_copy_name(nm, sizeof(nm), name, name_len, site_id);
            g_dst_assert_failed = 1;
            snprintf(g_dst_assert_reason, sizeof(g_dst_assert_reason),
                     "dst-unreachable reached: %s", nm);
        }
    }
}

void bedrock_dst_expect(uint64_t site_id, int32_t kind,
                        const uint8_t *name, uint64_t name_len) {
    if (kind == 1 || kind == 2) {
        (void)dst_find_or_add_site(site_id, kind, name, name_len);
    }
}

void bedrock_dst_event(uint64_t ts_ns, uint64_t node,
                       const uint8_t *kind, uint64_t kind_len,
                       int64_t detail_a, int64_t detail_b) {
    if (!g_dst_trace_enabled || g_dst_event_cnt >= DST_MAX_EVENTS) return;
    if (!g_dst_events) {
        g_dst_events = (DstEvent *)malloc(sizeof(DstEvent) * DST_MAX_EVENTS);
        if (!g_dst_events) return;
    }
    DstEvent *ev = &g_dst_events[g_dst_event_cnt++];
    ev->ts_ns = ts_ns;
    ev->node = node;
    ev->detail_a = detail_a;
    ev->detail_b = detail_b;
    if (kind && kind_len > 0) {
        size_t n = (size_t)kind_len;
        if (n >= sizeof(ev->kind)) n = sizeof(ev->kind) - 1;
        memcpy(ev->kind, kind, n);
        ev->kind[n] = '\0';
    } else {
        snprintf(ev->kind, sizeof(ev->kind), "EVENT");
    }
}

uint64_t bedrock_dst_swarm_mask(void) {
    return g_dst_swarm_mask;
}

static void dst_reset_campaign(void) {
    g_dst_site_cnt = 0;
    g_dst_assert_failed = 0;
    g_dst_assert_reason[0] = '\0';
    g_dst_new_hit_trial = 0;
    g_dst_event_cnt = 0;
}

static void dst_reset_trial(uint64_t swarm_mask, int trace, int cov_active) {
    if (cov_active) {
        memset(__bedrock_cov_map, 0, sizeof(__bedrock_cov_map));
        __bedrock_cov_prev = 0;
    }
    if (g_cov_cmp_dirty) {
        memset(g_cov_cmp_map, 0, sizeof(g_cov_cmp_map));
        g_cov_cmp_dirty = 0;
    }
    g_cov_cmp_log_cnt = 0;
    if (g_dst_state_dirty) {
        memset(g_dst_state_map, 0, sizeof(g_dst_state_map));
        g_dst_state_dirty = 0;
    }
    if (g_dst_trial_max_cnt > 0) {
        memset(g_dst_trial_max, 0, sizeof(g_dst_trial_max));
        g_dst_trial_max_cnt = 0;
    }
    if (g_dst_trial_min_cnt > 0) {
        memset(g_dst_trial_min, 0, sizeof(g_dst_trial_min));
        g_dst_trial_min_cnt = 0;
    }
    g_dst_assert_failed = 0;
    g_dst_assert_reason[0] = '\0';
    g_dst_new_hit_trial = 0;
    g_dst_event_cnt = 0;
    g_dst_trace_enabled = trace;
    g_dst_swarm_mask = swarm_mask;
}

static int dst_check_vacuity(char *out_buf, size_t out_cap) {
    size_t pos = 0;
    int missing = 0;
    for (uint32_t i = 0; i < g_dst_site_cnt; i++) {
        if (!g_dst_sites[i].seen_true) {
            if (missing == 0) {
                pos += (size_t)snprintf(
                    out_buf, out_cap,
                    "dst vacuity failure: unreached sometimes/reachable site(s): ");
            } else if (pos + 2 < out_cap) {
                pos += (size_t)snprintf(out_buf + pos, out_cap - pos, ", ");
            }
            if (pos < out_cap) {
                pos += (size_t)snprintf(out_buf + pos, out_cap - pos, "%s", g_dst_sites[i].name);
            }
            missing++;
        }
    }
    return missing > 0;
}

static void dst_count_sometimes(uint64_t *out_hit, uint64_t *out_total) {
    uint64_t hit = 0;
    for (uint32_t i = 0; i < g_dst_site_cnt; i++) {
        if (g_dst_sites[i].seen_true) hit++;
    }
    *out_hit = hit;
    *out_total = (uint64_t)g_dst_site_cnt;
}

static void dst_print_timeline_info(const char *tname) {
    if (g_dst_event_cnt == 0 || !g_dst_events) return;
    printf("INFO\t%s\t  DST Timeline (%u event(s)):\n", tname, g_dst_event_cnt);
    for (uint32_t i = 0; i < g_dst_event_cnt; i++) {
        const DstEvent *ev = &g_dst_events[i];
        double ms = (double)ev->ts_ns / 1000000.0;
        printf("INFO\t%s\t    [t=%.1fms node=%llu %s a=%lld b=%lld]\n",
               tname, ms, (unsigned long long)ev->node, ev->kind,
               (long long)ev->detail_a, (long long)ev->detail_b);
    }
}
"#;

// ============================================================================
// Native C Property/DST Runner, 3-Stage Shrinker, & Multi-Signal Fuzzer Harness
// ============================================================================

pub const C_PROP_HARNESS_PRELUDE: &str = r#"
#define PROP_MAX_CHOICES 2048
#define PROP_MAX_SHRINK_EVALS 4096
#define PROP_MAX_SHRINK_PASSES 16
#define PROP_CORPUS_CAP 4096

typedef int32_t (*BedrockPropFn)(
    uint64_t seed,
    uint64_t replaying,
    const uint64_t *replay,
    uint64_t rlen,
    uint64_t trace,
    uint64_t *out_choices,
    uint64_t *out_span_starts,
    uint64_t *out_span_lens,
    uint64_t cap,
    uint64_t *out_nc,
    uint64_t *out_ns,
    uint64_t *out_allocs,
    uint64_t *out_bytes
);

typedef struct PropEval {
    int status; /* 0=FAIL, 1=PASS, 2=DISCARD, 3=OVERRUN, 4=ALLOC_FAIL */
    uint64_t nc;
    uint64_t ns;
    uint64_t allocs;
    uint64_t bytes;
    char fail_reason[256];
    uint64_t choices[PROP_MAX_CHOICES];
    uint64_t span_starts[PROP_MAX_CHOICES];
    uint64_t span_lens[PROP_MAX_CHOICES];
} PropEval;

typedef struct PropCorpusEntry {
    uint64_t hash;
    uint64_t nc;
    uint64_t ns;
    uint32_t energy;
    uint32_t fuzz_count;
    uint64_t discovered_iter;
    uint64_t *choices;
    uint64_t *span_starts;
    uint64_t *span_lens;
} PropCorpusEntry;

static PropEval g_prop_best;
static PropEval g_prop_tmp;
static PropEval g_prop_traced;
static uint64_t g_prop_cand[PROP_MAX_CHOICES];
static uint64_t g_prop_cand2[PROP_MAX_CHOICES];
static uint8_t g_prop_mask[PROP_MAX_CHOICES];
static uint64_t g_prop_vstarts[PROP_MAX_CHOICES];
static uint64_t g_prop_vlens[PROP_MAX_CHOICES];
static PropCorpusEntry g_prop_corpus[PROP_CORPUS_CAP];
static char g_prop_hex[PROP_MAX_CHOICES * 16 + 1];

/* Campaign-wide multi-signal coverage state */
static uint8_t g_virgin_edges[65536];
static uint8_t g_global_cmp_best[4096];
static uint8_t g_global_state_map[16384];
static DstWmSlot g_global_max[DST_WM_SLOTS];
static DstWmSlot g_global_min[DST_WM_SLOTS];
static uint64_t g_cov_unique_edges = 0;
static uint64_t g_cov_cmp_sites = 0;
static uint64_t g_cov_unique_states = 0;
static uint64_t g_cov_execs = 0;
static uint64_t g_cmp_dict[256];
static uint32_t g_cmp_dict_len = 0;
static CovCmpPair g_cmp_pairs[128];
static uint32_t g_cmp_pairs_len = 0;
static uint8_t g_afl_bucket_lut[256];
static int g_afl_lut_inited = 0;

static const uint64_t PROP_FUZZ_EDGES[24] = {
    0ULL, 1ULL, 2ULL, 3ULL, 5ULL, 6ULL, 7ULL, 8ULL,
    15ULL, 16ULL, 17ULL, 31ULL, 32ULL, 63ULL, 64ULL, 127ULL,
    128ULL, 255ULL, 256ULL, 65535ULL, 4294967295ULL,
    9223372036854775807ULL, 9223372036854775808ULL, 18446744073709551615ULL
};

static uint64_t prop_splitmix64(uint64_t x) {
    return dst_splitmix64(x);
}

static void prop_init_afl_lut(void) {
    if (g_afl_lut_inited) return;
    g_afl_bucket_lut[0] = 0;
    g_afl_bucket_lut[1] = 1;
    g_afl_bucket_lut[2] = 2;
    g_afl_bucket_lut[3] = 4;
    for (int i = 4; i <= 7; i++) g_afl_bucket_lut[i] = 8;
    for (int i = 8; i <= 15; i++) g_afl_bucket_lut[i] = 16;
    for (int i = 16; i <= 31; i++) g_afl_bucket_lut[i] = 32;
    for (int i = 32; i <= 127; i++) g_afl_bucket_lut[i] = 64;
    for (int i = 128; i <= 255; i++) g_afl_bucket_lut[i] = 128;
    g_afl_lut_inited = 1;
}

static void prop_reset_cov_campaign(void) {
    prop_init_afl_lut();
    memset(g_virgin_edges, 0, sizeof(g_virgin_edges));
    memset(g_global_cmp_best, 0, sizeof(g_global_cmp_best));
    memset(g_global_state_map, 0, sizeof(g_global_state_map));
    memset(g_global_max, 0, sizeof(g_global_max));
    memset(g_global_min, 0, sizeof(g_global_min));
    g_cov_unique_edges = 0;
    g_cov_cmp_sites = 0;
    g_cov_unique_states = 0;
    g_cov_execs = 0;
    g_cmp_dict_len = 0;
    g_cmp_pairs_len = 0;
}

static void prop_record_cmp_dict(uint64_t v) {
    if (v <= 1ULL) return;
    for (uint32_t i = 0; i < g_cmp_dict_len; i++) {
        if (g_cmp_dict[i] == v) return;
    }
    if (g_cmp_dict_len < 256u) {
        g_cmp_dict[g_cmp_dict_len++] = v;
    } else {
        g_cmp_dict[g_cov_execs & 255u] = v;
    }
}

static void prop_free_corpus(uint64_t corpus_len) {
    for (uint64_t i = 0; i < corpus_len; i++) {
        free(g_prop_corpus[i].choices);
        free(g_prop_corpus[i].span_starts);
        free(g_prop_corpus[i].span_lens);
        g_prop_corpus[i].choices = NULL;
        g_prop_corpus[i].span_starts = NULL;
        g_prop_corpus[i].span_lens = NULL;
    }
}

static uint64_t prop_compute_swarm_mask(uint64_t seed, int replaying) {
    if (replaying) return ~0ULL;
    uint64_t r0 = prop_splitmix64(seed ^ 0x57A24D15C0DEBEEFULL);
    if ((r0 & 3ULL) == 0) return ~0ULL;
    uint64_t r1 = prop_splitmix64(r0);
    uint64_t bit = 1ULL << (r0 & 63ULL);
    uint64_t mask = 0;
    uint64_t kind = (r0 >> 2) & 3ULL;
    if (kind == 0) {
        uint64_t r2 = prop_splitmix64(r1);
        uint64_t r3 = prop_splitmix64(r2);
        mask = (r1 & r2 & r3) | bit;
    } else if (kind == 1) {
        uint64_t r2 = prop_splitmix64(r1);
        mask = (r1 & r2) | bit;
    } else if (kind == 2) {
        mask = r1 | bit;
    } else {
        uint64_t r2 = prop_splitmix64(r1);
        mask = (r1 | r2) | bit;
    }
    return mask == 0 ? 1ULL : mask;
}

static uint64_t prop_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int prop_is_failure(int st) {
    return st == 0 || st == 4;
}

static int prop_is_strictly_better(const PropEval *cand, const PropEval *best) {
    if (cand->nc < best->nc) return 1;
    if (cand->nc > best->nc) return 0;
    for (uint64_t i = 0; i < cand->nc; i++) {
        if (cand->choices[i] < best->choices[i]) return 1;
        if (cand->choices[i] > best->choices[i]) return 0;
    }
    return 0;
}

static void prop_eval(
    BedrockPropFn fn,
    uint64_t seed,
    uint64_t replaying,
    const uint64_t *replay,
    uint64_t rlen,
    uint64_t trace,
    int cov_active,
    int has_max_allocs, uint64_t max_allocs,
    int has_max_bytes, uint64_t max_bytes,
    PropEval *out
) {
    uint64_t dummy = 0;
    const uint64_t *rptr = (rlen > 0 && replay != NULL) ? replay : &dummy;
    uint64_t nc = 0, ns = 0, allocs = 0, bytes = 0;
    dst_reset_trial(prop_compute_swarm_mask(seed, replaying != 0), trace != 0, cov_active);
    int32_t rc = fn(
        seed, replaying, rptr, rlen, trace,
        out->choices, out->span_starts, out->span_lens,
        (uint64_t)PROP_MAX_CHOICES,
        &nc, &ns, &allocs, &bytes
    );
    if (nc > (uint64_t)PROP_MAX_CHOICES) nc = (uint64_t)PROP_MAX_CHOICES;
    if (ns > (uint64_t)PROP_MAX_CHOICES) ns = (uint64_t)PROP_MAX_CHOICES;
    out->nc = nc;
    out->ns = ns;
    out->allocs = allocs;
    out->bytes = bytes;
    out->fail_reason[0] = '\0';
    if (g_dst_assert_failed) {
        out->status = 0;
        snprintf(out->fail_reason, sizeof(out->fail_reason), "%s", g_dst_assert_reason);
    } else if (rc == 2) {
        out->status = 2;
    } else if (rc == 3) {
        out->status = 3;
    } else if (rc == 0) {
        out->status = 0;
        snprintf(out->fail_reason, sizeof(out->fail_reason), "test returned #f");
    } else if (rc == 1) {
        if (has_max_allocs && allocs > max_allocs) {
            out->status = 4;
            snprintf(out->fail_reason, sizeof(out->fail_reason),
                     "got %llu allocs, limit %llu",
                     (unsigned long long)allocs, (unsigned long long)max_allocs);
        } else if (has_max_bytes && bytes > max_bytes) {
            out->status = 4;
            snprintf(out->fail_reason, sizeof(out->fail_reason),
                     "got %llu bytes, limit %llu",
                     (unsigned long long)bytes, (unsigned long long)max_bytes);
        } else {
            out->status = 1;
        }
    } else {
        out->status = 0;
        snprintf(out->fail_reason, sizeof(out->fail_reason), "unexpected test status %d", (int)rc);
    }
}

static uint32_t prop_merge_wm_novelty(const DstWmSlot *trial, DstWmSlot *global, int is_max) {
    uint32_t nov = 0;
    for (uint32_t i = 0; i < DST_WM_SLOTS; i++) {
        if (!trial[i].used) continue;
        uint64_t key = trial[i].key;
        uint64_t val = trial[i].val;
        uint32_t idx = (uint32_t)(dst_splitmix64(key) & DST_WM_MASK);
        for (uint32_t p = 0; p < DST_WM_SLOTS; p++) {
            DstWmSlot *g = &global[(idx + p) & DST_WM_MASK];
            if (!g->used) {
                g->used = 1;
                g->key = key;
                g->val = val;
                nov += 12;
                break;
            }
            if (g->key == key) {
                if ((is_max && val > g->val) || (!is_max && val < g->val)) {
                    g->val = val;
                    nov += 12;
                }
                break;
            }
        }
    }
    return nov;
}

static uint32_t prop_score_and_merge_cov(int cov_active) {
    uint32_t novelty = 0;

    /* 1. AFL++ log2 edge-hit buckets (word-wise zero skip over 65536 bytes) */
    if (cov_active) {
        const uint64_t *wcov = (const uint64_t *)__bedrock_cov_map;
        for (size_t wi = 0; wi < 65536 / 8; wi++) {
            if (wcov[wi] == 0) continue;
            size_t base = wi * 8;
            for (size_t k = 0; k < 8; k++) {
                uint8_t c = __bedrock_cov_map[base + k];
                if (c == 0) continue;
                uint8_t b = g_afl_bucket_lut[c];
                uint8_t v = g_virgin_edges[base + k];
                if ((b & (uint8_t)~v) != 0) {
                    if (v == 0) {
                        g_cov_unique_edges++;
                        novelty += 32;
                    } else {
                        novelty += 8;
                    }
                    g_virgin_edges[base + k] = (uint8_t)(v | b);
                }
            }
        }
    }

    /* 2. Comparison-distance progress + CmpLog dictionary/I2S capture */
    if (g_cov_cmp_dirty) {
        const uint64_t *wcmp = (const uint64_t *)g_cov_cmp_map;
        for (size_t wi = 0; wi < 4096 / 8; wi++) {
            if (wcmp[wi] == 0) continue;
            size_t base = wi * 8;
            for (size_t k = 0; k < 8; k++) {
                uint8_t s = g_cov_cmp_map[base + k];
                if (s > g_global_cmp_best[base + k]) {
                    if (g_global_cmp_best[base + k] == 0) g_cov_cmp_sites++;
                    novelty += 24u + (uint32_t)(s - g_global_cmp_best[base + k]) * 2u;
                    g_global_cmp_best[base + k] = s;
                }
            }
        }
    }
    for (uint32_t i = 0; i < g_cov_cmp_log_cnt; i++) {
        uint64_t a = g_cov_cmp_log[i].a;
        uint64_t b = g_cov_cmp_log[i].b;
        prop_record_cmp_dict(a);
        prop_record_cmp_dict(b);
        if (g_cmp_pairs_len < 128u) {
            g_cmp_pairs[g_cmp_pairs_len++] = g_cov_cmp_log[i];
        } else {
            g_cmp_pairs[g_cov_execs & 127u] = g_cov_cmp_log[i];
        }
    }

    /* 3. Protocol state coverage */
    if (g_dst_state_dirty) {
        const uint64_t *wst = (const uint64_t *)g_dst_state_map;
        for (size_t wi = 0; wi < 16384 / 8; wi++) {
            if (wst[wi] == 0) continue;
            size_t base = wi * 8;
            for (size_t k = 0; k < 8; k++) {
                if (g_dst_state_map[base + k] != 0 && g_global_state_map[base + k] == 0) {
                    g_global_state_map[base + k] = 1;
                    g_cov_unique_states++;
                    novelty += 40;
                }
            }
        }
    }

    /* 4. Watermarks */
    if (g_dst_trial_max_cnt > 0) {
        novelty += prop_merge_wm_novelty(g_dst_trial_max, g_global_max, 1);
    }
    if (g_dst_trial_min_cnt > 0) {
        novelty += prop_merge_wm_novelty(g_dst_trial_min, g_global_min, 0);
    }

    /* 5. New SOMETIMES / REACHABLE hit */
    if (g_dst_new_hit_trial) {
        novelty += 64;
    }

    return novelty;
}

static uint64_t prop_collect_valid_spans(const PropEval *ev) {
    uint64_t cnt = 0;
    for (uint64_t i = 0; i < ev->ns; i++) {
        uint64_t s = ev->span_starts[i];
        uint64_t l = ev->span_lens[i];
        if (l > 0 && s <= ev->nc && l <= ev->nc - s) {
            g_prop_vstarts[cnt] = s;
            g_prop_vlens[cnt] = l;
            cnt++;
        }
    }
    return cnt;
}

static int prop_try_shrink_cand(
    BedrockPropFn fn,
    const uint64_t *cand, uint64_t clen,
    int has_max_allocs, uint64_t max_allocs,
    int has_max_bytes, uint64_t max_bytes,
    int *evals
) {
    if (*evals >= PROP_MAX_SHRINK_EVALS) return 0;
    (*evals)++;
    prop_eval(fn, 0, 1, cand, clen, 0, 0, has_max_allocs, max_allocs, has_max_bytes, max_bytes, &g_prop_tmp);
    if (prop_is_failure(g_prop_tmp.status) && prop_is_strictly_better(&g_prop_tmp, &g_prop_best)) {
        g_prop_best = g_prop_tmp;
        return 1;
    }
    return 0;
}

static void prop_shrink(
    BedrockPropFn fn,
    int has_max_allocs, uint64_t max_allocs,
    int has_max_bytes, uint64_t max_bytes
) {
    int evals = 0;
    for (int pass = 0; pass < PROP_MAX_SHRINK_PASSES && evals < PROP_MAX_SHRINK_EVALS; pass++) {
        int progressed = 0;

        /* Stage 1: Span deletion (ddmin over recorded spans) */
        uint64_t nspans = prop_collect_valid_spans(&g_prop_best);
        if (nspans > 0) {
            uint64_t chunk = (nspans + 1) / 2;
            if (chunk < 1) chunk = 1;
            while (chunk >= 1 && nspans > 0 && evals < PROP_MAX_SHRINK_EVALS) {
                uint64_t idx = 0;
                while (idx < nspans && evals < PROP_MAX_SHRINK_EVALS) {
                    uint64_t end = idx + chunk;
                    if (end > nspans) end = nspans;
                    uint64_t nc = g_prop_best.nc;
                    memset(g_prop_mask, 0, (size_t)nc);
                    for (uint64_t j = idx; j < end; j++) {
                        uint64_t s = g_prop_vstarts[j];
                        uint64_t e = s + g_prop_vlens[j];
                        if (e > nc) e = nc;
                        for (uint64_t k = s; k < e; k++) g_prop_mask[k] = 1;
                    }
                    uint64_t clen = 0;
                    for (uint64_t k = 0; k < nc; k++) {
                        if (!g_prop_mask[k]) g_prop_cand[clen++] = g_prop_best.choices[k];
                    }
                    if (clen < nc && prop_try_shrink_cand(fn, g_prop_cand, clen, has_max_allocs, max_allocs, has_max_bytes, max_bytes, &evals)) {
                        progressed = 1;
                        nspans = prop_collect_valid_spans(&g_prop_best);
                        if (nspans == 0) break;
                        if (chunk > nspans) chunk = nspans;
                        continue;
                    }
                    idx += chunk;
                }
                if (chunk <= 1) break;
                chunk /= 2;
            }
        }

        /* Stage 2: Choice deletion & suffix truncation (ddmin over raw choices) */
        if (g_prop_best.nc > 0 && evals < PROP_MAX_SHRINK_EVALS) {
            if (prop_try_shrink_cand(fn, NULL, 0, has_max_allocs, max_allocs, has_max_bytes, max_bytes, &evals)) {
                progressed = 1;
            }
        }
        if (g_prop_best.nc > 0 && evals < PROP_MAX_SHRINK_EVALS) {
            uint64_t chunk = g_prop_best.nc / 2;
            if (chunk < 1) chunk = 1;
            while (chunk >= 1 && g_prop_best.nc > 0 && evals < PROP_MAX_SHRINK_EVALS) {
                uint64_t idx = 0;
                while (idx < g_prop_best.nc && evals < PROP_MAX_SHRINK_EVALS) {
                    uint64_t nc = g_prop_best.nc;
                    uint64_t end = idx + chunk;
                    if (end > nc) end = nc;
                    uint64_t clen = 0;
                    for (uint64_t k = 0; k < idx; k++) g_prop_cand[clen++] = g_prop_best.choices[k];
                    for (uint64_t k = end; k < nc; k++) g_prop_cand[clen++] = g_prop_best.choices[k];
                    if (prop_try_shrink_cand(fn, g_prop_cand, clen, has_max_allocs, max_allocs, has_max_bytes, max_bytes, &evals)) {
                        progressed = 1;
                        if (g_prop_best.nc == 0) break;
                        if (chunk > g_prop_best.nc) chunk = g_prop_best.nc;
                        continue;
                    }
                    idx += chunk;
                }
                if (chunk <= 1) break;
                chunk /= 2;
            }
        }

        /* Stage 3: Binary search each remaining choice[i] toward 0 */
        for (uint64_t i = 0; i < g_prop_best.nc && evals < PROP_MAX_SHRINK_EVALS; i++) {
            uint64_t cur = g_prop_best.choices[i];
            if (cur == 0) continue;
            uint64_t nc = g_prop_best.nc;
            memcpy(g_prop_cand, g_prop_best.choices, (size_t)(nc * sizeof(uint64_t)));
            g_prop_cand[i] = 0;
            if (prop_try_shrink_cand(fn, g_prop_cand, nc, has_max_allocs, max_allocs, has_max_bytes, max_bytes, &evals)) {
                progressed = 1;
                continue;
            }
            if (i >= g_prop_best.nc) break;
            uint64_t lo = 0;
            uint64_t hi = g_prop_best.choices[i];
            while (hi > lo + 1 && evals < PROP_MAX_SHRINK_EVALS) {
                uint64_t mid = lo + (hi - lo) / 2;
                if (i >= g_prop_best.nc) break;
                uint64_t nc2 = g_prop_best.nc;
                memcpy(g_prop_cand, g_prop_best.choices, (size_t)(nc2 * sizeof(uint64_t)));
                g_prop_cand[i] = mid;
                if (prop_try_shrink_cand(fn, g_prop_cand, nc2, has_max_allocs, max_allocs, has_max_bytes, max_bytes, &evals)) {
                    progressed = 1;
                    if (i >= g_prop_best.nc) break;
                    hi = g_prop_best.choices[i];
                    if (hi <= lo) break;
                } else {
                    lo = mid;
                }
            }
        }

        if (!progressed) break;
    }
}

static void prop_encode_hex(const uint64_t *words, uint64_t n) {
    static const char HEX[] = "0123456789abcdef";
    size_t pos = 0;
    for (uint64_t i = 0; i < n; i++) {
        uint64_t w = words[i];
        for (int b = 0; b < 8; b++) {
            uint8_t byte = (uint8_t)((w >> (b * 8)) & 0xFFULL);
            g_prop_hex[pos++] = HEX[(byte >> 4) & 0xF];
            g_prop_hex[pos++] = HEX[byte & 0xF];
        }
    }
    g_prop_hex[pos] = '\0';
}

static int prop_hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int prop_decode_hex_file(const char *path, uint64_t *out, uint64_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    size_t nread = fread(g_prop_hex, 1, sizeof(g_prop_hex) - 1, fp);
    fclose(fp);
    g_prop_hex[nread] = '\0';
    const char *p = g_prop_hex;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (strncmp(p, "tape:", 5) == 0) p += 5;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
    size_t hlen = strlen(p);
    while (hlen > 0 && (p[hlen - 1] == ' ' || p[hlen - 1] == '\t' || p[hlen - 1] == '\r' || p[hlen - 1] == '\n')) {
        hlen--;
    }
    if ((hlen % 16) != 0) return 0;
    uint64_t words = (uint64_t)(hlen / 16);
    if (words > PROP_MAX_CHOICES) words = PROP_MAX_CHOICES;
    for (uint64_t wi = 0; wi < words; wi++) {
        uint64_t w = 0;
        for (int b = 0; b < 8; b++) {
            int hi = prop_hex_val(p[wi * 16 + (size_t)b * 2]);
            int lo = prop_hex_val(p[wi * 16 + (size_t)b * 2 + 1]);
            if (hi < 0 || lo < 0) return 0;
            w |= ((uint64_t)((hi << 4) | lo)) << (b * 8);
        }
        out[wi] = w;
    }
    *out_len = words;
    return 1;
}

static uint64_t prop_hash_tape(const uint64_t *words, uint64_t n) {
    uint64_t h = 0xcbf29ce484222325ULL ^ n;
    for (uint64_t i = 0; i < n; i++) h = prop_splitmix64(h ^ words[i]);
    return h;
}

static void prop_sanitize_name(const char *src, char *dst, size_t cap) {
    size_t i = 0;
    for (; src[i] != '\0' && i + 1 < cap; i++) {
        char c = src[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-') {
            dst[i] = c;
        } else {
            dst[i] = '_';
        }
    }
    if (i == 0 && cap > 1) dst[i++] = 't';
    dst[i] = '\0';
}

static void prop_save_tape_file(const char *dir, const char *tname, const char *tag,
                                const uint64_t *words, uint64_t n) {
    if (!dir || dir[0] == '\0') return;
    mkdir(dir, 0755);
    char safe[128];
    prop_sanitize_name(tname, safe, sizeof(safe));
    uint64_t h = prop_hash_tape(words, n);
    char final_path[1024];
    char tmp_path[1024];
    snprintf(final_path, sizeof(final_path), "%s/%s_%s_%016llx.tape",
             dir, safe, tag, (unsigned long long)h);
    struct stat st;
    if (stat(final_path, &st) == 0) return;
    snprintf(tmp_path, sizeof(tmp_path), "%s/.tmp_%d_%016llx.tape",
             dir, (int)getpid(), (unsigned long long)h);
    FILE *fp = fopen(tmp_path, "wb");
    if (!fp) return;
    prop_encode_hex(words, n);
    fputs(g_prop_hex, fp);
    fputc('\n', fp);
    fclose(fp);
    rename(tmp_path, final_path);
}

static void prop_print_choices_info(const char *tname, const char *label, const uint64_t *choices, uint64_t nc) {
    printf("INFO\t%s\t  %s (%llu): [", tname, label, (unsigned long long)nc);
    uint64_t show = nc < 32 ? nc : 32;
    for (uint64_t i = 0; i < show; i++) {
        if (i > 0) printf(", ");
        printf("%llu", (unsigned long long)choices[i]);
    }
    if (nc > show) {
        printf(", ... (%llu more)", (unsigned long long)(nc - show));
    }
    printf("]\n");
}

static void prop_print_trace_info(const char *tname, const PropEval *ev) {
    printf("INFO\t%s\t  Trace (%llu choice(s), %llu span(s)):\n",
           tname, (unsigned long long)ev->nc, (unsigned long long)ev->ns);
    for (uint64_t i = 0; i < ev->nc; i++) {
        printf("INFO\t%s\t    choice[%llu] = %llu",
               tname, (unsigned long long)i, (unsigned long long)ev->choices[i]);
        for (uint64_t si = 0; si < ev->ns; si++) {
            if (ev->span_starts[si] == i) {
                printf(" [span#%llu %llu..%llu]",
                       (unsigned long long)si,
                       (unsigned long long)ev->span_starts[si],
                       (unsigned long long)(ev->span_starts[si] + ev->span_lens[si]));
            }
        }
        printf("\n");
    }
    dst_print_timeline_info(tname);
}

static void prop_print_cov_summary(const char *tname, uint64_t corpus_len) {
    uint64_t hit = 0, total = 0;
    dst_count_sometimes(&hit, &total);
    printf("INFO\t%s\t  Coverage: edges=%llu cmp=%llu states=%llu corpus=%llu execs=%llu sometimes=%llu/%llu\n",
           tname,
           (unsigned long long)g_cov_unique_edges,
           (unsigned long long)g_cov_cmp_sites,
           (unsigned long long)g_cov_unique_states,
           (unsigned long long)corpus_len,
           (unsigned long long)g_cov_execs,
           (unsigned long long)hit,
           (unsigned long long)total);
}

static void prop_emit_worker_telemetry(const char *tname, uint64_t corpus_len) {
    printf("DST_STATS\t%s\t%llu\t%llu\t%llu\t%llu\t%llu\n",
           tname,
           (unsigned long long)g_cov_unique_edges,
           (unsigned long long)g_cov_cmp_sites,
           (unsigned long long)g_cov_unique_states,
           (unsigned long long)corpus_len,
           (unsigned long long)g_cov_execs);
    for (uint32_t i = 0; i < g_dst_site_cnt; i++) {
        printf("DST_SITE\t%s\t%llu\t%d\t%d\t%s\n",
               tname,
               (unsigned long long)g_dst_sites[i].site_id,
               (int)g_dst_sites[i].kind,
               (int)g_dst_sites[i].seen_true,
               g_dst_sites[i].name);
    }
}

static void prop_emit_failure(
    const char *tname,
    const char *entry_path,
    BedrockPropFn fn,
    int has_seed, uint64_t seed,
    int has_fuzz_iter, uint64_t fuzz_iter,
    int shrunk,
    int trace,
    int show_cov,
    uint64_t corpus_len,
    const char *corpus_dir,
    int has_max_allocs, uint64_t max_allocs,
    int has_max_bytes, uint64_t max_bytes
) {
    if (corpus_dir && corpus_dir[0] != '\0') {
        prop_save_tape_file(corpus_dir, tname, "fail", g_prop_best.choices, g_prop_best.nc);
    }
    if (has_seed && has_fuzz_iter) {
        printf("INFO\t%s\t  Failing seed: 0x%016llx (fuzz iter %llu)\n",
               tname, (unsigned long long)seed, (unsigned long long)fuzz_iter);
    } else if (has_fuzz_iter) {
        printf("INFO\t%s\t  Root seed: 0x%016llx (fuzz mutation iter %llu)\n",
               tname, (unsigned long long)seed, (unsigned long long)fuzz_iter);
    } else if (has_seed) {
        printf("INFO\t%s\t  Failing seed: 0x%016llx\n",
               tname, (unsigned long long)seed);
    }
    prop_print_choices_info(tname, shrunk ? "Shrunk choices" : "Choices", g_prop_best.choices, g_prop_best.nc);
    if (trace) {
        if (shrunk) {
            prop_eval(fn, 0, 1, g_prop_best.choices, g_prop_best.nc, 1, 0,
                      has_max_allocs, max_allocs, has_max_bytes, max_bytes, &g_prop_traced);
            prop_print_trace_info(tname, &g_prop_traced);
        } else {
            prop_print_trace_info(tname, &g_prop_best);
        }
    }
    if (show_cov) {
        prop_print_cov_summary(tname, corpus_len);
    }
    prop_encode_hex(g_prop_best.choices, g_prop_best.nc);
    printf("INFO\t%s\t  Replay: bedrockc test %s --filter %s --replay tape:%s --trace\n",
           tname, entry_path, tname, g_prop_hex);
    if (g_prop_best.status == 4) {
        printf("ALLOC_FAIL\t%s\t%s\n", tname, g_prop_best.fail_reason);
    } else {
        printf("FAIL\t%s\t%s\n", tname, g_prop_best.fail_reason);
    }
    fflush(stdout);
}

static uint64_t prop_entry_score(const PropCorpusEntry *e, uint64_t cur_iter) {
    uint64_t recency = (cur_iter >= e->discovered_iter && (cur_iter - e->discovered_iter) < 256ULL) ? 2ULL : 1ULL;
    uint64_t denom = (e->nc + 8ULL) * (1ULL + (uint64_t)(e->fuzz_count / 4u));
    uint64_t en = e->energy > 0 ? (uint64_t)e->energy : 1ULL;
    return (en * 1024ULL * recency) / (denom > 0 ? denom : 1ULL);
}

static int prop_insert_corpus(
    uint64_t *corpus_len,
    const PropEval *ev,
    uint32_t energy,
    uint64_t cur_iter
) {
    uint64_t h = prop_hash_tape(ev->choices, ev->nc);
    for (uint64_t ci = 0; ci < *corpus_len; ci++) {
        if (g_prop_corpus[ci].hash == h) return 0;
    }
    uint64_t slot = *corpus_len;
    if (slot >= PROP_CORPUS_CAP) {
        uint64_t worst = 0;
        uint64_t worst_sc = prop_entry_score(&g_prop_corpus[0], cur_iter);
        for (uint64_t ci = 1; ci < *corpus_len; ci++) {
            uint64_t sc = prop_entry_score(&g_prop_corpus[ci], cur_iter);
            if (sc < worst_sc) { worst_sc = sc; worst = ci; }
        }
        free(g_prop_corpus[worst].choices);
        free(g_prop_corpus[worst].span_starts);
        free(g_prop_corpus[worst].span_lens);
        slot = worst;
    } else {
        (*corpus_len)++;
    }
    PropCorpusEntry *e = &g_prop_corpus[slot];
    e->hash = h;
    e->nc = ev->nc;
    e->ns = ev->ns;
    e->energy = energy > 0 ? energy : 1u;
    e->fuzz_count = 0;
    e->discovered_iter = cur_iter;
    e->choices = NULL;
    e->span_starts = NULL;
    e->span_lens = NULL;
    if (ev->nc > 0) {
        e->choices = (uint64_t *)malloc((size_t)(ev->nc * sizeof(uint64_t)));
        if (e->choices) memcpy(e->choices, ev->choices, (size_t)(ev->nc * sizeof(uint64_t)));
        else e->nc = 0;
    }
    if (ev->ns > 0) {
        e->span_starts = (uint64_t *)malloc((size_t)(ev->ns * sizeof(uint64_t)));
        e->span_lens = (uint64_t *)malloc((size_t)(ev->ns * sizeof(uint64_t)));
        if (e->span_starts && e->span_lens) {
            memcpy(e->span_starts, ev->span_starts, (size_t)(ev->ns * sizeof(uint64_t)));
            memcpy(e->span_lens, ev->span_lens, (size_t)(ev->ns * sizeof(uint64_t)));
        } else {
            free(e->span_starts);
            free(e->span_lens);
            e->span_starts = NULL;
            e->span_lens = NULL;
            e->ns = 0;
        }
    }
    return 1;
}

static uint64_t prop_select_corpus_entry(uint64_t corpus_len, uint64_t cur_iter, uint64_t *rng) {
    if (corpus_len <= 1) {
        if (corpus_len == 1) g_prop_corpus[0].fuzz_count++;
        return 0;
    }
    *rng = prop_splitmix64(*rng);
    if ((*rng % 5ULL) < 2ULL) {
        uint64_t win = corpus_len < 8ULL ? corpus_len : 8ULL;
        *rng = prop_splitmix64(*rng);
        uint64_t idx = corpus_len - 1ULL - (*rng % win);
        g_prop_corpus[idx].fuzz_count++;
        return idx;
    }
    *rng = prop_splitmix64(*rng);
    uint64_t best = *rng % corpus_len;
    uint64_t best_sc = prop_entry_score(&g_prop_corpus[best], cur_iter);
    for (int t = 0; t < 3; t++) {
        *rng = prop_splitmix64(*rng);
        uint64_t cand = *rng % corpus_len;
        uint64_t sc = prop_entry_score(&g_prop_corpus[cand], cur_iter);
        if (sc > best_sc) { best_sc = sc; best = cand; }
    }
    g_prop_corpus[best].fuzz_count++;
    return best;
}

static uint64_t prop_collect_entry_spans(const PropCorpusEntry *e, uint64_t cur_len) {
    uint64_t cnt = 0;
    if (!e || !e->span_starts || !e->span_lens) return 0;
    for (uint64_t i = 0; i < e->ns && cnt < PROP_MAX_CHOICES; i++) {
        uint64_t s = e->span_starts[i];
        uint64_t l = e->span_lens[i];
        if (l > 0 && s <= cur_len && l <= cur_len - s) {
            g_prop_vstarts[cnt] = s;
            g_prop_vlens[cnt] = l;
            cnt++;
        }
    }
    return cnt;
}

static uint64_t prop_apply_mutation_op(
    uint64_t op,
    uint64_t *out,
    uint64_t len,
    uint64_t nspans,
    uint64_t corpus_len,
    uint64_t *rng
) {
    if (op == 0) {
        /* Op 0: bit-width-aware word bit-flip / +/-delta / byte-xor */
        if (len > 0) {
            *rng = prop_splitmix64(*rng);
            uint64_t k = *rng % len;
            uint64_t cur = out[k];
            *rng = prop_splitmix64(*rng);
            uint64_t wbits = 64ULL;
            if (cur <= 0xFFFFULL && (*rng & 3ULL) != 0) wbits = 16ULL;
            else if (cur <= 0xFFFFFFFFULL && (*rng & 3ULL) != 0) wbits = 32ULL;
            *rng = prop_splitmix64(*rng);
            uint64_t sub = *rng % 5ULL;
            *rng = prop_splitmix64(*rng);
            if (sub == 0) {
                out[k] ^= (1ULL << (*rng % wbits));
            } else if (sub == 1) {
                out[k] += ((*rng & 31ULL) + 1ULL);
            } else if (sub == 2) {
                out[k] -= ((*rng & 31ULL) + 1ULL);
            } else if (sub == 3) {
                uint64_t nbytes = wbits / 8ULL;
                uint64_t shift = (*rng % nbytes) * 8ULL;
                *rng = prop_splitmix64(*rng);
                out[k] ^= ((*rng & 0xFFULL) << shift);
            } else {
                uint64_t nhalves = wbits / 16ULL;
                uint64_t shift = (*rng % nhalves) * 16ULL;
                *rng = prop_splitmix64(*rng);
                uint64_t delta = ((*rng & 0xFFFFULL) + 1ULL) << shift;
                if (*rng & (1ULL << 20)) out[k] += delta;
                else out[k] -= delta;
            }
        } else {
            *rng = prop_splitmix64(*rng);
            out[len++] = *rng;
        }
        return len;
    }
    if (op == 1) {
        /* Op 1: I2S / CmpLog auto-dictionary / interesting edge value */
        *rng = prop_splitmix64(*rng);
        if (len > 0 && g_cmp_pairs_len > 0 && (*rng & 1ULL) == 0) {
            *rng = prop_splitmix64(*rng);
            uint64_t k = *rng % len;
            uint64_t v = out[k];
            for (uint32_t i = 0; i < g_cmp_pairs_len; i++) {
                if (v == g_cmp_pairs[i].a) {
                    *rng = prop_splitmix64(*rng);
                    uint64_t peer = g_cmp_pairs[i].b;
                    uint64_t m = *rng % 3ULL;
                    out[k] = (m == 0) ? peer : ((m == 1) ? (peer + 1ULL) : (peer - 1ULL));
                    return len;
                } else if (v == g_cmp_pairs[i].b) {
                    *rng = prop_splitmix64(*rng);
                    uint64_t peer = g_cmp_pairs[i].a;
                    uint64_t m = *rng % 3ULL;
                    out[k] = (m == 0) ? peer : ((m == 1) ? (peer + 1ULL) : (peer - 1ULL));
                    return len;
                }
            }
        }
        *rng = prop_splitmix64(*rng);
        uint64_t edge;
        if (g_cmp_dict_len > 0 && (*rng & 1ULL) == 0) {
            *rng = prop_splitmix64(*rng);
            uint64_t d = g_cmp_dict[*rng % (uint64_t)g_cmp_dict_len];
            *rng = prop_splitmix64(*rng);
            uint64_t m = *rng & 3ULL;
            edge = (m == 0) ? (d + 1ULL) : ((m == 1) ? (d - 1ULL) : d);
        } else {
            *rng = prop_splitmix64(*rng);
            edge = PROP_FUZZ_EDGES[*rng % 24ULL];
        }
        *rng = prop_splitmix64(*rng);
        if (len > 0 && (*rng & 3ULL) != 0) {
            *rng = prop_splitmix64(*rng);
            out[*rng % len] = edge;
        } else if (len < PROP_MAX_CHOICES) {
            *rng = prop_splitmix64(*rng);
            uint64_t pos = (len == 0) ? 0 : (*rng % (len + 1));
            for (uint64_t i = len; i > pos; i--) out[i] = out[i - 1];
            out[pos] = edge;
            len++;
        }
        return len;
    }
    if (op == 2) {
        /* Op 2: span deletion */
        if (nspans > 0) {
            *rng = prop_splitmix64(*rng);
            uint64_t si = *rng % nspans;
            uint64_t s = g_prop_vstarts[si];
            uint64_t l = g_prop_vlens[si];
            if (s + l <= len) {
                for (uint64_t i = s + l; i < len; i++) out[i - l] = out[i];
                return len - l;
            }
        }
        if (len > 0) {
            *rng = prop_splitmix64(*rng);
            uint64_t k = *rng % len;
            uint64_t rem = len - k;
            if (rem > 4) rem = 4;
            *rng = prop_splitmix64(*rng);
            uint64_t del = 1 + (*rng % rem);
            for (uint64_t i = k + del; i < len; i++) out[i - del] = out[i];
            len -= del;
        }
        return len;
    }
    if (op == 3) {
        /* Op 3: span duplication */
        if (nspans > 0) {
            *rng = prop_splitmix64(*rng);
            uint64_t si = *rng % nspans;
            uint64_t s = g_prop_vstarts[si];
            uint64_t l = g_prop_vlens[si];
            if (s + l <= len && len + l <= PROP_MAX_CHOICES) {
                *rng = prop_splitmix64(*rng);
                uint64_t ins = ((*rng & 1ULL) == 0) ? (s + l) : g_prop_vstarts[*rng % nspans];
                if (ins > len) ins = len;
                uint64_t nlen = 0;
                for (uint64_t i = 0; i < ins; i++) g_prop_cand2[nlen++] = out[i];
                for (uint64_t i = 0; i < l; i++) g_prop_cand2[nlen++] = out[s + i];
                for (uint64_t i = ins; i < len; i++) g_prop_cand2[nlen++] = out[i];
                memcpy(out, g_prop_cand2, (size_t)(nlen * sizeof(uint64_t)));
                return nlen;
            }
        }
        if (len > 0 && len < PROP_MAX_CHOICES) {
            *rng = prop_splitmix64(*rng);
            uint64_t k = *rng % len;
            uint64_t rem = len - k;
            if (rem > 4) rem = 4;
            if (rem > PROP_MAX_CHOICES - len) rem = PROP_MAX_CHOICES - len;
            *rng = prop_splitmix64(*rng);
            uint64_t cnt = 1 + (*rng % rem);
            uint64_t nlen = 0;
            for (uint64_t i = 0; i < k + cnt; i++) g_prop_cand2[nlen++] = out[i];
            for (uint64_t i = 0; i < cnt; i++) g_prop_cand2[nlen++] = out[k + i];
            for (uint64_t i = k + cnt; i < len; i++) g_prop_cand2[nlen++] = out[i];
            memcpy(out, g_prop_cand2, (size_t)(nlen * sizeof(uint64_t)));
            return nlen;
        }
        return len;
    }
    if (op == 4) {
        /* Op 4: span swap */
        if (nspans >= 2) {
            *rng = prop_splitmix64(*rng);
            uint64_t si = *rng % nspans;
            *rng = prop_splitmix64(*rng);
            uint64_t sj = *rng % nspans;
            uint64_t s1 = g_prop_vstarts[si], l1 = g_prop_vlens[si];
            uint64_t s2 = g_prop_vstarts[sj], l2 = g_prop_vlens[sj];
            if (s1 > s2) {
                uint64_t ts = s1, tl = l1;
                s1 = s2; l1 = l2;
                s2 = ts; l2 = tl;
            }
            if (s1 + l1 <= s2 && s2 + l2 <= len) {
                uint64_t nlen = 0;
                for (uint64_t i = 0; i < s1; i++) g_prop_cand2[nlen++] = out[i];
                for (uint64_t i = s2; i < s2 + l2; i++) g_prop_cand2[nlen++] = out[i];
                for (uint64_t i = s1 + l1; i < s2; i++) g_prop_cand2[nlen++] = out[i];
                for (uint64_t i = s1; i < s1 + l1; i++) g_prop_cand2[nlen++] = out[i];
                for (uint64_t i = s2 + l2; i < len; i++) g_prop_cand2[nlen++] = out[i];
                memcpy(out, g_prop_cand2, (size_t)(nlen * sizeof(uint64_t)));
                return nlen;
            }
        }
        if (len >= 2) {
            *rng = prop_splitmix64(*rng);
            uint64_t a = *rng % len;
            *rng = prop_splitmix64(*rng);
            uint64_t b = *rng % len;
            uint64_t tmp = out[a]; out[a] = out[b]; out[b] = tmp;
        }
        return len;
    }
    /* Op 5: span-aligned splice */
    *rng = prop_splitmix64(*rng);
    uint64_t other_idx = *rng % corpus_len;
    const PropCorpusEntry *other = &g_prop_corpus[other_idx];
    uint64_t olen = other->nc;
    uint64_t cut1 = 0;
    *rng = prop_splitmix64(*rng);
    if (nspans > 0 && (*rng & 3ULL) != 0) {
        uint64_t si = (*rng >> 2) % nspans;
        cut1 = ((*rng & 4ULL) == 0) ? g_prop_vstarts[si] : (g_prop_vstarts[si] + g_prop_vlens[si]);
        if (cut1 > len) cut1 = len;
    } else if (len > 0) {
        cut1 = *rng % (len + 1);
    }
    uint64_t cut2 = 0;
    *rng = prop_splitmix64(*rng);
    if (other->ns > 0 && other->span_starts && other->span_lens && (*rng & 3ULL) != 0) {
        uint64_t si = (*rng >> 2) % other->ns;
        uint64_t os = other->span_starts[si];
        uint64_t ol = other->span_lens[si];
        if (ol > 0 && os <= olen && ol <= olen - os) {
            cut2 = ((*rng & 4ULL) == 0) ? os : (os + ol);
        } else if (olen > 0) {
            cut2 = *rng % (olen + 1);
        }
    } else if (olen > 0) {
        cut2 = *rng % (olen + 1);
    }
    uint64_t nlen = 0;
    for (uint64_t i = 0; i < cut1 && nlen < PROP_MAX_CHOICES; i++) g_prop_cand2[nlen++] = out[i];
    if (other->choices) {
        for (uint64_t i = cut2; i < olen && nlen < PROP_MAX_CHOICES; i++) g_prop_cand2[nlen++] = other->choices[i];
    }
    if (nlen > 0) memcpy(out, g_prop_cand2, (size_t)(nlen * sizeof(uint64_t)));
    return nlen;
}

static uint64_t prop_mutate_tape(uint64_t corpus_len, uint64_t cur_iter, uint64_t *rng, uint64_t *out) {
    uint64_t base_idx = prop_select_corpus_entry(corpus_len, cur_iter, rng);
    const PropCorpusEntry *base = &g_prop_corpus[base_idx];
    uint64_t len = base->nc;
    if (len > 0 && base->choices) {
        memcpy(out, base->choices, (size_t)(len * sizeof(uint64_t)));
    }
    uint64_t nspans = prop_collect_entry_spans(base, len);
    *rng = prop_splitmix64(*rng);
    uint64_t op;
    if (nspans == 0) {
        uint64_t r = *rng % 10ULL;
        if (r < 4ULL) op = 0ULL;
        else if (r < 7ULL) op = 1ULL;
        else if (r == 7ULL) op = 5ULL;
        else if (r == 8ULL) op = 2ULL;
        else op = 6ULL;
    } else {
        op = *rng % 7ULL;
    }
    if (op < 6ULL) {
        return prop_apply_mutation_op(op, out, len, nspans, corpus_len, rng);
    }
    /* Op 6: havoc (stack 2..6 mutations) */
    *rng = prop_splitmix64(*rng);
    uint64_t stack_n = 2ULL + (*rng % 5ULL);
    for (uint64_t step = 0; step < stack_n; step++) {
        *rng = prop_splitmix64(*rng);
        uint64_t sub_op = (step == 0) ? (*rng % 6ULL) : (*rng % 2ULL);
        len = prop_apply_mutation_op(sub_op, out, len, (step == 0) ? nspans : 0, corpus_len, rng);
    }
    return len;
}

static int prop_stop_requested(const char *stop_file) {
    if (!stop_file || stop_file[0] == '\0') return 0;
    struct stat st;
    return stat(stop_file, &st) == 0;
}

static void prop_signal_stop(const char *stop_file) {
    if (!stop_file || stop_file[0] == '\0') return;
    FILE *fp = fopen(stop_file, "wb");
    if (fp) {
        fputc('1', fp);
        fclose(fp);
    }
}

static int prop_load_dir_seeds(
    const char *dir,
    const char *tname,
    const char *entry_path,
    BedrockPropFn fn,
    int cov_active,
    int trace,
    int verbose,
    const char *corpus_dir,
    const char *stop_file,
    int has_max_allocs, uint64_t max_allocs,
    int has_max_bytes, uint64_t max_bytes,
    uint64_t *corpus_len,
    uint64_t cur_iter,
    int is_sync
) {
    if (!dir || dir[0] == '\0') return 1;
    DIR *d = opendir(dir);
    if (!d) return 1;
    struct dirent *de;
    char fpath[1024];
    while ((de = readdir(d)) != NULL) {
        const char *nm = de->d_name;
        if (nm[0] == '.') continue;
        size_t nlen = strlen(nm);
        if (nlen < 6 || strcmp(nm + nlen - 5, ".tape") != 0) continue;
        snprintf(fpath, sizeof(fpath), "%s/%s", dir, nm);
        uint64_t clen = 0;
        if (!prop_decode_hex_file(fpath, g_prop_cand, &clen)) continue;
        /* Skip if exact hash already in corpus */
        if (is_sync) {
            uint64_t h = prop_hash_tape(g_prop_cand, clen);
            int dup = 0;
            for (uint64_t ci = 0; ci < *corpus_len; ci++) {
                if (g_prop_corpus[ci].hash == h) { dup = 1; break; }
            }
            if (dup) continue;
        }
        g_cov_execs++;
        prop_eval(fn, 0, 1, g_prop_cand, clen, 0, cov_active,
                  has_max_allocs, max_allocs, has_max_bytes, max_bytes, &g_prop_best);
        if (prop_is_failure(g_prop_best.status)) {
            closedir(d);
            prop_signal_stop(stop_file);
            prop_shrink(fn, has_max_allocs, max_allocs, has_max_bytes, max_bytes);
            prop_emit_failure(tname, entry_path, fn, 0, 0, 0, 0, 1, trace,
                              verbose || cov_active, *corpus_len, corpus_dir,
                              has_max_allocs, max_allocs, has_max_bytes, max_bytes);
            return 0;
        }
        uint32_t nov = prop_score_and_merge_cov(cov_active);
        if (g_prop_best.status == 1 && (!is_sync || nov > 0)) {
            prop_insert_corpus(corpus_len, &g_prop_best, nov > 0 ? nov : 4u, cur_iter);
        }
    }
    closedir(d);
    return 1;
}

static int prop_run_test(
    const char *tname,
    const char *entry_path,
    BedrockPropFn fn,
    uint64_t root_seed,
    uint64_t num_seeds,
    int mode, /* 0=seeds, 1=fuzz_iters, 2=fuzz_ms, 3=replay_seed, 4=replay_tape */
    uint64_t mode_val,
    const uint64_t *replay_words,
    uint64_t replay_len,
    int trace,
    int verbose,
    const char *corpus_dir,
    int has_max_allocs, uint64_t max_allocs,
    int has_max_bytes, uint64_t max_bytes
) {
    dst_reset_campaign();
    prop_reset_cov_campaign();

    const char *env_wid = getenv("BEDROCK_FUZZ_WORKER_ID");
    const char *env_wcnt = getenv("BEDROCK_FUZZ_WORKERS");
    const char *sync_dir = getenv("BEDROCK_FUZZ_SYNC_DIR");
    const char *stop_file = getenv("BEDROCK_FUZZ_STOP_FILE");
    uint64_t worker_id = env_wid ? (uint64_t)strtoull(env_wid, NULL, 10) : 0ULL;
    uint64_t num_workers = env_wcnt ? (uint64_t)strtoull(env_wcnt, NULL, 10) : 1ULL;
    if (num_workers < 1ULL) num_workers = 1ULL;
    if (worker_id > 0) {
        root_seed = prop_splitmix64(root_seed ^ (worker_id * 0x9E3779B97F4A7C15ULL));
    }

    if (mode == 3 || mode == 4) {
        if (mode == 3) {
            prop_eval(fn, mode_val, 0, NULL, 0, (uint64_t)(trace ? 1 : 0), 0,
                      has_max_allocs, max_allocs, has_max_bytes, max_bytes, &g_prop_best);
        } else {
            prop_eval(fn, 0, 1, replay_words, replay_len, (uint64_t)(trace ? 1 : 0), 0,
                      has_max_allocs, max_allocs, has_max_bytes, max_bytes, &g_prop_best);
        }
        if (prop_is_failure(g_prop_best.status)) {
            prop_emit_failure(tname, entry_path, fn, mode == 3, mode_val, 0, 0, 0, trace,
                              0, 0, NULL, has_max_allocs, max_allocs, has_max_bytes, max_bytes);
            return 0;
        }
        if (trace) prop_print_trace_info(tname, &g_prop_best);
        printf("PASS\t%s\n", tname);
        fflush(stdout);
        return 1;
    }

    if (mode == 1 || mode == 2) {
        uint64_t start_ms = (mode == 2) ? prop_now_ms() : 0;
        uint64_t corpus_len = 0;
        uint64_t mut_rng = prop_splitmix64(root_seed ^ 0xF022123456789ABCULL);

        if (corpus_dir && corpus_dir[0] != '\0') {
            if (!prop_load_dir_seeds(corpus_dir, tname, entry_path, fn, 1, trace, verbose,
                                     corpus_dir, stop_file, has_max_allocs, max_allocs,
                                     has_max_bytes, max_bytes, &corpus_len, 0, 0)) {
                prop_free_corpus(corpus_len);
                return 0;
            }
        }

        uint64_t iter_limit = mode_val;
        if (mode == 1 && num_workers > 1) {
            iter_limit = (mode_val + num_workers - 1ULL) / num_workers;
            if (iter_limit < 1ULL) iter_limit = 1ULL;
        }

        for (uint64_t iter = 0;; iter++) {
            if (mode == 1 && iter >= iter_limit) break;
            if (mode == 2 && iter > 0 && (prop_now_ms() - start_ms) >= mode_val) break;
            if ((iter & 255ULL) == 0 && iter > 0) {
                if (prop_stop_requested(stop_file)) break;
                if (sync_dir && sync_dir[0] != '\0') {
                    if (!prop_load_dir_seeds(sync_dir, tname, entry_path, fn, 1, trace, verbose,
                                             corpus_dir, stop_file, has_max_allocs, max_allocs,
                                             has_max_bytes, max_bytes, &corpus_len, iter, 1)) {
                        prop_free_corpus(corpus_len);
                        return 0;
                    }
                }
            }

            int use_fresh = (corpus_len == 0 || iter < 16 || (iter & 7ULL) == 0);
            uint64_t trial_seed = root_seed;
            g_cov_execs++;
            if (use_fresh) {
                trial_seed = (iter == 0) ? root_seed : prop_splitmix64(root_seed + iter);
                prop_eval(fn, trial_seed, 0, NULL, 0, 0, 1,
                          has_max_allocs, max_allocs, has_max_bytes, max_bytes, &g_prop_best);
            } else {
                uint64_t clen = prop_mutate_tape(corpus_len, iter, &mut_rng, g_prop_cand);
                prop_eval(fn, 0, 1, g_prop_cand, clen, 0, 1,
                          has_max_allocs, max_allocs, has_max_bytes, max_bytes, &g_prop_best);
            }
            if (prop_is_failure(g_prop_best.status)) {
                prop_signal_stop(stop_file);
                prop_shrink(fn, has_max_allocs, max_allocs, has_max_bytes, max_bytes);
                prop_emit_failure(tname, entry_path, fn, use_fresh, use_fresh ? trial_seed : root_seed,
                                  1, iter, 1, trace, 1, corpus_len, corpus_dir,
                                  has_max_allocs, max_allocs, has_max_bytes, max_bytes);
                prop_free_corpus(corpus_len);
                return 0;
            }
            uint32_t nov = prop_score_and_merge_cov(1);
            if (g_prop_best.status == 1 && (nov > 0 || corpus_len < 8)) {
                int inserted = prop_insert_corpus(&corpus_len, &g_prop_best, nov > 0 ? nov : 1u, iter);
                if (inserted && nov > 0) {
                    if (corpus_dir && corpus_dir[0] != '\0') {
                        prop_save_tape_file(corpus_dir, tname, "cov", g_prop_best.choices, g_prop_best.nc);
                    }
                    if (sync_dir && sync_dir[0] != '\0' && (!corpus_dir || strcmp(sync_dir, corpus_dir) != 0)) {
                        prop_save_tape_file(sync_dir, tname, "sync", g_prop_best.choices, g_prop_best.nc);
                    }
                }
            }
        }

        if (num_workers > 1) {
            prop_emit_worker_telemetry(tname, corpus_len);
            prop_free_corpus(corpus_len);
            printf("PASS\t%s\n", tname);
            fflush(stdout);
            return 1;
        }

        prop_print_cov_summary(tname, corpus_len);
        prop_free_corpus(corpus_len);
        char vac_buf[512];
        if (dst_check_vacuity(vac_buf, sizeof(vac_buf))) {
            printf("FAIL\t%s\t%s\n", tname, vac_buf);
            fflush(stdout);
            return 0;
        }
        printf("PASS\t%s\n", tname);
        fflush(stdout);
        return 1;
    }

    /* Default / --seeds mode */
    uint64_t corpus_len = 0;
    if (corpus_dir && corpus_dir[0] != '\0') {
        if (!prop_load_dir_seeds(corpus_dir, tname, entry_path, fn, 0, trace, verbose,
                                 corpus_dir, NULL, has_max_allocs, max_allocs,
                                 has_max_bytes, max_bytes, &corpus_len, 0, 0)) {
            prop_free_corpus(corpus_len);
            return 0;
        }
    }
    prop_free_corpus(corpus_len);

    uint64_t target = (num_seeds == 0) ? 1 : num_seeds;
    uint64_t max_attempts = target * 10 + 100;
    uint64_t passed = 0;
    uint64_t discards = 0;
    for (uint64_t attempt = 0; passed < target && attempt < max_attempts; attempt++) {
        uint64_t trial_seed = (attempt == 0) ? root_seed : prop_splitmix64(root_seed + attempt);
        g_cov_execs++;
        prop_eval(fn, trial_seed, 0, NULL, 0, 0, 0,
                  has_max_allocs, max_allocs, has_max_bytes, max_bytes, &g_prop_best);
        if (g_prop_best.status == 1) {
            (void)prop_score_and_merge_cov(0);
            passed++;
        } else if (g_prop_best.status == 2 || g_prop_best.status == 3) {
            discards++;
        } else {
            prop_shrink(fn, has_max_allocs, max_allocs, has_max_bytes, max_bytes);
            prop_emit_failure(tname, entry_path, fn, 1, trial_seed, 0, 0, 1, trace,
                              verbose, 0, corpus_dir, has_max_allocs, max_allocs, has_max_bytes, max_bytes);
            return 0;
        }
    }
    if (passed == 0 && discards > 0) {
        printf("FAIL\t%s\tall %llu property trials were discarded (prop-assume! never satisfied)\n",
               tname, (unsigned long long)discards);
        fflush(stdout);
        return 0;
    }
    if (verbose) {
        prop_print_cov_summary(tname, 0);
    }
    char vac_buf[512];
    if (dst_check_vacuity(vac_buf, sizeof(vac_buf))) {
        printf("FAIL\t%s\t%s\n", tname, vac_buf);
        fflush(stdout);
        return 0;
    }
    printf("PASS\t%s\n", tname);
    fflush(stdout);
    return 1;
}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::parse::load_program_modules;
    use std::path::PathBuf;

    #[test]
    fn prop_std_module_loads_with_zero_racket() {
        let handle = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let prop_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .parent()
                    .expect("repo root")
                    .join("bedrock/std/prop.rkt");
                let (entry_mod_path, mods) =
                    load_program_modules(&prop_path).expect("load bedrock/std/prop.rkt");
                let prop_mod = mods
                    .iter()
                    .find(|m| m.mod_path == entry_mod_path)
                    .expect("prop.rkt in loaded modules");
                assert!(
                    !prop_mod.was_expanded,
                    "bedrock/std/prop.rkt must load with ZERO Racket (was_expanded == false)"
                );
                for m in &mods {
                    assert!(
                        !m.was_expanded,
                        "dependency {} of prop.rkt must also load without Racket",
                        m.mod_path
                    );
                }
            })
            .expect("spawn stack-sized test thread");
        handle
            .join()
            .expect("prop_std_module_loads_with_zero_racket panicked");
    }

    #[test]
    fn replay_tape_hex_roundtrip() {
        let words = vec![0u64, 1, 17, 0x0123_4567_89ab_cdef, u64::MAX];
        let hex = encode_tape_hex(&words);
        let parsed = parse_replay_spec(&format!("tape:{}", hex)).expect("parse tape");
        match parsed {
            PropReplay::Tape(got) => assert_eq!(got, words),
            other => panic!("expected Tape, got {:?}", other),
        }
        let empty = parse_replay_spec("tape:").expect("parse empty tape");
        match empty {
            PropReplay::Tape(got) => assert!(got.is_empty()),
            other => panic!("expected empty Tape, got {:?}", other),
        }
        let seed = parse_replay_spec("seed:0xdeadbeef").expect("parse seed");
        match seed {
            PropReplay::Seed(s) => assert_eq!(s, 0xdeadbeef),
            other => panic!("expected Seed, got {:?}", other),
        }
    }

    #[test]
    fn fuzz_mode_parsing() {
        match parse_fuzz_mode("200").unwrap() {
            PropFuzzMode::Iters(200) => {}
            other => panic!("unexpected {:?}", other),
        }
        match parse_fuzz_mode("2s").unwrap() {
            PropFuzzMode::DurationMs(2000) => {}
            other => panic!("unexpected {:?}", other),
        }
        match parse_fuzz_mode("150ms").unwrap() {
            PropFuzzMode::DurationMs(150) => {}
            other => panic!("unexpected {:?}", other),
        }
        assert!(parse_fuzz_mode("0").is_err());
        assert!(parse_fuzz_mode("0s").is_err());
    }

    #[test]
    fn swarm_mask_deterministic_and_nonzero() {
        assert_eq!(compute_swarm_mask(42, true), u64::MAX);
        let mut all_ones = 0usize;
        let mut partial = 0usize;
        for s in 0..200u64 {
            let m1 = compute_swarm_mask(s, false);
            let m2 = compute_swarm_mask(s, false);
            assert_eq!(m1, m2, "swarm mask must be deterministic");
            assert_ne!(m1, 0, "swarm mask must always have at least 1 bit enabled");
            if m1 == u64::MAX {
                all_ones += 1;
            } else {
                partial += 1;
            }
        }
        assert!(all_ones > 20, "expected ~25% all-enabled masks, got {}", all_ones);
        assert!(partial > 100, "expected ~75% partial masks, got {}", partial);
    }

    fn compile_test_src_to_core(src: &str) -> (CoreProg, DTest, String) {
        use crate::kernel::ast::ObligationOutcome;
        use crate::kernel::lower::{lower_to_core_ir, LowerOptions};
        use crate::kernel::specialize::{specialize_program, SpecSettings};
        use crate::kernel::{check_program_with_root_override, CheckOptions};

        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("repo root")
            .to_path_buf();
        let virtual_path = repo_root.join("__unit_test_prop_dst.rkt");
        let opts = CheckOptions {
            proof_cache_dir: None,
            use_expand_cache: false,
            checked_mode: false,
            rlimit: 5_000_000,
        };
        let (entry_mp, mut arts, _) =
            check_program_with_root_override(&virtual_path, Some(src.to_string()), &opts)
                .expect("check test program");
        let root_idx = arts.iter().position(|a| a.mod_path == entry_mp).unwrap();
        let test = arts[root_idx].tests[0].clone();
        let prop_param = test.prop_param.clone().expect("prop param");
        arts[root_idx]
            .imports_c
            .extend(make_alloc_stats_imports(&test.loc));
        let (body_fn, export_c, _) =
            synthesize_prop_test_wrapper(&entry_mp, 0, &test, &prop_param, false).unwrap();
        arts[root_idx].fns.push(body_fn);
        arts[root_idx].exports_c = vec![export_c];

        let clang = crate::target::find_clang().expect("find clang");
        let tgt = crate::target::resolve_target(&clang, None, None).expect("resolve host target");
        let (spec_prog, _, _, trapped_def) = specialize_program(
            &entry_mp,
            &arts,
            &SpecSettings {
                pointer_size: tgt.pointer_size,
                checked: false,
                unknown_trap: false,
                proof_cache_dir: None,
                rlimit: 5_000_000,
                max_specializations: None,
                unlimited: false,
                checking: false,
            },
        )
        .expect("specialize");
        let mut trapped = Vec::new();
        for art in &arts {
            for o in &art.checked_obls {
                if o.outcome == ObligationOutcome::Trapped {
                    trapped.push(o.clone());
                }
            }
        }
        trapped.extend(trapped_def);
        let core_prog = lower_to_core_ir(
            &spec_prog,
            &tgt,
            &LowerOptions {
                checked: false,
                static_cpu_features: tgt.static_cpu_features,
                possible_cpu_features: Some(tgt.possible_cpu_features),
                trapped_obls: trapped,
            },
        )
        .expect("lower to core ir");
        (core_prog, test, "__bedrock_test_0".to_string())
    }

    #[test]
    fn interp_coverage_guided_cracks_multi_branch_cmp_guard() {
        let handle = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                // Multi-stage 32-bit magic comparison bug (1-in-2^32 for blind random search,
                // trivially cracked by cmp-distance + edge coverage feedback!).
                let src = r#"#lang bedrock
(require bedrock/std/prop)
(define-fn (check-magic [a : u32] [b : u16]) -> bool
  (if (= a 305419896)
      (if (= b 16962)
          #f
          #t)
      #t))
(define-dst (crack-magic [t : (Mut Tape)])
  (let ([a (prop-u32 t)]
        [b (trunc u16 (prop-range-u64 t 0 65536))])
    (check-magic a b)))
"#;
                let (core_prog, test, cname) = compile_test_src_to_core(src);
                let iopts = InterpOptions {
                    step_limit: 1_000_000,
                    ptr_size: 8,
                    static_cpu_features: 0,
                };
                let corpus_dir = std::env::temp_dir().join(format!(
                    "bedrock-interp-cov-corpus-{}",
                    std::process::id()
                ));
                let _ = std::fs::remove_dir_all(&corpus_dir);
                let cfg = PropRunConfig {
                    root_seed_override: Some(0x1234_5678),
                    seeds: 100,
                    fuzz: Some(PropFuzzMode::Iters(20_000)),
                    replay: None,
                    trace: false,
                    corpus_dir: Some(corpus_dir.clone()),
                    fuzz_jobs: 1,
                    verbose: true,
                };
                let rep = run_prop_test_interp(
                    &core_prog,
                    &iopts,
                    &cname,
                    Path::new("crack.rkt"),
                    &test,
                    &cfg,
                )
                .expect("run interp fuzzer");
                assert!(
                    !rep.passed,
                    "coverage-guided fuzzer should crack 48-bit magic comparison bug; info: {:?}",
                    rep.info_lines
                );
                // Check corpus_dir saved coverage & failing .tape files
                let saved: Vec<_> = std::fs::read_dir(&corpus_dir)
                    .expect("corpus dir created")
                    .filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .collect();
                let _ = std::fs::remove_dir_all(&corpus_dir);
                assert!(
                    saved.iter().any(|n| n.contains("_cov_") && n.ends_with(".tape")),
                    "expected saved coverage .tape files, got: {:?}",
                    saved
                );
                assert!(
                    saved.iter().any(|n| n.contains("_fail_") && n.ends_with(".tape")),
                    "expected saved failing .tape file, got: {:?}",
                    saved
                );
            })
            .expect("spawn thread");
        handle.join().expect("interp_coverage_guided_cracks_multi_branch_cmp_guard panicked");
    }

    #[test]
    fn interp_dst_assertions_always_sometimes_vacuity_unreachable_and_timeline() {
        let handle = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let iopts = InterpOptions {
                    step_limit: 1_000_000,
                    ptr_size: 8,
                    static_cpu_features: 0,
                };

                // 1. ALWAYS failure + structured DST event timeline on --trace
                let src_always = r#"#lang bedrock
(require bedrock/std/prop bedrock/unsafe)
(import-c (bedrock_dst_assert [sid : u64] [kind : i32] [cond : i32] [name : (Ptr u8)] [nlen : u64]) -> Unit)
(import-c (bedrock_dst_event [ts : u64] [node : u64] [kind : (Ptr u8)] [klen : u64] [a : i64] [b : i64]) -> Unit)
(define-dst (dst-always-test [t : (Mut Tape)])
  (let ([x (prop-range-u64 t 0 100)])
    (let-view ([ev (slice-lit "CRASH")]
               [nm (slice-lit "election-safety")])
      (unsafe
        (bedrock_dst_event 12000000 2 (slice-as-ptr ev) 5 7 9)
        (bedrock_dst_assert 1 0 (if (< x 50) 1 0) (slice-as-ptr nm) 15))
      #t)))
"#;
                let (prog1, test1, cname1) = compile_test_src_to_core(src_always);
                let cfg1 = PropRunConfig {
                    root_seed_override: Some(7),
                    seeds: 50,
                    fuzz: None,
                    replay: None,
                    trace: true,
                    corpus_dir: None,
                    fuzz_jobs: 1,
                    verbose: false,
                };
                let rep1 = run_prop_test_interp(
                    &prog1,
                    &iopts,
                    &cname1,
                    Path::new("always.rkt"),
                    &test1,
                    &cfg1,
                )
                .unwrap();
                assert!(!rep1.passed);
                assert_eq!(
                    rep1.fail_msg.as_deref(),
                    Some("dst-always failed: election-safety")
                );
                assert!(
                    rep1.info_lines
                        .iter()
                        .any(|l| l.contains("[t=12.0ms node=2 CRASH a=7 b=9]")),
                    "expected structured DST timeline in trace, got: {:?}",
                    rep1.info_lines
                );

                // 2. SOMETIMES vacuity failure via bedrock_dst_expect (even if never reached),
                //    AND single-trial --replay does NOT fail vacuity!
                let src_vacuity = r#"#lang bedrock
(require bedrock/std/prop bedrock/unsafe)
(import-c (bedrock_dst_expect [sid : u64] [kind : i32] [name : (Ptr u8)] [nlen : u64]) -> Unit)
(import-c (bedrock_dst_assert [sid : u64] [kind : i32] [cond : i32] [name : (Ptr u8)] [nlen : u64]) -> Unit)
(define-dst (dst-vacuity-test [t : (Mut Tape)])
  (let ([x (prop-range-u64 t 0 10)])
    (let-view ([nm (slice-lit "split-brain-recovery")])
      (unsafe
        (bedrock_dst_expect 99 1 (slice-as-ptr nm) 20)
        (bedrock_dst_assert 99 1 (if (= x 999) 1 0) (slice-as-ptr nm) 20))
      #t)))
"#;
                let (prog2, test2, cname2) = compile_test_src_to_core(src_vacuity);
                let cfg2 = PropRunConfig {
                    root_seed_override: Some(1),
                    seeds: 10,
                    fuzz: None,
                    replay: None,
                    trace: false,
                    corpus_dir: None,
                    fuzz_jobs: 1,
                    verbose: true,
                };
                let rep2 = run_prop_test_interp(
                    &prog2,
                    &iopts,
                    &cname2,
                    Path::new("vac.rkt"),
                    &test2,
                    &cfg2,
                )
                .unwrap();
                assert!(!rep2.passed);
                let fmsg = rep2.fail_msg.as_deref().unwrap_or("");
                assert!(
                    fmsg.contains("dst vacuity failure") && fmsg.contains("split-brain-recovery"),
                    "unexpected vacuity error: {}",
                    fmsg
                );
                // Single-trial --replay must NOT fail vacuity
                let cfg2_replay = PropRunConfig {
                    replay: Some(PropReplay::Seed(1)),
                    ..cfg2
                };
                let rep2_r = run_prop_test_interp(
                    &prog2,
                    &iopts,
                    &cname2,
                    Path::new("vac.rkt"),
                    &test2,
                    &cfg2_replay,
                )
                .unwrap();
                assert!(rep2_r.passed, "single-trial --replay must skip vacuity check");

                // 3. UNREACHABLE fails immediately with site name
                let src_unreach = r#"#lang bedrock
(require bedrock/std/prop bedrock/unsafe)
(import-c (bedrock_dst_assert [sid : u64] [kind : i32] [cond : i32] [name : (Ptr u8)] [nlen : u64]) -> Unit)
(define-dst (dst-unreach-test [t : (Mut Tape)])
  (let ([x (prop-range-u64 t 0 4)])
    (let-view ([nm (slice-lit "impossible-branch")])
      (when (= x 2)
        (unsafe (bedrock_dst_assert 7 3 0 (slice-as-ptr nm) 17)))
      #t)))
"#;
                let (prog3, test3, cname3) = compile_test_src_to_core(src_unreach);
                let cfg3 = PropRunConfig {
                    root_seed_override: Some(1),
                    seeds: 50,
                    fuzz: None,
                    replay: None,
                    trace: false,
                    corpus_dir: None,
                    fuzz_jobs: 1,
                    verbose: false,
                };
                let rep3 = run_prop_test_interp(
                    &prog3,
                    &iopts,
                    &cname3,
                    Path::new("unreach.rkt"),
                    &test3,
                    &cfg3,
                )
                .unwrap();
                assert!(!rep3.passed);
                assert_eq!(
                    rep3.fail_msg.as_deref(),
                    Some("dst-unreachable reached: impossible-branch")
                );
            })
            .expect("spawn thread");
        handle
            .join()
            .expect("interp_dst_assertions_always_sometimes_vacuity_unreachable_and_timeline panicked");
    }

    #[test]
    fn native_coverage_guided_fuzzer_cracks_computed_guard_and_corpus_dir() {
        let handle = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let Ok(clang) = crate::target::find_clang() else {
                    return;
                };
                // Computed comparison guard: `((a * 3) + 7) == 300007` (a == 100000) AND `b == 0xCAFE`
                // PLUS dst_state, dst_maximize, dst_event, and dst_always!
                let src = r#"#lang bedrock
(require bedrock/std/prop bedrock/unsafe)
(import-c (bedrock_dst_state [tag : u64] [h : u64]) -> Unit)
(import-c (bedrock_dst_maximize [sid : u64] [v : u64]) -> Unit)
(import-c (bedrock_dst_assert [sid : u64] [kind : i32] [cond : i32] [name : (Ptr u8)] [nlen : u64]) -> Unit)
(import-c (bedrock_dst_event [ts : u64] [node : u64] [kind : (Ptr u8)] [klen : u64] [a : i64] [b : i64]) -> Unit)
(define-fn (check-target [a : u32] [b : u16]) -> bool
  (let ([x : u64 (+ (* (zext u64 a) 3) 7)])
    (bedrock_dst_state 1 (bitand x 15))
    (bedrock_dst_maximize 1 (if (<= a 100000) (zext u64 a) 0))
    (if (= x 300007)
        (if (= b 51966)
            (begin
              (let-view ([ev (slice-lit "BOOM")]
                         [nm (slice-lit "computed-guard")])
                (unsafe
                  (bedrock_dst_event 5500000 3 (slice-as-ptr ev) 4 (zext i64 a) (zext i64 b))
                  (bedrock_dst_assert 42 0 0 (slice-as-ptr nm) 14)))
              #t)
            #t)
        #t)))
(define-dst (native-crack [t : (Mut Tape)])
  (let ([a (prop-u32 t)]
        [b (trunc u16 (prop-range-u64 t 0 65536))])
    (check-target a b)))
"#;
                let (core_prog, _test, _cname) = compile_test_src_to_core(src);
                let tgt = crate::target::resolve_target(&clang, None, None).unwrap();
                let emit_opts = crate::kernel::llvm_emit::LlvmEmitOptions {
                    whole_program: true,
                    coverage_guided: true,
                    ..Default::default()
                };
                let emitted =
                    crate::kernel::llvm_emit::emit_core_prog_llvm(&core_prog, &tgt, &emit_opts)
                        .expect("emit coverage-guided LLVM IR");
                let rt_src =
                    crate::kernel::runtime::emit_c_runtime_source(&emitted.needed_runtime_syms)
                        .expect("runtime source");

                let tmp = std::env::temp_dir().join(format!(
                    "bedrock-native-cov-fuzz-{}",
                    std::process::id()
                ));
                let _ = std::fs::remove_dir_all(&tmp);
                let corpus_dir = tmp.join("corpus");
                std::fs::create_dir_all(&corpus_dir).unwrap();
                let ll_p = tmp.join("sut.ll");
                let rt_p = tmp.join("rt.c");
                let main_p = tmp.join("main.c");
                let exe_p = tmp.join("fuzz_runner");
                std::fs::write(&ll_p, &emitted.cgus[0].ir).unwrap();
                std::fs::write(&rt_p, &rt_src).unwrap();

                let c_main = format!(
                    "#if !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE) && !defined(_DARWIN_C_SOURCE)\n\
                     #if defined(__APPLE__)\n#define _DARWIN_C_SOURCE\n#else\n#define _POSIX_C_SOURCE 200809L\n#endif\n#endif\n\
                     #include <stdio.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n\
                     #include <time.h>\n#include <dirent.h>\n#include <sys/stat.h>\n#include <unistd.h>\n\
                     extern void bedrock_alloc_stats_reset(void);\n\
                     extern uint64_t bedrock_alloc_stats_count(void);\n\
                     extern uint64_t bedrock_alloc_stats_bytes(void);\n\
                     extern uint64_t bedrock_alloc_stats_live(void);\n\
                     {}\n{}\n\
                     extern int32_t __bedrock_test_0(uint64_t, uint64_t, const uint64_t *, uint64_t, uint64_t, uint64_t *, uint64_t *, uint64_t *, uint64_t, uint64_t *, uint64_t *, uint64_t *, uint64_t *);\n\
                     int main(void) {{\n\
                       int ok = prop_run_test(\"native-crack\", \"native.rkt\", __bedrock_test_0, 0x12345ULL, 100ULL, 1, 200000ULL, NULL, 0ULL, 1, 1, \"{}\", 0, 0ULL, 0, 0ULL);\n\
                       return ok ? 0 : 1;\n\
                     }}\n",
                    C_DST_RUNTIME_PRELUDE,
                    C_PROP_HARNESS_PRELUDE,
                    corpus_dir.display().to_string().replace('\\', "\\\\").replace('"', "\\\"")
                );
                std::fs::write(&main_p, c_main).unwrap();

                let lout = std::process::Command::new(&clang)
                    .args(["-O2", "-DBEDROCK_ALLOC_TRACKING", "-Wno-override-module"])
                    .arg(&ll_p)
                    .arg(&rt_p)
                    .arg(&main_p)
                    .args(["-lpthread", "-lm", "-o"])
                    .arg(&exe_p)
                    .output()
                    .expect("link native fuzz runner");
                assert!(
                    lout.status.success(),
                    "clang link failed:\n{}",
                    String::from_utf8_lossy(&lout.stderr)
                );

                let rout = std::process::Command::new(&exe_p)
                    .output()
                    .expect("run native fuzz runner");
                let stdout = String::from_utf8_lossy(&rout.stdout);
                assert!(
                    !rout.status.success(),
                    "native coverage-guided fuzzer must crack computed guard + dst-always; stdout:\n{}",
                    stdout
                );
                assert!(
                    stdout.contains("FAIL\tnative-crack\tdst-always failed: computed-guard"),
                    "expected dst-always failure reason; stdout:\n{}",
                    stdout
                );
                assert!(
                    stdout.contains("[t=5.5ms node=3 BOOM a=100000 b=51966]"),
                    "expected structured DST timeline on shrunk failure; stdout:\n{}",
                    stdout
                );
                assert!(
                    stdout.contains("Coverage: edges="),
                    "expected coverage stats line; stdout:\n{}",
                    stdout
                );
                let saved: Vec<_> = std::fs::read_dir(&corpus_dir)
                    .unwrap()
                    .filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .collect();
                assert!(
                    saved.iter().any(|n| n.contains("_fail_") && n.ends_with(".tape")),
                    "expected failing regression .tape saved in corpus_dir, got: {:?}",
                    saved
                );
                let _ = std::fs::remove_dir_all(&tmp);
            })
            .expect("spawn thread");
        handle
            .join()
            .expect("native_coverage_guided_fuzzer_cracks_computed_guard_and_corpus_dir panicked");
    }
}
