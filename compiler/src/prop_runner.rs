//! Property testing runner, deterministic 3-stage shrinker, coverage-guided/mutation
//! fuzzer, AST wrapper synthesis, and native C test-harness emitter for `bedrockc test`.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::Path;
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
const PROP_CORPUS_CAP: usize = 64;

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
}

#[derive(Clone, Debug)]
pub struct PropTestReport {
    pub passed: bool,
    pub fail_msg: Option<String>,
    pub info_lines: Vec<String>,
}

// ============================================================================
// CLI Parsers, Seed Mixing, and Tape Hex Encoding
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
        let hex = raw_hex
            .trim()
            .strip_prefix("0x")
            .or_else(|| raw_hex.trim().strip_prefix("0X"))
            .unwrap_or(raw_hex.trim());
        if hex.len() % 16 != 0 {
            return Err(format!(
                "invalid --replay tape hex length {} (must be a multiple of 16 hex chars per u64)",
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
                    .ok_or_else(|| format!("invalid hex digit in --replay `{}`", s))?;
                let lo = hex_nibble(bytes[i + 1])
                    .ok_or_else(|| format!("invalid hex digit in --replay `{}`", s))?;
                *b = (hi << 4) | lo;
                i += 2;
            }
            words.push(u64::from_le_bytes(le));
        }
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

// ============================================================================
// AST Wrapper Synthesis for Parameterized `define-test`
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
                ExprKind::Begin(vec![set_allocs, set_bytes, export_call]),
                Some(ty_i32.clone()),
                loc.clone(),
            )),
            drops: Vec::new(),
        },
        Some(ty_i32.clone()),
        loc.clone(),
    );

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
                ExprKind::Begin(vec![reset_call, inner_let]),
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
            },
            KParam {
                name: "replaying".into(),
                mode: Mode::Owned,
                ty: ty_u64.clone(),
            },
            KParam {
                name: "replay".into(),
                mode: Mode::Ref,
                ty: slice_rlen_ty,
            },
            KParam {
                name: "rlen".into(),
                mode: Mode::Owned,
                ty: ty_u64.clone(),
            },
            KParam {
                name: "trace".into(),
                mode: Mode::Owned,
                ty: ty_u64.clone(),
            },
            KParam {
                name: "out_choices".into(),
                mode: Mode::Mut,
                ty: slice_cap_ty.clone(),
            },
            KParam {
                name: "out_span_starts".into(),
                mode: Mode::Mut,
                ty: slice_cap_ty.clone(),
            },
            KParam {
                name: "out_span_lens".into(),
                mode: Mode::Mut,
                ty: slice_cap_ty,
            },
            KParam {
                name: "cap".into(),
                mode: Mode::Owned,
                ty: ty_u64.clone(),
            },
            KParam {
                name: "out_nc".into(),
                mode: Mode::Mut,
                ty: ty_u64.clone(),
            },
            KParam {
                name: "out_ns".into(),
                mode: Mode::Mut,
                ty: ty_u64.clone(),
            },
            KParam {
                name: "out_allocs".into(),
                mode: Mode::Mut,
                ty: ty_u64.clone(),
            },
            KParam {
                name: "out_bytes".into(),
                mode: Mode::Mut,
                ty: ty_u64,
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
// Core IR Interpreter Property Runner, 3-Stage Shrinker, & Fuzzer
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
        InterpResult::Trap(msg) => Ok(PropEval {
            kind: PropOutcomeKind::Trap(msg),
            choices: replay.to_vec(),
            spans: Vec::new(),
        }),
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

            let kind = match rc {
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
            };

            Ok(PropEval {
                kind,
                choices,
                spans,
            })
        }
    }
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

    let mut try_cand = |best: &mut PropEval, evals: &mut usize, cand: &[u64]| -> Result<bool, String> {
        if *evals >= PROP_MAX_SHRINK_EVALS {
            return Ok(false);
        }
        *evals += 1;
        let ev =
            eval_prop_trial_interp(sess, cname, 0, true, cand, false, max_allocs, max_bytes)?;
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

fn mutate_tape(corpus: &[Vec<u64>], rng: &mut u64) -> Vec<u64> {
    let mut next_u64 = || -> u64 {
        *rng = prop_splitmix64(*rng);
        *rng
    };
    let base_idx = (next_u64() as usize) % corpus.len();
    let mut out = corpus[base_idx].clone();
    let num_muts = 1 + ((next_u64() as usize) % 2);
    for _ in 0..num_muts {
        let op = next_u64() & 3;
        match op {
            0 => {
                // Word flip / arithmetic tweak
                if !out.is_empty() {
                    let k = (next_u64() as usize) % out.len();
                    let sub = next_u64() % 3;
                    if sub == 0 {
                        let bit = next_u64() & 63;
                        out[k] ^= 1u64 << bit;
                    } else if sub == 1 {
                        let delta = (next_u64() & 15).wrapping_add(1);
                        out[k] = out[k].wrapping_add(delta);
                    } else {
                        let delta = (next_u64() & 15).wrapping_add(1);
                        out[k] = out[k].wrapping_sub(delta);
                    }
                } else {
                    out.push(next_u64());
                }
            }
            1 => {
                // Edge constant substitution or insertion
                let edge = FUZZ_EDGE_CONSTANTS[(next_u64() as usize) % FUZZ_EDGE_CONSTANTS.len()];
                if !out.is_empty() && (next_u64() & 3) != 0 {
                    let k = (next_u64() as usize) % out.len();
                    out[k] = edge;
                } else if out.len() < PROP_MAX_CHOICES {
                    out.push(edge);
                }
            }
            2 => {
                // Splice with another corpus tape
                let other_idx = (next_u64() as usize) % corpus.len();
                let other = &corpus[other_idx];
                let cut1 = if out.is_empty() {
                    0
                } else {
                    (next_u64() as usize) % (out.len() + 1)
                };
                let cut2 = if other.is_empty() {
                    0
                } else {
                    (next_u64() as usize) % (other.len() + 1)
                };
                let mut spliced = Vec::with_capacity((cut1 + (other.len() - cut2)).min(PROP_MAX_CHOICES));
                spliced.extend_from_slice(&out[..cut1]);
                for &w in &other[cut2..] {
                    if spliced.len() >= PROP_MAX_CHOICES {
                        break;
                    }
                    spliced.push(w);
                }
                out = spliced;
            }
            _ => {
                // Delete slice or single word
                if !out.is_empty() {
                    let k = (next_u64() as usize) % out.len();
                    let del = 1 + ((next_u64() as usize) % (out.len() - k).min(4));
                    out.drain(k..k + del);
                }
            }
        }
    }
    out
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
    let root_seed = effective_root_seed(cfg, &test.name);

    // 1. Direct --replay mode (no shrinking)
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

    // 2. --fuzz mode (iteration-bounded or time-bounded mutation + fresh seeded loop)
    if let Some(ref fuzz_mode) = cfg.fuzz {
        let start = Instant::now();
        let mut corpus: Vec<Vec<u64>> = Vec::new();
        let mut corpus_hashes: HashSet<u64> = HashSet::new();
        let mut mut_rng = prop_splitmix64(root_seed ^ 0xF022_1234_5678_9ABC);
        let mut iter: u64 = 0;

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

            let use_fresh = corpus.is_empty() || iter < 32 || (iter & 3) == 0;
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
                let cand = mutate_tape(&corpus, &mut mut_rng);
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
                }
                info_lines.push(format_replay_cmd(entry, &test.name, &shrunk.choices));
                return Ok(PropTestReport {
                    passed: false,
                    fail_msg: Some(shrunk.kind.failure_text()),
                    info_lines,
                });
            }

            if matches!(ev.kind, PropOutcomeKind::Pass) && corpus.len() < PROP_CORPUS_CAP {
                let h = hash_tape(&ev.choices);
                if corpus_hashes.insert(h) {
                    corpus.push(ev.choices);
                }
            }
            iter += 1;
        }

        return Ok(PropTestReport {
            passed: true,
            fail_msg: None,
            info_lines: Vec::new(),
        });
    }

    // 3. Default / --seeds N mode
    let target_passes = cfg.seeds.max(1);
    let max_attempts = target_passes.saturating_mul(10).saturating_add(100);
    let mut passed_trials: u64 = 0;
    let mut discards: u64 = 0;
    let mut attempt: u64 = 0;

    while passed_trials < target_passes && attempt < max_attempts {
        let trial_seed = if attempt == 0 {
            root_seed
        } else {
            prop_splitmix64(root_seed.wrapping_add(attempt))
        };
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
            PropOutcomeKind::Pass => passed_trials += 1,
            PropOutcomeKind::Discard | PropOutcomeKind::Overrun => discards += 1,
            PropOutcomeKind::Fail(_) | PropOutcomeKind::AllocFail(_) | PropOutcomeKind::Trap(_) => {
                let shrunk =
                    shrink_prop_interp(&mut sess, cname, ev, test.max_allocs, test.max_bytes)?;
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

    Ok(PropTestReport {
        passed: true,
        fail_msg: None,
        info_lines: Vec::new(),
    })
}

// ============================================================================
// Native C Property Runner & 3-Stage Shrinker Harness (`test_main.c`)
// ============================================================================

pub const C_PROP_HARNESS_PRELUDE: &str = r#"
#define PROP_MAX_CHOICES 2048
#define PROP_MAX_SHRINK_EVALS 4096
#define PROP_MAX_SHRINK_PASSES 16
#define PROP_CORPUS_CAP 64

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
    char fail_reason[128];
    uint64_t choices[PROP_MAX_CHOICES];
    uint64_t span_starts[PROP_MAX_CHOICES];
    uint64_t span_lens[PROP_MAX_CHOICES];
} PropEval;

typedef struct PropCorpusEntry {
    uint64_t hash;
    uint64_t nc;
    uint64_t choices[PROP_MAX_CHOICES];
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

static const uint64_t PROP_FUZZ_EDGES[24] = {
    0ULL, 1ULL, 2ULL, 3ULL, 5ULL, 6ULL, 7ULL, 8ULL,
    15ULL, 16ULL, 17ULL, 31ULL, 32ULL, 63ULL, 64ULL, 127ULL,
    128ULL, 255ULL, 256ULL, 65535ULL, 4294967295ULL,
    9223372036854775807ULL, 9223372036854775808ULL, 18446744073709551615ULL
};

static uint64_t prop_splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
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
    int has_max_allocs, uint64_t max_allocs,
    int has_max_bytes, uint64_t max_bytes,
    PropEval *out
) {
    uint64_t dummy = 0;
    const uint64_t *rptr = (rlen > 0 && replay != NULL) ? replay : &dummy;
    uint64_t nc = 0, ns = 0, allocs = 0, bytes = 0;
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
    if (rc == 2) {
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
    prop_eval(fn, 0, 1, cand, clen, 0, has_max_allocs, max_allocs, has_max_bytes, max_bytes, &g_prop_tmp);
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
}

static void prop_emit_failure(
    const char *tname,
    const char *entry_path,
    BedrockPropFn fn,
    int has_seed, uint64_t seed,
    int has_fuzz_iter, uint64_t fuzz_iter,
    int shrunk,
    int trace,
    int has_max_allocs, uint64_t max_allocs,
    int has_max_bytes, uint64_t max_bytes
) {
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
            prop_eval(fn, 0, 1, g_prop_best.choices, g_prop_best.nc, 1,
                      has_max_allocs, max_allocs, has_max_bytes, max_bytes, &g_prop_traced);
            prop_print_trace_info(tname, &g_prop_traced);
        } else {
            prop_print_trace_info(tname, &g_prop_best);
        }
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

static uint64_t prop_hash_tape(const uint64_t *words, uint64_t n) {
    uint64_t h = 0xcbf29ce484222325ULL ^ n;
    for (uint64_t i = 0; i < n; i++) h = prop_splitmix64(h ^ words[i]);
    return h;
}

static uint64_t prop_mutate_tape(uint64_t corpus_len, uint64_t *rng, uint64_t *out) {
    *rng = prop_splitmix64(*rng);
    uint64_t base_idx = *rng % corpus_len;
    uint64_t len = g_prop_corpus[base_idx].nc;
    if (len > 0) memcpy(out, g_prop_corpus[base_idx].choices, (size_t)(len * sizeof(uint64_t)));
    *rng = prop_splitmix64(*rng);
    uint64_t num_muts = 1 + (*rng % 2);
    for (uint64_t m = 0; m < num_muts; m++) {
        *rng = prop_splitmix64(*rng);
        uint64_t op = *rng & 3ULL;
        if (op == 0) {
            if (len > 0) {
                *rng = prop_splitmix64(*rng);
                uint64_t k = *rng % len;
                *rng = prop_splitmix64(*rng);
                uint64_t sub = *rng % 3;
                *rng = prop_splitmix64(*rng);
                if (sub == 0) out[k] ^= (1ULL << (*rng & 63ULL));
                else if (sub == 1) out[k] += ((*rng & 15ULL) + 1ULL);
                else out[k] -= ((*rng & 15ULL) + 1ULL);
            } else {
                *rng = prop_splitmix64(*rng);
                out[len++] = *rng;
            }
        } else if (op == 1) {
            *rng = prop_splitmix64(*rng);
            uint64_t edge = PROP_FUZZ_EDGES[*rng % 24ULL];
            *rng = prop_splitmix64(*rng);
            if (len > 0 && (*rng & 3ULL) != 0) {
                *rng = prop_splitmix64(*rng);
                out[*rng % len] = edge;
            } else if (len < PROP_MAX_CHOICES) {
                out[len++] = edge;
            }
        } else if (op == 2) {
            *rng = prop_splitmix64(*rng);
            uint64_t other_idx = *rng % corpus_len;
            uint64_t olen = g_prop_corpus[other_idx].nc;
            *rng = prop_splitmix64(*rng);
            uint64_t cut1 = (len == 0) ? 0 : (*rng % (len + 1));
            *rng = prop_splitmix64(*rng);
            uint64_t cut2 = (olen == 0) ? 0 : (*rng % (olen + 1));
            uint64_t nlen = 0;
            for (uint64_t i = 0; i < cut1 && nlen < PROP_MAX_CHOICES; i++) g_prop_cand2[nlen++] = out[i];
            for (uint64_t i = cut2; i < olen && nlen < PROP_MAX_CHOICES; i++) g_prop_cand2[nlen++] = g_prop_corpus[other_idx].choices[i];
            if (nlen > 0) memcpy(out, g_prop_cand2, (size_t)(nlen * sizeof(uint64_t)));
            len = nlen;
        } else {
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
        }
    }
    return len;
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
    int has_max_allocs, uint64_t max_allocs,
    int has_max_bytes, uint64_t max_bytes
) {
    if (mode == 3 || mode == 4) {
        if (mode == 3) {
            prop_eval(fn, mode_val, 0, NULL, 0, (uint64_t)(trace ? 1 : 0),
                      has_max_allocs, max_allocs, has_max_bytes, max_bytes, &g_prop_best);
        } else {
            prop_eval(fn, 0, 1, replay_words, replay_len, (uint64_t)(trace ? 1 : 0),
                      has_max_allocs, max_allocs, has_max_bytes, max_bytes, &g_prop_best);
        }
        if (prop_is_failure(g_prop_best.status)) {
            prop_emit_failure(tname, entry_path, fn, mode == 3, mode_val, 0, 0, 0, trace,
                              has_max_allocs, max_allocs, has_max_bytes, max_bytes);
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
        for (uint64_t iter = 0;; iter++) {
            if (mode == 1 && iter >= mode_val) break;
            if (mode == 2 && iter > 0 && (prop_now_ms() - start_ms) >= mode_val) break;
            int use_fresh = (corpus_len == 0 || iter < 32 || (iter & 3ULL) == 0);
            uint64_t trial_seed = root_seed;
            if (use_fresh) {
                trial_seed = (iter == 0) ? root_seed : prop_splitmix64(root_seed + iter);
                prop_eval(fn, trial_seed, 0, NULL, 0, 0,
                          has_max_allocs, max_allocs, has_max_bytes, max_bytes, &g_prop_best);
            } else {
                uint64_t clen = prop_mutate_tape(corpus_len, &mut_rng, g_prop_cand);
                prop_eval(fn, 0, 1, g_prop_cand, clen, 0,
                          has_max_allocs, max_allocs, has_max_bytes, max_bytes, &g_prop_best);
            }
            if (prop_is_failure(g_prop_best.status)) {
                prop_shrink(fn, has_max_allocs, max_allocs, has_max_bytes, max_bytes);
                prop_emit_failure(tname, entry_path, fn, use_fresh, use_fresh ? trial_seed : root_seed,
                                  1, iter, 1, trace, has_max_allocs, max_allocs, has_max_bytes, max_bytes);
                return 0;
            }
            if (g_prop_best.status == 1 && corpus_len < PROP_CORPUS_CAP) {
                uint64_t h = prop_hash_tape(g_prop_best.choices, g_prop_best.nc);
                int dup = 0;
                for (uint64_t ci = 0; ci < corpus_len; ci++) {
                    if (g_prop_corpus[ci].hash == h) { dup = 1; break; }
                }
                if (!dup) {
                    g_prop_corpus[corpus_len].hash = h;
                    g_prop_corpus[corpus_len].nc = g_prop_best.nc;
                    if (g_prop_best.nc > 0) {
                        memcpy(g_prop_corpus[corpus_len].choices, g_prop_best.choices,
                               (size_t)(g_prop_best.nc * sizeof(uint64_t)));
                    }
                    corpus_len++;
                }
            }
        }
        printf("PASS\t%s\n", tname);
        fflush(stdout);
        return 1;
    }

    /* Default / --seeds mode */
    uint64_t target = (num_seeds == 0) ? 1 : num_seeds;
    uint64_t max_attempts = target * 10 + 100;
    uint64_t passed = 0;
    uint64_t discards = 0;
    for (uint64_t attempt = 0; passed < target && attempt < max_attempts; attempt++) {
        uint64_t trial_seed = (attempt == 0) ? root_seed : prop_splitmix64(root_seed + attempt);
        prop_eval(fn, trial_seed, 0, NULL, 0, 0,
                  has_max_allocs, max_allocs, has_max_bytes, max_bytes, &g_prop_best);
        if (g_prop_best.status == 1) {
            passed++;
        } else if (g_prop_best.status == 2 || g_prop_best.status == 3) {
            discards++;
        } else {
            prop_shrink(fn, has_max_allocs, max_allocs, has_max_bytes, max_bytes);
            prop_emit_failure(tname, entry_path, fn, 1, trial_seed, 0, 0, 1, trace,
                              has_max_allocs, max_allocs, has_max_bytes, max_bytes);
            return 0;
        }
    }
    if (passed == 0 && discards > 0) {
        printf("FAIL\t%s\tall %llu property trials were discarded (prop-assume! never satisfied)\n",
               tname, (unsigned long long)discards);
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
        handle.join().expect("prop_std_module_loads_with_zero_racket panicked");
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
}

