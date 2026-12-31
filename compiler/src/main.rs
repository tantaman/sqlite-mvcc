//! bedrockc: Fast native compiler for `#lang bedrock` and `#lang bedrock/abi`.

mod abi;
mod bitblast;
mod cache;
mod codedb;
mod diag;
mod dl;
mod expand;
mod explore;
mod fmt;
mod inspect;
mod json;
mod kernel;
mod lint;
mod lsp;
mod macros;
mod mvcc_ffi;
mod package;
mod parallel;
mod prop_runner;
mod sexpr;
mod sha256;
mod target;
mod z3_ffi;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use crate::abi::codegen::{emit_abi_llvm, generate_abi_c_header, EmitOptions};
use crate::abi::parse::{parse_abi_program, AbiProgram};
use crate::cache::{
    cached_clang_version, compile_objects_parallel, hash_c_file_with_includes, object_cache_key,
    resolve_cache_dir, CompileJob, CompileSource, ObjectCache,
};
use crate::kernel::check_cache::CheckSession;
use crate::kernel::runtime::{emit_all_c_runtime_source, is_runtime_symbol};
use crate::kernel::smt::SmtStats;
use crate::kernel::specialize::SpecSettings;
use crate::target::{find_clang, find_exe, resolve_target, BuildTarget, NO_DFA_JUMP_THREADING};

#[derive(Default)]
struct BuildArgs {
    cmd: String,
    entry: PathBuf,
    entries: Vec<PathBuf>,
    output: Option<PathBuf>,
    emit_ll: Option<PathBuf>,
    emit_h: Option<PathBuf>,
    audit: Option<PathBuf>,
    extra_c: Vec<PathBuf>,
    shared: bool,
    exe: bool,
    dev: bool,
    opt_level: Option<String>,
    whole_program: bool,
    external_runtime: bool,
    cache: bool,
    ub_attrs: bool,
    frame_pointers: bool,
    debug: bool,
    profile: bool,
    target: Option<String>,
    march: Option<String>,
    lto: Option<String>,
    pgo_generate: Option<String>,
    pgo_use: Option<PathBuf>,
    sanitize: Option<String>,
    jobs: Option<usize>,
    checked: bool,
    unknown_mode: String,
    rlimit: Option<u32>,
    max_specializations: Option<usize>,
    unlimited_specializations: bool,
    // emit-artifact / interp / test options
    from_stdin: bool,
    mod_path: Option<PathBuf>,
    fn_name: Option<String>,
    fn_args: Vec<String>,
    step_limit: Option<usize>,
    sexpr_out: bool,
    test_mode: String,
    test_filter: Option<String>,
    test_all: bool,
    dry_run: bool,
    verbose: bool,
    quiet: bool,
    interp_batch: bool,
    list_spec_fns: bool,
    importers: Importers,
    emit_cgus_dir: Option<PathBuf>,
    emit_rt_syms: Option<PathBuf>,
    max_fns_per_cgu: Option<usize>,
    inline_small_limit: Option<usize>,
    runtime_syms: Option<Vec<String>>,
    json: bool,
    prop_seed: Option<u64>,
    prop_seeds: Option<u64>,
    prop_fuzz: Option<prop_runner::PropFuzzMode>,
    prop_replay: Option<prop_runner::PropReplay>,
    prop_trace: bool,
    prop_corpus_dir: Option<PathBuf>,
    fuzz_jobs: Option<usize>,
}

/// Which importers of the checked module `check` goes on to check.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Importers {
    /// Those that last passed against an interface that has since changed.
    #[default]
    Affected,
    All,
    None,
}

fn print_usage(subcmd: Option<&str>) {
    match subcmd {
        Some("build") => {
            println!("Usage: lang-maker build <entry.rkt> -o <out> [options]");
            println!("  --emit-ll <f> --emit-h <f> --audit <f> --shared --exe --checked");
            println!("  --unknown=error|trap -O0|-O1|-O2|-O3|-Os|-Oz --dev --whole-program");
            println!("  --external-runtime --lto[=thin|full|off] --no-cache -j <N> -g");
            println!("  --sanitize=thread|address --rlimit <N> --profile --extra-c <f>");
            println!("  --target native|wasm32|wasm64|<triple> --march <cpu> --no-ub-attrs");
            println!("  --frame-pointers --max-specializations <N|unlimited>");
            println!("  --pgo-generate[=<dir>] --pgo-use <profdata>");
        }
        Some("check") => {
            println!("Usage: lang-maker check <entry.rkt> [--target native|wasm32|wasm64|<triple>] [--rlimit <N>] [--unknown=error|trap] [--importers|--no-importers] [--profile] [--no-cache]");
            println!("  Skips modules that have not changed since they last passed. If the interface of a");
            println!("  module changed, also checks the modules that passed with the old one.");
            println!("  --importers     check every module in the repository that uses <entry.rkt>");
            println!("  --no-importers  check only <entry.rkt> and what it imports");
            println!("  --no-cache      check everything from scratch, and keep no results");
        }
        Some("audit") => {
            println!("Usage: lang-maker audit <entry.rkt> [--audit <f>]");
        }
        Some("profile") => {
            println!("Usage: lang-maker profile <entry.rkt> [--rlimit <N>] [--checked] [--unknown=error|trap] [--target <t>] [--no-cache]");
        }
        Some("emit-runtime") => {
            println!("Usage: lang-maker emit-runtime [-o <path>]");
        }
        Some("emit-artifact") => {
            println!("Usage: bedrockc emit-artifact [<entry.rkt>] [--stdin --mod-path <path>] [-o <path>] [--rlimit <N>] [--unknown=error|trap] [--no-cache]");
        }
        Some("interp") => {
            println!("Usage: bedrockc interp <entry.rkt> --fn <name> [--arg <v> ...] [--checked] [--target <t>] [--rlimit <N>] [--unknown=error|trap] [--step-limit <N>] [--sexpr] [--no-cache]");
        }
        Some("test") => {
            println!("Usage: lang-maker test <entry.rkt>... [--mode native|interp|both] [--all] [--dry-run] [--verbose|-v] [--checked] [--sanitize=thread|address] [--filter <substr>] [--extra-c <f>] [--rlimit <N>] [--unknown=error|trap] [--no-cache] [--quiet]");
            println!("  Property & DST testing options:");
            println!("    --seed <u64>                  deterministic root seed (decimal or 0xHEX)");
            println!("    --seeds <N>                   random trials per property/DST test (default: 100)");
            println!("    --fuzz <Ns|N>                 time-bounded (e.g. 2s) or iteration-bounded coverage-guided fuzz loop");
            println!("    --corpus-dir <dir>            load initial .tape seeds and save coverage-improving/failing .tape files");
            println!("    -j <N> / --fuzz-jobs <N>      parallel native fuzz worker count (default: 1)");
            println!("    --replay <seed:HEX|tape:HEX>  replay a failing seed or shrunk choice tape");
            println!("    --trace                       print each choice & DST event timeline on replay or counterexample");
        }
        Some("metadata") => {
            println!("Usage: lang-maker metadata [--json] [--check] [--root <dir>]");
        }
        Some("fmt") => {
            println!("Usage: bedrockc fmt [--check] [--stdout] [--width N] [--json] <file|dir>...");
        }
        Some("lint") => {
            println!("Usage: bedrockc lint <file.rkt|dir> [--json] [--deny-warnings]");
        }
        Some("lsp") => {
            println!("Usage: bedrockc lsp");
        }
        _ => {
            println!("Usage: bedrockc <build|check|audit|profile|test|interp|fmt|lint|lsp|codedb|metadata|emit-runtime|emit-artifact> [args...]");
            println!();
            println!("{}", crate::explore::USAGE);
        }
    }
}

fn default_unknown_mode_from_env() -> Result<String, String> {
    if let Ok(v) = std::env::var("BEDROCK_UNKNOWN_MODE") {
        let s = v.trim().to_ascii_lowercase();
        if s.is_empty() {
            return Ok("error".to_string());
        }
        match s.as_str() {
            "error" | "trap" => return Ok(s),
            other => {
                return Err(format!(
                    "invalid BEDROCK_UNKNOWN_MODE `{}` (expected error or trap)",
                    other
                ))
            }
        }
    }
    Ok("error".to_string())
}

fn default_rlimit_from_env() -> Result<Option<u32>, String> {
    if let Ok(v) = std::env::var("BEDROCK_RLIMIT") {
        let s = v.trim();
        if s.is_empty() {
            return Ok(None);
        }
        let n: u64 = s
            .parse()
            .map_err(|_| format!("invalid BEDROCK_RLIMIT `{}` (expected positive integer)", s))?;
        if n == 0 || n > u32::MAX as u64 {
            return Err(format!(
                "BEDROCK_RLIMIT `{}` out of range (expected 1..={})",
                s,
                u32::MAX
            ));
        }
        return Ok(Some(n as u32));
    }
    Ok(None)
}

fn normalize_opt_level(v: &str) -> Result<String, String> {
    let trimmed = v.trim();
    let norm = if trimmed.starts_with("-O") {
        trimmed.to_string()
    } else if let Some(rest) = trimmed.strip_prefix('O') {
        format!("-O{}", rest)
    } else if matches!(trimmed, "0" | "1" | "2" | "3" | "s" | "z") {
        format!("-O{}", trimmed)
    } else {
        return Err(format!("invalid optimization level: {}", v));
    };
    if matches!(norm.as_str(), "-O0" | "-O1" | "-O2" | "-O3" | "-Os" | "-Oz") {
        Ok(norm)
    } else {
        Err(format!("unsupported optimization level: {}", v))
    }
}

fn parse_cli() -> Result<Option<BuildArgs>, String> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.is_empty() {
        return Err("usage: bedrockc <build|check|audit|profile|test|interp|emit-runtime|emit-artifact> <file> [options]".to_string());
    }
    if raw[0] == "-h" || raw[0] == "--help" {
        print_usage(None);
        return Ok(None);
    }
    let cmd = raw[0].clone();
    if !matches!(
        cmd.as_str(),
        "build"
            | "check"
            | "audit"
            | "profile"
            | "test"
            | "interp"
            | "emit-runtime"
            | "emit-artifact"
            | "target-info"
    ) {
        return Err(format!(
            "unknown subcommand `{}` (expected build, check, audit, profile, test, interp, emit-runtime, emit-artifact, or target-info)",
            cmd
        ));
    }

    // Normalize `--flag=val` into `["--flag", "val"]` (preserving `--lto=` / `--pgo-generate=`),
    // and split `-O0`..`-Oz` uniformly.
    let mut norm: Vec<String> = Vec::with_capacity(raw.len());
    for arg in raw.into_iter().skip(1) {
        if arg == "-h" || arg == "--help" {
            print_usage(Some(&cmd));
            return Ok(None);
        }
        if matches!(arg.as_str(), "-O0" | "-O1" | "-O2" | "-O3" | "-Os" | "-Oz") {
            norm.push("-O".to_string());
            norm.push(arg[2..].to_string());
        } else if arg.starts_with("--") {
            if let Some(eq) = arg.find('=') {
                let k = &arg[..eq];
                let v = &arg[eq + 1..];
                norm.push(k.to_string());
                norm.push(v.to_string());
            } else {
                norm.push(arg);
            }
        } else {
            norm.push(arg);
        }
    }

    let mut a = BuildArgs {
        cmd: cmd.clone(),
        cache: true,
        ub_attrs: true,
        unknown_mode: default_unknown_mode_from_env()?,
        rlimit: default_rlimit_from_env()?,
        test_mode: "native".to_string(),
        ..Default::default()
    };

    let mut i = 0usize;
    let mut positional: Vec<String> = Vec::new();
    while i < norm.len() {
        let arg = &norm[i];
        let next = |i: &mut usize, flag: &str| -> Result<String, String> {
            *i += 1;
            norm.get(*i)
                .cloned()
                .ok_or_else(|| format!("missing argument for {}", flag))
        };
        if arg == "-o" || arg == "--output" {
            a.output = Some(PathBuf::from(next(&mut i, arg)?));
        } else if arg == "--emit-ll" {
            a.emit_ll = Some(PathBuf::from(next(&mut i, arg)?));
        } else if arg == "--emit-h" {
            a.emit_h = Some(PathBuf::from(next(&mut i, arg)?));
        } else if arg == "--audit" {
            a.audit = Some(PathBuf::from(next(&mut i, arg)?));
        } else if arg == "--extra-c" {
            a.extra_c.push(PathBuf::from(next(&mut i, arg)?));
        } else if arg == "--shared" {
            a.shared = true;
        } else if arg == "--exe" {
            a.exe = true;
        } else if arg == "--dev" {
            a.dev = true;
        } else if arg == "-O" || arg == "--opt" {
            let v = next(&mut i, arg)?;
            a.opt_level = Some(normalize_opt_level(&v)?);
        } else if arg == "--whole-program" {
            a.whole_program = true;
        } else if arg == "--external-runtime" {
            a.external_runtime = true;
        } else if arg == "--no-cache" {
            a.cache = false;
        } else if arg == "--no-ub-attrs" {
            a.ub_attrs = false;
        } else if arg == "--frame-pointers" {
            a.frame_pointers = true;
        } else if arg == "-g" || arg == "--debug" {
            a.debug = true;
        } else if arg == "--profile" {
            a.profile = true;
        } else if arg == "--checked" {
            a.checked = true;
        } else if arg == "--target" {
            a.target = Some(next(&mut i, arg)?);
        } else if arg == "--march" || arg == "--cpu" {
            a.march = Some(next(&mut i, arg)?);
        } else if arg == "--lto" {
            // Optional value: thin | full | off | none (defaults to thin if omitted or next is flag/file)
            if let Some(peek) = norm.get(i + 1) {
                match peek.as_str() {
                    "thin" | "full" => {
                        a.lto = Some(peek.clone());
                        i += 1;
                    }
                    "off" | "none" => {
                        a.lto = None;
                        i += 1;
                    }
                    "" => {
                        a.lto = Some("thin".to_string());
                        i += 1;
                    }
                    other if !other.starts_with('-') && !other.ends_with(".rkt") => {
                        return Err(format!(
                            "unsupported --lto value: {} (expected thin, full, off, or none)",
                            other
                        ));
                    }
                    _ => {
                        a.lto = Some("thin".to_string());
                    }
                }
            } else {
                a.lto = Some("thin".to_string());
            }
        } else if arg == "--pgo-generate" {
            if let Some(peek) = norm.get(i + 1) {
                if !peek.starts_with('-') && !peek.ends_with(".rkt") {
                    a.pgo_generate = Some(peek.clone());
                    i += 1;
                } else {
                    a.pgo_generate = Some(String::new());
                }
            } else {
                a.pgo_generate = Some(String::new());
            }
        } else if arg == "--pgo-use" {
            a.pgo_use = Some(PathBuf::from(next(&mut i, arg)?));
        } else if arg == "--sanitize" {
            a.sanitize = Some(next(&mut i, arg)?);
        } else if arg == "-j" || arg == "--jobs" {
            let v = next(&mut i, arg)?;
            let n: usize = v
                .trim()
                .parse()
                .map_err(|_| format!("invalid -j/--jobs value: {}", v))?;
            if n == 0 {
                return Err("-j/--jobs expects a positive integer".to_string());
            }
            a.jobs = Some(n);
        } else if arg == "--rlimit" {
            let v = next(&mut i, arg)?;
            let n: u64 = v
                .trim()
                .parse()
                .map_err(|_| format!("invalid --rlimit value: {}", v))?;
            if n == 0 || n > u32::MAX as u64 {
                return Err(format!(
                    "--rlimit expects a positive integer (1..={}), got {}",
                    u32::MAX,
                    v
                ));
            }
            a.rlimit = Some(n as u32);
        } else if arg == "--unknown" {
            let v = next(&mut i, arg)?;
            match v.as_str() {
                "error" | "trap" => a.unknown_mode = v,
                other => {
                    return Err(format!(
                        "unsupported --unknown mode `{}` (expected error or trap)",
                        other
                    ))
                }
            }
        } else if arg == "--max-specializations" {
            let v = next(&mut i, arg)?;
            let low = v.trim().to_ascii_lowercase();
            if matches!(low.as_str(), "unlimited" | "none" | "0") {
                a.unlimited_specializations = true;
                a.max_specializations = None;
            } else {
                let n: usize = low.parse().map_err(|_| {
                    format!(
                        "--max-specializations expects a positive integer or `unlimited`, got {}",
                        v
                    )
                })?;
                if n == 0 {
                    a.unlimited_specializations = true;
                    a.max_specializations = None;
                } else {
                    a.max_specializations = Some(n);
                }
            }
        } else if arg == "--stdin" {
            a.from_stdin = true;
        } else if arg == "--mod-path" {
            a.mod_path = Some(PathBuf::from(next(&mut i, arg)?));
        } else if arg == "--fn" {
            a.fn_name = Some(next(&mut i, arg)?);
        } else if arg == "--arg" {
            a.fn_args.push(next(&mut i, arg)?);
        } else if arg == "--step-limit" {
            let v = next(&mut i, arg)?;
            let n: usize = v
                .trim()
                .parse()
                .map_err(|_| format!("invalid --step-limit value: {}", v))?;
            a.step_limit = Some(n);
        } else if arg == "--sexpr" {
            a.sexpr_out = true;
        } else if arg == "--mode" {
            let v = next(&mut i, arg)?;
            match v.as_str() {
                "native" | "interp" | "both" => a.test_mode = v,
                other => {
                    return Err(format!(
                        "unsupported --mode `{}` (expected native, interp, or both)",
                        other
                    ))
                }
            }
        } else if arg == "--filter" {
            a.test_filter = Some(next(&mut i, arg)?);
        } else if arg == "--seed" {
            let v = next(&mut i, arg)?;
            a.prop_seed = Some(prop_runner::parse_u64_dec_or_hex(&v, "--seed")?);
        } else if arg == "--seeds" {
            let v = next(&mut i, arg)?;
            let n = prop_runner::parse_u64_dec_or_hex(&v, "--seeds")?;
            if n == 0 {
                return Err("--seeds expects a positive integer".to_string());
            }
            a.prop_seeds = Some(n);
        } else if arg == "--fuzz" {
            let v = next(&mut i, arg)?;
            a.prop_fuzz = Some(prop_runner::parse_fuzz_mode(&v)?);
        } else if arg == "--replay" {
            let v = next(&mut i, arg)?;
            a.prop_replay = Some(prop_runner::parse_replay_spec(&v)?);
        } else if arg == "--trace" {
            a.prop_trace = true;
        } else if arg == "--corpus-dir" {
            a.prop_corpus_dir = Some(PathBuf::from(next(&mut i, arg)?));
        } else if arg == "--fuzz-jobs" {
            let v = next(&mut i, arg)?;
            let n = v
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid --fuzz-jobs value: {}", v))?;
            if n == 0 {
                return Err("--fuzz-jobs expects a positive integer".to_string());
            }
            a.fuzz_jobs = Some(n);
        } else if arg == "--all" {
            a.test_all = true;
        } else if arg == "--dry-run" {
            a.dry_run = true;
        } else if arg == "--verbose" || arg == "-v" {
            a.verbose = true;
        } else if arg == "--quiet" || arg == "-q" {
            a.quiet = true;
        } else if arg == "--json" {
            a.json = true;
        } else if arg == "--batch" {
            a.interp_batch = true;
        } else if arg == "--list-spec-fns" {
            a.list_spec_fns = true;
        } else if arg == "--importers" {
            a.importers = Importers::All;
        } else if arg == "--no-importers" {
            a.importers = Importers::None;
        } else if arg == "--emit-cgus-dir" {
            a.emit_cgus_dir = Some(PathBuf::from(next(&mut i, arg)?));
        } else if arg == "--emit-rt-syms" {
            a.emit_rt_syms = Some(PathBuf::from(next(&mut i, arg)?));
        } else if arg == "--max-fns-per-cgu" {
            let v = next(&mut i, arg)?;
            a.max_fns_per_cgu = Some(
                v.trim()
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-fns-per-cgu: {}", v))?,
            );
        } else if arg == "--inline-small-limit" {
            let v = next(&mut i, arg)?;
            a.inline_small_limit = Some(
                v.trim()
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --inline-small-limit: {}", v))?,
            );
        } else if arg == "--syms" {
            let v = next(&mut i, arg)?;
            let syms: Vec<String> = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            a.runtime_syms = Some(syms);
        } else if !arg.starts_with('-') {
            positional.push(arg.clone());
        } else {
            return Err(format!("unknown option: {}", arg));
        }
        i += 1;
    }

    if a.cmd == "emit-runtime" || a.cmd == "target-info" {
        if !positional.is_empty() {
            return Err(format!(
                "{} expects 0 positional arguments, got {}",
                a.cmd,
                positional.len()
            ));
        }
        return Ok(Some(a));
    }

    if a.cmd == "emit-artifact" && a.from_stdin {
        if let Some(mp) = &a.mod_path {
            a.entry = mp.clone();
            return Ok(Some(a));
        }
        if positional.len() == 1 {
            a.entry = PathBuf::from(&positional[0]);
            return Ok(Some(a));
        }
        return Err("emit-artifact --stdin requires --mod-path <path> or a positional file path".to_string());
    }

    if positional.is_empty() {
        return Err("missing input source file".to_string());
    }
    if a.cmd == "test" {
        a.entries = positional.iter().map(PathBuf::from).collect();
        a.entry = a.entries[0].clone();
        return Ok(Some(a));
    }
    if positional.len() > 1 {
        return Err(format!(
            "expected 1 input source file, got {} ({:?})",
            positional.len(),
            positional
        ));
    }
    a.entry = PathBuf::from(&positional[0]);
    a.entries.push(a.entry.clone());
    Ok(Some(a))
}

fn detect_lang(path: &Path) -> Result<Option<String>, String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("failed to read {}: {}", path.display(), e))?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(crate::expand::extract_lang_from_source(&text))
}

fn write_file_if_changed(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {}", parent.display(), e))?;
        }
    }
    if let Ok(existing) = std::fs::read_to_string(path) {
        if existing == content {
            return Ok(());
        }
    }
    std::fs::write(path, content.as_bytes())
        .map_err(|e| format!("failed to write {}: {}", path.display(), e))
}

fn generate_abi_audit(prog: &AbiProgram) -> String {
    let mut s = String::new();
    s.push_str("Lang-maker Safety Audit Report (bedrockc)\n");
    s.push_str("=========================================\n");
    s.push_str("SMT Solver: <none (ABI surface)>\n");
    s.push_str(&format!(
        "Total audit entries: {}\n\n",
        prog.audit_entries.len()
    ));
    for (loc, detail) in &prog.audit_entries {
        s.push_str(&format!("  - [{}] {}\n", loc, detail));
    }
    s
}

fn run_tool(exe: &Path, args: &[String]) -> Result<(), String> {
    let out = Command::new(exe)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run {}: {}", exe.display(), e))?;
    if !out.status.success() {
        return Err(format!(
            "command failed: {} {}\n{}{}",
            exe.display(),
            args.join(" "),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

fn validate_build_flags(a: &BuildArgs, tgt: &BuildTarget) -> Result<(), String> {
    if a.pgo_generate.is_some() && a.pgo_use.is_some() {
        return Err("cannot combine --pgo-generate and --pgo-use".to_string());
    }
    if a.shared && a.exe {
        return Err("cannot combine --shared and --exe".to_string());
    }
    if tgt.wasm {
        if a.shared {
            return Err(format!(
                "--shared is not supported for {}; use -o <file>.wasm to link a module",
                tgt.name
            ));
        }
        if a.exe {
            return Err(format!(
                "--exe is not supported for {}; use -o <file>.wasm to link a module",
                tgt.name
            ));
        }
        if a.sanitize.is_some() {
            return Err(format!("--sanitize is not supported for {}", tgt.name));
        }
        if a.pgo_generate.is_some() || a.pgo_use.is_some() {
            return Err(format!("PGO is not supported for {}", tgt.name));
        }
    }
    Ok(())
}

fn build_wasm_output(
    clang: &Path,
    base_flags: &[String],
    obj_paths: &[PathBuf],
    out_full: &Path,
    tmp_dir: &Path,
    export_names: &[String],
    host_imports: &[String],
    rt_syms: &HashSet<String>,
) -> Result<(), String> {
    let out_str = out_full.to_string_lossy().to_string();
    if out_str.ends_with(".wasm") {
        let mut all_exports: Vec<String> = export_names.to_vec();
        let has_alloc = rt_syms.contains("bedrock_alloc")
            || rt_syms.contains("bedrock_try_alloc")
            || rt_syms.contains("bedrock_alloc_uninit")
            || rt_syms.contains("bedrock_realloc");
        if has_alloc {
            if !all_exports.iter().any(|e| e == "bedrock_alloc") {
                all_exports.push("bedrock_alloc".to_string());
            }
            if !all_exports.iter().any(|e| e == "bedrock_free") {
                all_exports.push("bedrock_free".to_string());
            }
        } else if rt_syms.contains("bedrock_free")
            && !all_exports.iter().any(|e| e == "bedrock_free")
        {
            all_exports.push("bedrock_free".to_string());
        }
        if !all_exports.iter().any(|e| e == "__heap_base") {
            all_exports.push("__heap_base".to_string());
        }

        let undef_file = tmp_dir.join("host-imports.txt");
        let mut undef_txt = String::new();
        for im in host_imports {
            undef_txt.push_str(im);
            undef_txt.push('\n');
        }
        std::fs::write(&undef_file, undef_txt.as_bytes()).map_err(|e| e.to_string())?;

        let mut args = base_flags.to_vec();
        args.push("-nostdlib".to_string());
        args.push("-Wl,--no-entry".to_string());
        args.push(format!(
            "-Wl,--allow-undefined-file={}",
            undef_file.to_string_lossy()
        ));
        for n in &all_exports {
            args.push(format!("-Wl,--export={}", n));
        }
        for p in obj_paths {
            args.push(p.to_string_lossy().to_string());
        }
        args.push("-o".to_string());
        args.push(out_str);
        run_tool(clang, &args)
    } else if obj_paths.len() == 1 {
        std::fs::copy(&obj_paths[0], out_full).map_err(|e| e.to_string())?;
        Ok(())
    } else {
        let mut args = base_flags.to_vec();
        args.push("-nostdlib".to_string());
        args.push("-r".to_string());
        for p in obj_paths {
            args.push(p.to_string_lossy().to_string());
        }
        args.push("-o".to_string());
        args.push(out_str);
        run_tool(clang, &args)
    }
}

fn link_native_output(
    a: &BuildArgs,
    clang: &Path,
    base_flags: &[String],
    obj_paths: &[PathBuf],
    out_full: &Path,
    has_c_units: bool,
    has_external_c_imports: bool,
) -> Result<(), String> {
    let out_str = out_full.to_string_lossy().to_string();
    let archive_out = !a.shared && !a.exe && out_str.ends_with(".a");

    if a.exe {
        let mut args = base_flags.to_vec();
        for p in obj_paths {
            args.push(p.to_string_lossy().to_string());
        }
        args.push("-lpthread".to_string());
        args.push("-lm".to_string());
        args.push("-o".to_string());
        args.push(out_str);
        run_tool(clang, &args)
    } else if a.shared {
        let mut args = base_flags.to_vec();
        args.push("-shared".to_string());
        args.push("-fPIC".to_string());
        for p in obj_paths {
            args.push(p.to_string_lossy().to_string());
        }
        if cfg!(target_os = "macos") {
            if has_external_c_imports && a.extra_c.is_empty() {
                args.push("-Wl,-undefined,dynamic_lookup".to_string());
            }
        } else if has_c_units {
            args.push("-lpthread".to_string());
        }
        args.push("-o".to_string());
        args.push(out_str);
        run_tool(clang, &args)
    } else if archive_out {
        let _ = std::fs::remove_file(out_full);
        let ar = find_exe("ar", "/usr/bin/ar")?;
        let mut args = vec!["rcs".to_string(), out_str];
        for p in obj_paths {
            args.push(p.to_string_lossy().to_string());
        }
        run_tool(&ar, &args)
    } else if a.lto.is_some() {
        // Must run BEFORE `obj_paths.len() == 1` so LTO bitcode becomes native relocatable `.o`!
        // Strip `-fprofile-generate*` from `clang -r`: `-nostdlib` does not stop Clang from
        // linking `libclang_rt.profile` into the relocatable `.o`, which would duplicate the
        // profile runtime in the final binary and corrupt `.profraw` files.
        let mut args: Vec<String> = base_flags
            .iter()
            .filter(|f| *f != "-fprofile-generate" && !f.starts_with("-fprofile-generate="))
            .cloned()
            .collect();
        args.push("-r".to_string());
        args.push("-nostdlib".to_string());
        for p in obj_paths {
            args.push(p.to_string_lossy().to_string());
        }
        args.push("-o".to_string());
        args.push(out_str);
        run_tool(clang, &args)
    } else if obj_paths.len() == 1 {
        std::fs::copy(&obj_paths[0], out_full).map_err(|e| e.to_string())?;
        Ok(())
    } else {
        let ld = find_exe("ld", "/usr/bin/ld")?;
        let mut args = vec!["-r".to_string()];
        for p in obj_paths {
            args.push(p.to_string_lossy().to_string());
        }
        args.push("-o".to_string());
        args.push(out_str);
        run_tool(&ld, &args)
    }
}

fn build_clang_flags(
    a: &BuildArgs,
    tgt: &BuildTarget,
    opt_level: &str,
) -> Result<(Vec<String>, Vec<String>, Vec<String>), String> {
    let mut base_flags: Vec<String> = tgt.clang_flags.clone();
    base_flags.push(opt_level.to_string());
    if let Some(ref lto) = a.lto {
        match lto.as_str() {
            "thin" => base_flags.push("-flto=thin".to_string()),
            "full" => base_flags.push("-flto".to_string()),
            other => return Err(format!("unsupported --lto value: {}", other)),
        }
    }
    let mut pgo_cache_tag: Vec<String> = Vec::new();
    if let Some(ref pg) = a.pgo_generate {
        if pg.trim().is_empty() {
            base_flags.push("-fprofile-generate".to_string());
        } else {
            let abs = std::fs::canonicalize(pg).unwrap_or_else(|_| PathBuf::from(pg));
            base_flags.push(format!("-fprofile-generate={}", abs.display()));
        }
        base_flags.push("-mllvm".to_string());
        base_flags.push("-vp-counters-per-site=8".to_string());
    }
    if let Some(ref pu) = a.pgo_use {
        let abs = std::fs::canonicalize(pu)
            .map_err(|_| format!("PGO profile data file not found: {}", pu.display()))?;
        let bytes = std::fs::read(&abs).map_err(|e| e.to_string())?;
        let ph = crate::sha256::sha256_hex(&bytes);
        base_flags.push(format!("-fprofile-use={}", abs.display()));
        base_flags.push("-Wno-profile-instr-unprofiled".to_string());
        base_flags.push("-Wno-profile-instr-out-of-date".to_string());
        pgo_cache_tag.push(format!("pgo-sha256={}", ph));
    }
    if a.debug {
        base_flags.push("-g".to_string());
    }
    if let Some(ref san) = a.sanitize {
        match san.as_str() {
            "thread" => {
                base_flags.push("-fsanitize=thread".to_string());
                base_flags.push("-g".to_string());
                base_flags.push("-fno-omit-frame-pointer".to_string());
            }
            "address" => {
                base_flags.push("-fsanitize=address".to_string());
                base_flags.push("-g".to_string());
                base_flags.push("-fno-omit-frame-pointer".to_string());
            }
            "undefined" => {
                base_flags.push("-fsanitize=undefined".to_string());
                base_flags.push("-fno-sanitize-recover=undefined".to_string());
                base_flags.push("-g".to_string());
                base_flags.push("-fno-omit-frame-pointer".to_string());
            }
            "address-undefined" => {
                base_flags.push("-fsanitize=address,undefined".to_string());
                base_flags.push("-fno-sanitize-recover=undefined".to_string());
                base_flags.push("-g".to_string());
                base_flags.push("-fno-omit-frame-pointer".to_string());
            }
            "fuzzer" => {
                base_flags.push("-fsanitize=fuzzer-no-link,address,undefined".to_string());
                base_flags.push("-fno-sanitize-recover=undefined".to_string());
                base_flags.push("-g".to_string());
                base_flags.push("-fno-omit-frame-pointer".to_string());
            }
            other => {
                return Err(format!(
                    "unsupported --sanitize value: {} (expected thread, address, undefined, address-undefined, or fuzzer)",
                    other
                ))
            }
        }
    }
    if a.frame_pointers {
        base_flags.push("-fno-omit-frame-pointer".to_string());
    }

    let mut obj_flags = base_flags.clone();
    if !tgt.wasm {
        obj_flags.push("-fPIC".to_string());
    }
    if tgt.no_dfa_jump_threading {
        obj_flags.extend(["-mllvm".to_string(), NO_DFA_JUMP_THREADING.to_string()]);
        // Thin LTO optimizes again in the linker, which clang does not pass `-mllvm` on to.
        if a.lto.as_deref() == Some("thin") {
            let to_linker = if tgt.wasm || cfg!(target_os = "macos") {
                "-Wl,-mllvm,"
            } else {
                "-Wl,-plugin-opt="
            };
            base_flags.push(format!("{}{}", to_linker, NO_DFA_JUMP_THREADING));
        }
    }
    let mut cache_key_flags = obj_flags.clone();
    cache_key_flags.extend(pgo_cache_tag);
    Ok((base_flags, obj_flags, cache_key_flags))
}

fn run_abi_command(a: &BuildArgs) -> Result<(), String> {
    let t_total = Instant::now();
    let clang = find_clang()?;
    let tgt = resolve_target(&clang, a.target.as_deref(), a.march.as_deref())?;
    validate_build_flags(a, &tgt)?;

    let t_parse = Instant::now();
    let prog = parse_abi_program(&a.entry, tgt.pointer_size)?;
    let parse_ms = t_parse.elapsed().as_secs_f64() * 1000.0;

    if a.cmd == "check" {
        if a.json {
            let out = crate::json::Json::obj(vec![
                ("ok", crate::json::Json::Bool(true)),
                ("entry", crate::json::Json::str(a.entry.display().to_string())),
                ("modules", crate::json::Json::Int(prog.units_order.len() as i64)),
                (
                    "obligations",
                    crate::json::Json::obj(vec![
                        ("total", crate::json::Json::Int(0)),
                        ("tier1", crate::json::Json::Int(0)),
                        ("cache", crate::json::Json::Int(0)),
                        ("z3", crate::json::Json::Int(0)),
                        ("trapped", crate::json::Json::Int(0)),
                        ("rlimit", crate::json::Json::Int(0)),
                    ]),
                ),
                ("diagnostics", crate::json::Json::arr(Vec::new())),
            ]);
            println!("{}", out);
        } else {
            println!(
                "OK: {} (bedrockc ABI, {} fns, {} structs, {:.2} ms)",
                a.entry.display(),
                prog.fns.len(),
                prog.structs.len(),
                parse_ms
            );
        }
        return Ok(());
    }

    if a.cmd == "audit" {
        let report = generate_abi_audit(&prog);
        if let Some(p) = &a.audit {
            write_file_if_changed(p, &report)?;
        } else {
            print!("{}", report);
        }
        return Ok(());
    }

    let opt_level = if let Some(ref o) = a.opt_level {
        o.clone()
    } else if a.dev {
        if std::env::var("BEDROCK_DEV_O0").as_deref() == Ok("1") {
            "-O0".to_string()
        } else {
            "-O1".to_string()
        }
    } else {
        "-O3".to_string()
    };

    // Split CGUs under --dev unless LTO/wasm-whole-program requires a single archive member.
    let force_whole = a.whole_program && (!a.dev || a.lto.is_some());

    let emit_opts = EmitOptions {
        triple: tgt.triple.clone(),
        datalayout: tgt.datalayout.clone(),
        pointer_size: tgt.pointer_size,
        ub_attrs: a.ub_attrs && a.unknown_mode != "trap",
        sanitize: a.sanitize.clone(),
        frame_pointers: a.frame_pointers,
        whole_program: force_whole,
        opt_level: opt_level.clone(),
        debug: a.debug || a.sanitize.is_some(),
    };

    let t_emit = Instant::now();
    let cgus = emit_abi_llvm(&prog, &emit_opts);
    let emit_ms = t_emit.elapsed().as_secs_f64() * 1000.0;
    let total_ll_lines: usize = cgus.iter().map(|c| c.ir.lines().count()).sum();

    if a.cmd == "profile" {
        let total_ms = t_total.elapsed().as_secs_f64() * 1000.0;
        println!("bedrockc Profile: {}", a.entry.display());
        println!("==============================================");
        println!("Phase Timings:");
        println!("  parse+check: {:.2} ms", parse_ms);
        println!("  llvm-emit:   {:.2} ms", emit_ms);
        println!("  total:       {:.2} ms", total_ms);
        println!();
        println!("Program Scale:");
        println!(
            "  units: {} | fns: {} | CGUs: {} | LLVM IR lines: {}",
            prog.units_order.len(),
            prog.fns.len(),
            cgus.len(),
            total_ll_lines
        );
        println!("  obligations: 0 (trapped: 0)");
        return Ok(());
    }

    let out_path = a
        .output
        .as_ref()
        .ok_or_else(|| "build requires -o <output>".to_string())?;
    let out_full = if out_path.is_absolute() {
        out_path.clone()
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(out_path)
    };
    if let Some(parent) = out_full.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    if let Some(rt_syms_path) = &a.emit_rt_syms {
        write_file_if_changed(rt_syms_path, "")?;
    }

    if let Some(ll_path) = &a.emit_ll {
        if cgus.len() == 1 {
            write_file_if_changed(ll_path, &cgus[0].ir)?;
        } else {
            let mut mono_opts = emit_opts.clone();
            mono_opts.whole_program = true;
            let mono = emit_abi_llvm(&prog, &mono_opts);
            write_file_if_changed(ll_path, &mono[0].ir)?;
        }
    }

    let t_clang = Instant::now();
    let clang_ver = cached_clang_version(&clang)?;
    let cache_dir = resolve_cache_dir(Some(&a.entry), a.cache);
    let (base_flags, obj_flags, cache_key_flags) = build_clang_flags(a, &tgt, &opt_level)?;

    let mut jobs = Vec::with_capacity(cgus.len() + a.extra_c.len());
    for cgu in cgus {
        let key = cache_dir
            .as_ref()
            .map(|_| object_cache_key(&clang_ver, "ll", &cache_key_flags, cgu.ir.as_bytes()));
        jobs.push(CompileJob {
            key,
            source: CompileSource::InMemory {
                ext: "ll",
                content: cgu.ir,
            },
            flags: obj_flags.clone(),
        });
    }
    for cf in &a.extra_c {
        let key = cache_dir.as_ref().and_then(|_| {
            hash_c_file_with_includes(cf)
                .map(|h| object_cache_key(&clang_ver, "c-inc", &cache_key_flags, h.as_bytes()))
        });
        jobs.push(CompileJob {
            key,
            source: CompileSource::FilePath(cf.clone()),
            flags: obj_flags.clone(),
        });
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "bedrockc-build-{}-{}",
        std::process::id(),
        t_total.elapsed().as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;

    let export_names: Vec<String> = prog
        .fns
        .iter()
        .filter(|f| f.kind == crate::abi::parse::FnKind::ExportC)
        .map(|f| f.c_symbol.clone().unwrap_or_else(|| f.name.clone()))
        .collect();
    let mut host_imports: Vec<String> = prog
        .imports
        .values()
        .map(|im| im.c_name.clone())
        .filter(|n| !is_runtime_symbol(n))
        .collect();
    host_imports.sort();
    host_imports.dedup();
    let has_ext_imports = !host_imports.is_empty();
    let has_c_units = !a.extra_c.is_empty();

    let build_res = (|| -> Result<(usize, usize), String> {
        let (obj_paths, hits, misses) = compile_objects_parallel(
            &clang,
            &jobs,
            &tmp_dir,
            cache_dir.as_deref(),
            a.jobs,
        )?;
        if tgt.wasm {
            let empty_rt = HashSet::new();
            build_wasm_output(
                &clang,
                &base_flags,
                &obj_paths,
                &out_full,
                &tmp_dir,
                &export_names,
                &host_imports,
                &empty_rt,
            )?;
        } else {
            link_native_output(
                a,
                &clang,
                &base_flags,
                &obj_paths,
                &out_full,
                has_c_units,
                has_ext_imports,
            )?;
        }

        if let Some(h_path) = &a.emit_h {
            let hdr = generate_abi_c_header(&prog);
            write_file_if_changed(h_path, &hdr)?;
        }
        if let Some(audit_path) = &a.audit {
            let report = generate_abi_audit(&prog);
            write_file_if_changed(audit_path, &report)?;
        }
        Ok((hits, misses))
    })();

    let _ = std::fs::remove_dir_all(&tmp_dir);
    let (hits, misses) = build_res?;
    let clang_ms = t_clang.elapsed().as_secs_f64() * 1000.0;
    let total_ms = t_total.elapsed().as_secs_f64() * 1000.0;

    if a.json {
        let out = crate::json::Json::obj(vec![
            ("ok", crate::json::Json::Bool(true)),
            ("output", crate::json::Json::str(out_path.display().to_string())),
            ("fns", crate::json::Json::Int(prog.fns.len() as i64)),
            ("cgus", crate::json::Json::Int(jobs.len() as i64)),
            ("diagnostics", crate::json::Json::arr(Vec::new())),
        ]);
        println!("{}", out);
    } else {
        println!(
            "Built {} (bedrockc ABI, {} fns, {} CGUs, cache: {} hits / {} compiled, {:.1} ms)",
            out_path.display(),
            prog.fns.len(),
            jobs.len(),
            hits,
            misses,
            total_ms
        );
    }

    if a.profile {
        println!("\nbedrockc Profile: {}", a.entry.display());
        println!("==============================================");
        println!("Phase Timings:");
        println!("  parse+check: {:.2} ms", parse_ms);
        println!("  llvm-emit:   {:.2} ms", emit_ms);
        println!("  clang+link:  {:.2} ms", clang_ms);
        println!("  total:       {:.2} ms", total_ms);
        println!();
        println!("Program Scale:");
        println!(
            "  units: {} | fns: {} | LLVM IR lines: {} | CGUs: {} (hits: {}, compiled: {})",
            prog.units_order.len(),
            prog.fns.len(),
            total_ll_lines,
            jobs.len(),
            hits,
            misses
        );
        println!("  obligations: 0 (trapped: 0)");
    }

    Ok(())
}

fn resolve_proof_cache_dir(entry: &Path, enabled: bool) -> Option<PathBuf> {
    if !enabled {
        return None;
    }
    if let Ok(env_dir) = std::env::var("BEDROCK_PROOF_CACHE_DIR") {
        let s = env_dir.trim();
        let lower = s.to_ascii_lowercase();
        if matches!(lower.as_str(), "none" | "off" | "0") {
            return None;
        }
        if !s.is_empty() {
            return Some(PathBuf::from(s));
        }
    }
    let root = crate::expand::find_repo_root(entry);
    Some(root.join(".bedrock-proof-cache"))
}

fn print_backend_timings(built: &crate::kernel::backend::Built) {
    let (fns, units) = (built.core_fns, built.units.len());
    println!("  lower:       {:.2} ms ({} of {fns} functions)", built.lower_ms, built.lowered);
    println!("  llvm-emit:   {:.2} ms ({} of {units} units)", built.emit_ms, built.written);
}

fn print_check_timings(t: &crate::kernel::CheckTimings, spec_ms: f64) {
    println!("  parse:       {:.2} ms", t.parse_ms);
    println!("  elaborate:   {:.2} ms", t.elaborate_ms);
    println!("  ownership:   {:.2} ms", t.ownership_ms);
    println!("  effects:     {:.2} ms", t.effects_ms);
    println!("  obligations: {:.2} ms", t.obligations_ms);
    println!("  smt-check:   {:.2} ms", t.smt_ms);
    println!("  specialize:  {:.2} ms", spec_ms);
    if t.cached_modules > 0 || t.checked_modules > 0 {
        println!(
            "  modules:     {} checked, {} cached",
            t.checked_modules, t.cached_modules
        );
    }
}

fn print_checked(
    a: &BuildArgs,
    modules: usize,
    unchanged: usize,
    spec_fns: usize,
    smt: &SmtStats,
    start: Instant,
) {
    if a.json {
        let out = crate::json::Json::obj(vec![
            ("ok", crate::json::Json::Bool(true)),
            ("entry", crate::json::Json::str(a.entry.display().to_string())),
            ("modules", crate::json::Json::Int(modules as i64)),
            ("unchanged", crate::json::Json::Int(unchanged as i64)),
            ("spec_fns", crate::json::Json::Int(spec_fns as i64)),
            (
                "obligations",
                crate::json::Json::obj(vec![
                    ("total", crate::json::Json::Int(smt.total as i64)),
                    ("tier1", crate::json::Json::Int(smt.tier1_proven as i64)),
                    ("cache", crate::json::Json::Int(smt.tier2_cache_hits as i64)),
                    ("z3", crate::json::Json::Int(smt.tier3_z3_calls as i64)),
                    ("trapped", crate::json::Json::Int(smt.trapped as i64)),
                    (
                        "rlimit",
                        crate::json::Json::Int(
                            (if smt.rlimit != 0 {
                                smt.rlimit
                            } else {
                                a.rlimit.unwrap_or(5_000_000)
                            }) as i64,
                        ),
                    ),
                ]),
            ),
            (
                "elapsed_ms",
                crate::json::Json::Num(
                    (start.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
                ),
            ),
            ("diagnostics", crate::json::Json::arr(Vec::new())),
        ]);
        println!("{}", out);
        return;
    }
    let unchanged = if unchanged > 0 { format!(" ({unchanged} unchanged)") } else { String::new() };
    println!(
        "Checked {} (bedrockc, {} modules{}, {} spec fns, {} obls: {} T1 / {} cache / {} {} / trapped: {}, {:.1} ms)",
        a.entry.display(),
        modules,
        unchanged,
        spec_fns,
        smt.total,
        smt.tier1_proven,
        smt.tier2_cache_hits,
        smt.tier3_z3_calls,
        crate::z3_ffi::SOLVER_NAME,
        smt.trapped,
        start.elapsed().as_secs_f64() * 1000.0
    );
}

/// Check the modules that use the entry, and say what that found. Fails if any of them does.
fn check_importers(a: &BuildArgs, session: &mut CheckSession) -> Result<(), String> {
    if a.importers == Importers::None {
        return Ok(());
    }
    let start = Instant::now();
    let report = session.check_importers(a.importers == Importers::All);
    let cwd = std::env::current_dir().unwrap_or_default();
    let list = |paths: Vec<&String>| {
        let shown = paths.iter().take(5).map(|p| {
            Path::new(p).strip_prefix(&cwd).unwrap_or(Path::new(p)).display().to_string()
        });
        let mut shown = shown.collect::<Vec<_>>().join(", ");
        if paths.len() > 5 {
            shown += &format!(" and {} more", paths.len() - 5);
        }
        shown
    };
    let changed = list(report.changed.iter().collect());
    let unknown = if report.unknown > 0 {
        format!(
            "\n  {} modules that use it have never passed a check here, so they were not checked; --importers checks them",
            report.unknown
        )
    } else {
        String::new()
    };
    if report.failures.is_empty() {
        if !a.json {
            if a.importers == Importers::All && report.passed == 0 {
                println!("  No module in the repository uses it");
            }
            if !changed.is_empty() {
                println!("  Interface changed: {changed}{unknown}");
            }
            if report.passed > 0 {
                let ms = start.elapsed().as_secs_f64() * 1000.0;
                println!("  {} modules that use it pass too ({ms:.1} ms)", report.passed);
            }
        }
        return Ok(());
    }
    let errors: Vec<&str> = report.failures.iter().map(|(_, e)| e.trim_end()).collect();
    let mut summary = format!(
        "{} passes, but {} of the modules that use it {} not: {}",
        a.entry.display(),
        errors.len(),
        if errors.len() == 1 { "does" } else { "do" },
        list(report.failures.iter().map(|(p, _)| p).collect()),
    );
    if !changed.is_empty() {
        summary += &format!("\n  Interface changed: {changed}{unknown}");
    }
    if report.passed > 0 {
        summary += &format!("\n  {} others pass", report.passed);
    }
    if report.blocked > 0 {
        summary += &format!("\n  {} not checked because they import one that fails", report.blocked);
    }
    Err(format!("{}\n{}", errors.join("\n"), summary))
}

fn spec_settings<'a>(
    a: &BuildArgs,
    target: &BuildTarget,
    proof_cache_dir: Option<&'a Path>,
) -> SpecSettings<'a> {
    let unknown_trap = a.unknown_mode == "trap";
    SpecSettings {
        pointer_size: target.pointer_size,
        checked: a.checked || unknown_trap,
        unknown_trap,
        proof_cache_dir,
        rlimit: a.rlimit.unwrap_or(5_000_000),
        max_specializations: a.max_specializations,
        unlimited: a.unlimited_specializations,
        checking: a.cmd == "check",
    }
}

fn run_kernel_command(a: &BuildArgs) -> Result<(), String> {
    use crate::kernel::check_cache::{CheckReport, EntryCheck, Want};
    use crate::kernel::backend::{build_units, prefetch_kept, BackendOptions};
    use crate::kernel::llvm_emit::LlvmEmitOptions;
    use crate::kernel::lower::LowerOptions;
    use crate::kernel::runtime::{emit_c_runtime_source, generate_audit_report, generate_c_header};
    use crate::kernel::specialize::specialize_program;
    use crate::kernel::{check_program, CheckOptions};

    let t_total = Instant::now();
    let clang = find_clang()?;
    let tgt = resolve_target(&clang, a.target.as_deref(), a.march.as_deref())?;
    validate_build_flags(a, &tgt)?;
    let proof_cache = resolve_proof_cache_dir(&a.entry, a.cache);
    let rlimit = a.rlimit.unwrap_or(5_000_000);
    let unknown_trap = a.unknown_mode == "trap";
    let check_opts = CheckOptions {
        proof_cache_dir: proof_cache.clone(),
        use_expand_cache: a.cache,
        checked_mode: unknown_trap,
        rlimit,
    };

    let uses_proof_db = std::env::var("BEDROCK_PROOF_DB").is_ok_and(|v| !v.trim().is_empty());
    let want = match a.cmd.as_str() {
        "build" | "profile" => Want::Program,
        _ if a.list_spec_fns => Want::Names,
        _ => Want::Nothing,
    };
    // A build repeats only what an edit affects, but what it keeps of the rest does not say
    // which obligations are trapped.
    let is_incremental = match want {
        Want::Program => !unknown_trap,
        Want::Names | Want::Nothing => a.cmd == "check",
    };
    let settings = spec_settings(a, &tgt, proof_cache.as_deref());
    let mut session = None;
    if is_incremental && a.cache && !uses_proof_db {
        session = CheckSession::new(&a.entry, &check_opts, settings);
    }
    let build_cfg = if want == Want::Program {
        let opt_level = if let Some(ref o) = a.opt_level {
            o.clone()
        } else if a.dev {
            if std::env::var("BEDROCK_DEV_O0").as_deref() == Ok("1") {
                "-O0".to_string()
            } else {
                "-O1".to_string()
            }
        } else {
            "-O3".to_string()
        };
        let force_whole = a.whole_program && (!a.dev || a.lto.is_some());
        let inline_small_limit = a.inline_small_limit.unwrap_or_else(|| {
            if matches!(opt_level.as_str(), "-O2" | "-O3") {
                if a.lto.is_some() { 28 } else { 96 }
            } else {
                0
            }
        });
        let default_cgu_fns = if a.dev { 80 } else { 240 };
        let max_fns_per_cgu = a.max_fns_per_cgu.unwrap_or(default_cgu_fns).max(1);
        let (base_flags, obj_flags, cache_key_flags) = build_clang_flags(a, &tgt, &opt_level)?;
        let objects = ObjectCache {
            dir: resolve_cache_dir(Some(&a.entry), a.cache),
            clang_version: cached_clang_version(&clang)?,
            flags: cache_key_flags,
        };
        Some((
            force_whole,
            inline_small_limit,
            max_fns_per_cgu,
            base_flags,
            obj_flags,
            objects,
        ))
    } else {
        None
    };
    let mut prefetched_kept: Option<(PathBuf, crate::parallel::Background<Option<crate::kernel::backend::Kept>>)> = None;
    if let Some((force_whole, inline_small_limit, max_fns_per_cgu, _, _, ref objects)) = build_cfg {
        if objects.dir.is_some() {
            if let Some(s) = &mut session {
                let entry_mod_path = s.entry_path();
                let symbol_prefix = if a.external_runtime && !force_whole {
                    let root_dir = crate::expand::find_repo_root(&a.entry);
                    let rel = Path::new(&entry_mod_path)
                        .strip_prefix(&root_dir)
                        .unwrap_or_else(|_| Path::new(&entry_mod_path));
                    let h = crate::sha256::sha256_hex(rel.to_string_lossy().as_bytes());
                    Some(format!("r{}_", &h[..8]))
                } else {
                    None
                };
                let lower_opts_pre = LowerOptions {
                    checked: a.checked,
                    static_cpu_features: tgt.static_cpu_features,
                    possible_cpu_features: Some(tgt.possible_cpu_features),
                    trapped_obls: Vec::new(),
                };
                let emit_opts_pre = LlvmEmitOptions {
                    debug: a.debug,
                    ub_attrs: a.ub_attrs && !unknown_trap,
                    frame_pointers: a.frame_pointers,
                    sanitize: a.sanitize.clone(),
                    static_cpu_features: tgt.static_cpu_features,
                    whole_program: force_whole,
                    max_fns_per_cgu,
                    inline_small_limit,
                    symbol_prefix,
                    coverage_guided: false,
                };
                let ObjectCache { clang_version, flags, .. } = objects;
                let key_settings = (&tgt, &lower_opts_pre, &emit_opts_pre, clang_version, flags);
                let file = s.output_file(&format!("{key_settings:?}"));
                prefetched_kept = Some((file.clone(), prefetch_kept(file)));
            }
        }
    }
    let mut session_artifacts = None;
    let mut respecialized = None;
    if let Some(s) = &mut session {
        match s.check_entry(want)? {
            EntryCheck::Passed(report) => {
                if let Some(program) = s.program.take() {
                    respecialized = Some((s.entry_path(), program, report, s.timings.clone()));
                } else {
                    let CheckReport { modules, unchanged, spec_fns, stats, spec_ms } = report;
                    if a.list_spec_fns {
                        s.spec_fns.iter().for_each(|name| println!("{name}"));
                        return Ok(());
                    }
                    if a.json {
                        check_importers(a, s)?;
                        print_checked(a, modules, unchanged, spec_fns, &stats, t_total);
                        return Ok(());
                    }
                    print_checked(a, modules, unchanged, spec_fns, &stats, t_total);
                    if a.profile {
                        println!("Phase Timings:");
                        print_check_timings(&s.timings, spec_ms);
                    }
                    return check_importers(a, s);
                }
            }
            EntryCheck::NeedsWholeProgram => {
                if let Some((ep, arts, unchanged)) = s.take_artifacts() {
                    session_artifacts = Some((ep, arts, unchanged, s.timings.clone()));
                }
            }
            EntryCheck::Unsupported => session = None,
        }
    }

    // The process exits soon after this function returns, so don't spend a second or more
    // freeing the whole program's trees one node at a time.
    use std::mem::ManuallyDrop;
    let _saves = session.as_mut().map(|s| std::mem::take(&mut s.saves));
    let mut session = ManuallyDrop::new(session);
    let mut trapped_obls = Vec::new();
    let solver_ver;
    let (entry_mod_path, spec_prog, all_smt, ctimings, module_count, unchanged_count, spec_ms);
    let is_respecialized = respecialized.is_some();
    if let Some((entry, (program, solver), report, timings)) = respecialized {
        entry_mod_path = entry;
        solver_ver = solver;
        spec_prog = ManuallyDrop::new(program);
        all_smt = report.stats;
        ctimings = timings;
        module_count = report.modules;
        unchanged_count = report.unchanged;
        spec_ms = report.spec_ms;
    } else {
        let arts;
        (entry_mod_path, arts, ctimings, unchanged_count) =
            if let Some((ep, arts, unchanged, ct)) = session_artifacts {
                (ep, arts, ct, unchanged)
            } else {
                let (ep, arts, ct) = if a.cache && uses_proof_db {
                    let proof_db_uri = std::env::var("BEDROCK_PROOF_DB").unwrap_or_default();
                    let pdb = crate::codedb::open_shared_proof_db(proof_db_uri.trim())?;
                    let mut store = crate::codedb::load_proof_store_from_db(&pdb, false)?;
                    let checked = crate::kernel::check_program_with_store(
                        &a.entry,
                        &check_opts,
                        Some(&mut store),
                    )?;
                    let _ = crate::codedb::flush_proof_store_to_db(&pdb, &store);
                    checked
                } else {
                    check_program(&a.entry, &check_opts)?
                };
                let unchanged = ct.cached_modules;
                (ep, arts, ct, unchanged)
            };
        let arts = ManuallyDrop::new(arts);
        module_count = arts.len();

        // Always run specialization so `check` ALSO verifies deferred `sizeof` obligations
        // (target pointer size!), polymorphic recursion, and whole-program `with-epoch` safety!
        let t_spec = Instant::now();
        let (program, def_stats, solver, trapped_deferred) =
            specialize_program(&entry_mod_path, &arts, &settings)?;
        spec_prog = ManuallyDrop::new(program);
        solver_ver = solver;
        spec_ms = t_spec.elapsed().as_secs_f64() * 1000.0;
        let mut stats = ctimings.smt_stats.clone();
        stats.merge(&def_stats);
        all_smt = stats;

        let trapped = arts
            .iter()
            .flat_map(|art| &art.checked_obls)
            .filter(|o| o.outcome == crate::kernel::ast::ObligationOutcome::Trapped);
        trapped_obls.extend(trapped.cloned());
        trapped_obls.extend(trapped_deferred);
        if let (Some(s), "check", false) = (&mut *session, a.cmd.as_str(), a.list_spec_fns) {
            s.record_program(spec_prog.fns.len(), &def_stats);
        }
    }

    if a.cmd == "check" {
        if a.list_spec_fns {
            for f in &spec_prog.fns {
                println!("{}", f.name);
            }
            return Ok(());
        }
        if a.json {
            if let Some(s) = &mut *session {
                check_importers(a, s)?;
            }
            print_checked(a, module_count, unchanged_count, spec_prog.fns.len(), &all_smt, t_total);
            return Ok(());
        }
        print_checked(a, module_count, unchanged_count, spec_prog.fns.len(), &all_smt, t_total);
        if a.profile {
            println!("Phase Timings:");
            print_check_timings(&ctimings, spec_ms);
        }
        if let Some(s) = &mut *session {
            check_importers(a, s)?;
        }
        return Ok(());
    }

    if a.cmd == "audit" {
        let report = generate_audit_report(&spec_prog.audits, &solver_ver);
        if let Some(p) = &a.audit {
            write_file_if_changed(p, &report)?;
        } else {
            print!("{}", report);
        }
        return Ok(());
    }

    let (
        force_whole,
        inline_small_limit,
        max_fns_per_cgu,
        base_flags,
        obj_flags,
        objects,
    ) = build_cfg.expect("build_cfg initialized for build/profile commands");

    let has_trapped = !trapped_obls.is_empty();
    let lower_opts = LowerOptions {
        checked: a.checked,
        static_cpu_features: tgt.static_cpu_features,
        possible_cpu_features: Some(tgt.possible_cpu_features),
        trapped_obls,
    };
    let symbol_prefix = if a.external_runtime && !force_whole {
        let root_dir = crate::expand::find_repo_root(&a.entry);
        let rel = Path::new(&entry_mod_path)
            .strip_prefix(&root_dir)
            .unwrap_or_else(|_| Path::new(&entry_mod_path));
        let h = crate::sha256::sha256_hex(rel.to_string_lossy().as_bytes());
        Some(format!("r{}_", &h[..8]))
    } else {
        None
    };

    let emit_opts = LlvmEmitOptions {
        debug: a.debug,
        ub_attrs: a.ub_attrs && !unknown_trap && !has_trapped,
        frame_pointers: a.frame_pointers,
        sanitize: a.sanitize.clone(),
        static_cpu_features: tgt.static_cpu_features,
        whole_program: force_whole,
        max_fns_per_cgu,
        inline_small_limit,
        symbol_prefix,
        coverage_guided: false,
    };

    let kept = match &mut *session {
        Some(s) if is_respecialized && objects.dir.is_some() => {
            let ObjectCache { clang_version, flags, .. } = &objects;
            let settings = (&tgt, &lower_opts, &emit_opts, clang_version, flags);
            Some(s.output_file(&format!("{settings:?}")))
        }
        _ => None,
    };
    let matching_prefetch = match (kept.as_ref(), prefetched_kept) {
        (Some(k), Some((pk, bg))) if *k == pk => Some(bg),
        _ => None,
    };
    let backend = BackendOptions {
        target: &tgt,
        lower: lower_opts,
        emit: emit_opts,
        kept: kept.as_deref(),
        prefetched_kept: matching_prefetch,
        all_texts: a.emit_cgus_dir.is_some(),
        whole_text: a.emit_ll.is_some(),
    };
    let mut built = build_units(&spec_prog, backend, &objects)?;

    if let Some(ref cgu_dir) = a.emit_cgus_dir {
        std::fs::create_dir_all(cgu_dir).map_err(|e| e.to_string())?;
        let mut emitted: HashSet<std::ffi::OsString> = HashSet::with_capacity(built.units.len());
        for (idx, unit) in built.units.iter().enumerate() {
            let safe_id: String = unit
                .id
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
                .collect();
            let fname = format!("{:04}_{}.ll", idx, safe_id);
            let p = cgu_dir.join(&fname);
            write_file_if_changed(&p, unit.text.as_deref().unwrap_or_default())?;
            emitted.insert(std::ffi::OsString::from(fname));
        }
        if let Ok(entries) = std::fs::read_dir(cgu_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().is_some_and(|e| e == "ll")
                    && !emitted.contains(&entry.file_name())
                {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        if a.output.is_none() {
            return Ok(());
        }
    }

    if a.cmd == "profile" {
        let total_ms = t_total.elapsed().as_secs_f64() * 1000.0;
        println!("bedrockc Profile: {}", a.entry.display());
        println!("==============================================");
        println!("Phase Timings:");
        print_check_timings(&ctimings, spec_ms);
        print_backend_timings(&built);
        println!("  total:       {:.2} ms", total_ms);
        println!();
        println!("Program Scale:");
        println!(
            "  modules: {} ({} checked, {} cached) | spec fns: {} | core fns: {} | CGUs: {} | LLVM IR lines: {}",
            module_count,
            ctimings.checked_modules,
            ctimings.cached_modules,
            spec_prog.fns.len(),
            built.core_fns,
            built.units.len(),
            built.ir_lines
        );
        let z3_total = all_smt.tier2_cache_hits + all_smt.tier3_z3_calls;
        let hit_pct = if z3_total == 0 {
            100.0
        } else {
            (all_smt.tier2_cache_hits as f64) * 100.0 / (z3_total as f64)
        };
        println!(
            "  obligations: {} (T1: {}, cache: {}, libz3: {}, trapped: {}, rlimit: {})",
            all_smt.total,
            all_smt.tier1_proven,
            all_smt.tier2_cache_hits,
            all_smt.tier3_z3_calls,
            all_smt.trapped,
            if all_smt.rlimit != 0 { all_smt.rlimit } else { rlimit }
        );
        println!(
            "  Proof cache hit rate: {:.1}% ({}/{})",
            hit_pct, all_smt.tier2_cache_hits, z3_total
        );
        return Ok(());
    }

    let out_path = a
        .output
        .as_ref()
        .ok_or_else(|| "build requires -o <output>".to_string())?;
    let out_full = if out_path.is_absolute() {
        out_path.clone()
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(out_path)
    };
    if let Some(parent) = out_full.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    if let Some(rt_syms_path) = &a.emit_rt_syms {
        let mut syms: Vec<&str> = built
            .needed_runtime_syms
            .iter()
            .map(|s| s.as_str())
            .collect();
        syms.sort_unstable();
        let body = if syms.is_empty() {
            String::new()
        } else {
            format!("{}\n", syms.join("\n"))
        };
        write_file_if_changed(rt_syms_path, &body)?;
    }

    if let (Some(ll_path), Some(text)) = (&a.emit_ll, &built.whole_text) {
        write_file_if_changed(ll_path, text)?;
    }

    let t_clang = Instant::now();
    let rt_c = if a.external_runtime {
        None
    } else {
        emit_c_runtime_source(&built.needed_runtime_syms)
    };
    let has_c_units = rt_c.is_some() || !a.extra_c.is_empty();

    let unit_count = built.units.len();
    let mut jobs = Vec::with_capacity(unit_count + a.extra_c.len() + 1);
    for unit in &mut built.units {
        let source = match unit.text.take() {
            Some(content) => CompileSource::InMemory { ext: "ll", content },
            None => CompileSource::Cached,
        };
        jobs.push(CompileJob { key: unit.object.take(), source, flags: obj_flags.clone() });
    }
    if let Some(content) = rt_c {
        jobs.push(CompileJob {
            key: objects.key("c", content.as_bytes()),
            source: CompileSource::InMemory { ext: "c", content },
            flags: obj_flags.clone(),
        });
    }
    for cf in &a.extra_c {
        jobs.push(CompileJob {
            key: hash_c_file_with_includes(cf).and_then(|h| objects.key("c-inc", h.as_bytes())),
            source: CompileSource::FilePath(cf.clone()),
            flags: obj_flags.clone(),
        });
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "bedrockc-build-{}-{}",
        std::process::id(),
        t_total.elapsed().as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;

    let export_names: Vec<String> = spec_prog.exports_c.iter().map(|ex| ex.name.clone()).collect();
    let mut host_imports: Vec<String> = spec_prog
        .imports_c
        .iter()
        .map(|im| im.name.clone())
        .filter(|n| !is_runtime_symbol(n))
        .collect();
    host_imports.sort();
    host_imports.dedup();
    let has_ext_imports = !host_imports.is_empty();

    let build_res = (|| -> Result<(usize, usize), String> {
        let (obj_paths, hits, misses) = compile_objects_parallel(
            &clang,
            &jobs,
            &tmp_dir,
            objects.dir.as_deref(),
            a.jobs,
        )?;

        if tgt.wasm {
            build_wasm_output(
                &clang,
                &base_flags,
                &obj_paths,
                &out_full,
                &tmp_dir,
                &export_names,
                &host_imports,
                &built.needed_runtime_syms,
            )?;
        } else {
            link_native_output(
                a,
                &clang,
                &base_flags,
                &obj_paths,
                &out_full,
                has_c_units,
                has_ext_imports,
            )?;
        }

        if let Some(h_path) = &a.emit_h {
            let hdr = generate_c_header(&spec_prog.exports_c, &spec_prog.structs);
            write_file_if_changed(h_path, &hdr)?;
        }
        if let Some(audit_path) = &a.audit {
            let report = generate_audit_report(&spec_prog.audits, &solver_ver);
            write_file_if_changed(audit_path, &report)?;
        }
        Ok((hits, misses))
    })();

    let _ = std::fs::remove_dir_all(&tmp_dir);
    let (hits, misses) = build_res?;
    let clang_ms = t_clang.elapsed().as_secs_f64() * 1000.0;
    let total_ms = t_total.elapsed().as_secs_f64() * 1000.0;

    if a.json {
        let out = crate::json::Json::obj(vec![
            ("ok", crate::json::Json::Bool(true)),
            ("output", crate::json::Json::str(out_path.display().to_string())),
            ("spec_fns", crate::json::Json::Int(spec_prog.fns.len() as i64)),
            ("cgus", crate::json::Json::Int(unit_count as i64)),
            (
                "obligations",
                crate::json::Json::obj(vec![
                    ("total", crate::json::Json::Int(all_smt.total as i64)),
                    ("tier1", crate::json::Json::Int(all_smt.tier1_proven as i64)),
                    ("cache", crate::json::Json::Int(all_smt.tier2_cache_hits as i64)),
                    ("z3", crate::json::Json::Int(all_smt.tier3_z3_calls as i64)),
                    ("trapped", crate::json::Json::Int(all_smt.trapped as i64)),
                ]),
            ),
            ("diagnostics", crate::json::Json::arr(Vec::new())),
        ]);
        println!("{}", out);
        return Ok(());
    }

    println!(
        "Built {} (bedrockc, {} fns, {} CGUs, cache: {} hits / {} compiled, obls: {} T1 / {} cache / {} Z3, {:.1} ms)",
        out_path.display(),
        spec_prog.fns.len(),
        unit_count,
        hits,
        misses,
        all_smt.tier1_proven,
        all_smt.tier2_cache_hits,
        all_smt.tier3_z3_calls,
        total_ms
    );

    if a.profile {
        println!("\nbedrockc Profile: {}", a.entry.display());
        println!("==============================================");
        println!("Phase Timings:");
        print_check_timings(&ctimings, spec_ms);
        print_backend_timings(&built);
        println!("  clang+link:  {:.2} ms", clang_ms);
        println!("  total:       {:.2} ms", total_ms);
        println!(
            "  obligations: {} (T1: {}, cache: {}, libz3: {}, trapped: {}, rlimit: {})",
            all_smt.total,
            all_smt.tier1_proven,
            all_smt.tier2_cache_hits,
            all_smt.tier3_z3_calls,
            all_smt.trapped,
            if all_smt.rlimit != 0 { all_smt.rlimit } else { rlimit }
        );
    }

    Ok(())
}

fn parse_interp_arg(s: &str, ty: crate::kernel::core_ir::CoreType) -> Result<crate::kernel::core_interp::InterpVal, String> {
    use crate::kernel::core_interp::InterpVal;
    use crate::kernel::core_ir::CoreType;
    let t = s.trim();
    match ty {
        CoreType::I1 => match t {
            "1" | "true" | "#t" => Ok(InterpVal::Int(1, CoreType::I1)),
            "0" | "false" | "#f" => Ok(InterpVal::Int(0, CoreType::I1)),
            _ => Err(format!("invalid bool/i1 arg `{}`", s)),
        },
        CoreType::I8 | CoreType::I16 | CoreType::I32 | CoreType::I64 => {
            let v = if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                i128::from_str_radix(hex, 16)
                    .map_err(|_| format!("invalid hex integer arg `{}`", s))?
            } else {
                t.parse::<i128>()
                    .map_err(|_| format!("invalid integer arg `{}`", s))?
            };
            Ok(InterpVal::Int(v, ty))
        }
        CoreType::F64 => {
            let f = match t {
                "+nan.0" | "nan" | "NaN" => f64::NAN,
                "+inf.0" | "inf" | "+inf" | "Infinity" => f64::INFINITY,
                "-inf.0" | "-inf" | "-Infinity" => f64::NEG_INFINITY,
                _ => t
                    .parse::<f64>()
                    .map_err(|_| format!("invalid f64 arg `{}`", s))?,
            };
            Ok(InterpVal::Float(f))
        }
        CoreType::Ptr => {
            if t == "null" || t == "0" {
                Ok(InterpVal::Ptr(0))
            } else if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                let addr = u64::from_str_radix(hex, 16)
                    .map_err(|_| format!("invalid hex ptr arg `{}`", s))?;
                Ok(InterpVal::Ptr(addr))
            } else {
                let addr = t
                    .parse::<u64>()
                    .map_err(|_| format!("invalid ptr arg `{}`", s))?;
                Ok(InterpVal::Ptr(addr))
            }
        }
        other => Err(format!("unsupported CLI interpreter arg type {:?}", other)),
    }
}

fn escape_sexpr_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_interp_val_sexpr(v: &crate::kernel::core_interp::InterpVal) -> String {
    use crate::kernel::core_interp::InterpVal;
    match v {
        InterpVal::Int(n, _) => n.to_string(),
        InterpVal::Float(f) => {
            if f.is_nan() {
                "+nan.0".to_string()
            } else if f.is_infinite() {
                if f.is_sign_negative() {
                    "-inf.0".to_string()
                } else {
                    "+inf.0".to_string()
                }
            } else if *f == 0.0 && f.is_sign_negative() {
                "-0.0".to_string()
            } else {
                let s = format!("{:?}", f);
                if s.contains('.') || s.contains('e') || s.contains('E') {
                    s
                } else {
                    format!("{}.0", s)
                }
            }
        }
        InterpVal::Ptr(p) => p.to_string(),
        InterpVal::Vec(elems, _) => {
            let parts: Vec<String> = elems.iter().map(format_interp_val_sexpr).collect();
            format!("#({})", parts.join(" "))
        }
        InterpVal::Void => "#<void>".to_string(),
    }
}

fn run_interp_command(a: &BuildArgs) -> Result<(), String> {
    use crate::kernel::core_interp::{
        format_interp_val, interp_core_prog, InterpOptions, InterpResult,
    };
    use crate::kernel::lower::{lower_to_core_ir, LowerOptions};
    use crate::kernel::specialize::specialize_program;
    use crate::kernel::{check_program, CheckOptions};

    let clang = find_clang()?;
    let tgt = resolve_target(&clang, a.target.as_deref(), a.march.as_deref())?;
    let proof_cache = resolve_proof_cache_dir(&a.entry, a.cache);
    let rlimit = a.rlimit.unwrap_or(5_000_000);
    let unknown_trap = a.unknown_mode == "trap";
    let check_opts = CheckOptions {
        proof_cache_dir: proof_cache.clone(),
        use_expand_cache: a.cache,
        checked_mode: unknown_trap,
        rlimit,
    };
    let (entry_mod_path, arts, _) = check_program(&a.entry, &check_opts)?;
    let settings = spec_settings(a, &tgt, proof_cache.as_deref());
    let (spec_prog, _, _, trapped_deferred) =
        specialize_program(&entry_mod_path, &arts, &settings)?;
    let mut trapped_obls = Vec::new();
    for art in &arts {
        for o in &art.checked_obls {
            if o.outcome == crate::kernel::ast::ObligationOutcome::Trapped {
                trapped_obls.push(o.clone());
            }
        }
    }
    trapped_obls.extend(trapped_deferred);

    let lower_opts = LowerOptions {
        checked: a.checked,
        static_cpu_features: tgt.static_cpu_features,
        possible_cpu_features: Some(tgt.possible_cpu_features),
        trapped_obls,
    };
    let core_prog = lower_to_core_ir(&spec_prog, &tgt, &lower_opts)?;

    let interp_opts = InterpOptions {
        step_limit: a.step_limit.unwrap_or(5_000_000),
        ptr_size: tgt.pointer_size,
        static_cpu_features: tgt.static_cpu_features.unwrap_or(0),
    };

    if a.interp_batch {
        use std::io::{BufRead, Write};
        use crate::kernel::core_interp::InterpSession;
        use std::cell::RefCell;
        use std::rc::Rc;
        use crate::kernel::core_interp::InterpVal;
        use crate::kernel::core_ir::CoreType;

        let mut sess = InterpSession::new(&core_prog, &interp_opts)?;
        let reader = Rc::new(RefCell::new(std::io::BufReader::new(std::io::stdin())));
        let writer = Rc::new(RefCell::new(std::io::stdout()));
        let decode_hex = |s: &str| -> Result<Vec<u8>, String> {
            if s.len() % 2 != 0 {
                return Err("odd hex length".to_string());
            }
            let mut out = Vec::with_capacity(s.len() / 2);
            let bs = s.as_bytes();
            for chunk in bs.chunks(2) {
                let hex = std::str::from_utf8(chunk).map_err(|e| e.to_string())?;
                let b = u8::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                out.push(b);
            }
            Ok(out)
        };
        let encode_hex = |bytes: &[u8]| -> String {
            let mut s = String::with_capacity(bytes.len() * 2);
            for b in bytes {
                s.push_str(&format!("{:02x}", b));
            }
            s
        };
        {
            let r_cb = Rc::clone(&reader);
            let w_cb = Rc::clone(&writer);
            sess.set_c_import_handler(Box::new(move |hmem, fn_name, args, ret_ty| {
                let arg_strs: Vec<String> = args.iter().map(format_interp_val_sexpr).collect();
                {
                    let mut w = w_cb.borrow_mut();
                    if arg_strs.is_empty() {
                        writeln!(w, "(c-call {})", escape_sexpr_str(fn_name))
                            .map_err(|e| e.to_string())?;
                    } else {
                        writeln!(
                            w,
                            "(c-call {} {})",
                            escape_sexpr_str(fn_name),
                            arg_strs.join(" ")
                        )
                        .map_err(|e| e.to_string())?;
                    }
                    w.flush().map_err(|e| e.to_string())?;
                }
                let mut cb_line = String::new();
                loop {
                    cb_line.clear();
                    let n = r_cb
                        .borrow_mut()
                        .read_line(&mut cb_line)
                        .map_err(|e| e.to_string())?;
                    if n == 0 {
                        return Err(format!("EOF waiting for c-call response for `{}`", fn_name));
                    }
                    let tr = cb_line.trim();
                    if tr.is_empty() {
                        continue;
                    }
                    let ps: Vec<&str> = tr.split_whitespace().collect();
                    match ps[0] {
                        "ALLOC" => {
                            let sz: usize = ps
                                .get(1)
                                .ok_or("ALLOC needs size")?
                                .parse()
                                .map_err(|_| "bad ALLOC size")?;
                            let al: usize = ps.get(2).and_then(|s| s.parse().ok()).unwrap_or(8);
                            let init = if let Some(h) = ps.get(3) {
                                decode_hex(h)?
                            } else {
                                Vec::new()
                            };
                            let mut w = w_cb.borrow_mut();
                            match hmem.alloc_bytes(sz, al, &init) {
                                Ok(addr) => writeln!(w, "(ptr {})", addr),
                                Err(e) => writeln!(w, "(err {})", escape_sexpr_str(&e)),
                            }
                            .map_err(|e| e.to_string())?;
                            w.flush().map_err(|e| e.to_string())?;
                        }
                        "FREE" => {
                            let addr: u64 = ps
                                .get(1)
                                .ok_or("FREE needs addr")?
                                .parse()
                                .map_err(|_| "bad FREE addr")?;
                            let mut w = w_cb.borrow_mut();
                            match hmem.free_bytes(addr) {
                                Ok(()) => writeln!(w, "(ok)"),
                                Err(e) => writeln!(w, "(err {})", escape_sexpr_str(&e)),
                            }
                            .map_err(|e| e.to_string())?;
                            w.flush().map_err(|e| e.to_string())?;
                        }
                        "WRITE" => {
                            let addr: u64 = ps
                                .get(1)
                                .ok_or("WRITE needs addr")?
                                .parse()
                                .map_err(|_| "bad WRITE addr")?;
                            let data = decode_hex(ps.get(2).unwrap_or(&""))?;
                            let mut w = w_cb.borrow_mut();
                            match hmem.write_bytes(addr, &data) {
                                Ok(()) => writeln!(w, "(ok)"),
                                Err(e) => writeln!(w, "(err {})", escape_sexpr_str(&e)),
                            }
                            .map_err(|e| e.to_string())?;
                            w.flush().map_err(|e| e.to_string())?;
                        }
                        "READ" => {
                            let addr: u64 = ps
                                .get(1)
                                .ok_or("READ needs addr")?
                                .parse()
                                .map_err(|_| "bad READ addr")?;
                            let len: usize = ps
                                .get(2)
                                .ok_or("READ needs len")?
                                .parse()
                                .map_err(|_| "bad READ len")?;
                            let mut w = w_cb.borrow_mut();
                            match hmem.read_bytes(addr, len) {
                                Ok(bs) => writeln!(w, "(bytes \"{}\")", encode_hex(&bs)),
                                Err(e) => writeln!(w, "(err {})", escape_sexpr_str(&e)),
                            }
                            .map_err(|e| e.to_string())?;
                            w.flush().map_err(|e| e.to_string())?;
                        }
                        "CRET" => {
                            if ret_ty == CoreType::Void {
                                return Ok(InterpVal::Void);
                            }
                            let raw = ps.get(1).ok_or_else(|| {
                                format!("CRET for `{}` missing return value", fn_name)
                            })?;
                            return parse_interp_arg(raw, ret_ty);
                        }
                        "CERR" => {
                            let msg = tr.strip_prefix("CERR").unwrap_or("").trim();
                            return Err(if msg.is_empty() {
                                format!("C import `{}` failed", fn_name)
                            } else {
                                msg.to_string()
                            });
                        }
                        other => {
                            return Err(format!("unexpected c-call command `{}`", other));
                        }
                    }
                }
            }));
        }
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader
                .borrow_mut()
                .read_line(&mut line)
                .map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            match parts[0] {
                "QUIT" => break,
                "RESET" => {
                    sess.reset();
                    writeln!(writer.borrow_mut(), "(ok)").map_err(|e| e.to_string())?;
                }
                "ALLOC" => {
                    let sz: usize = parts
                        .get(1)
                        .ok_or("ALLOC needs size")?
                        .parse()
                        .map_err(|_| "bad ALLOC size")?;
                    let al: usize = parts
                        .get(2)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(8);
                    let init = if let Some(h) = parts.get(3) {
                        decode_hex(h)?
                    } else {
                        Vec::new()
                    };
                    match sess.alloc_bytes(sz, al, &init) {
                        Ok(addr) => writeln!(writer.borrow_mut(), "(ptr {})", addr),
                        Err(e) => writeln!(writer.borrow_mut(), "(err {})", escape_sexpr_str(&e)),
                    }
                    .map_err(|e| e.to_string())?;
                }
                "FREE" => {
                    let addr: u64 = parts
                        .get(1)
                        .ok_or("FREE needs addr")?
                        .parse()
                        .map_err(|_| "bad FREE addr")?;
                    match sess.free_bytes(addr) {
                        Ok(()) => writeln!(writer.borrow_mut(), "(ok)"),
                        Err(e) => writeln!(writer.borrow_mut(), "(err {})", escape_sexpr_str(&e)),
                    }
                    .map_err(|e| e.to_string())?;
                }
                "WRITE" => {
                    let addr: u64 = parts
                        .get(1)
                        .ok_or("WRITE needs addr")?
                        .parse()
                        .map_err(|_| "bad WRITE addr")?;
                    let data = decode_hex(parts.get(2).unwrap_or(&""))?;
                    match sess.write_bytes(addr, &data) {
                        Ok(()) => writeln!(writer.borrow_mut(), "(ok)"),
                        Err(e) => writeln!(writer.borrow_mut(), "(err {})", escape_sexpr_str(&e)),
                    }
                    .map_err(|e| e.to_string())?;
                }
                "READ" => {
                    let addr: u64 = parts
                        .get(1)
                        .ok_or("READ needs addr")?
                        .parse()
                        .map_err(|_| "bad READ addr")?;
                    let len: usize = parts
                        .get(2)
                        .ok_or("READ needs len")?
                        .parse()
                        .map_err(|_| "bad READ len")?;
                    match sess.read_bytes(addr, len) {
                        Ok(bs) => writeln!(writer.borrow_mut(), "(bytes \"{}\")", encode_hex(&bs)),
                        Err(e) => writeln!(writer.borrow_mut(), "(err {})", escape_sexpr_str(&e)),
                    }
                    .map_err(|e| e.to_string())?;
                }
                "CALL" => {
                    let Some(&req_name) = parts.get(1) else {
                        let mut w = writer.borrow_mut();
                        writeln!(w, "(err \"CALL needs fn name\")").map_err(|e| e.to_string())?;
                        w.flush().map_err(|e| e.to_string())?;
                        continue;
                    };
                    let f_opt = core_prog.fns.iter().find(|f| f.name == req_name).or_else(|| {
                        let suffix = format!("__{}", req_name);
                        let ms: Vec<_> = core_prog
                            .fns
                            .iter()
                            .filter(|f| f.name.ends_with(&suffix))
                            .collect();
                        if ms.len() == 1 { Some(ms[0]) } else { None }
                    });
                    let Some(tfn) = f_opt else {
                        let mut w = writer.borrow_mut();
                        writeln!(
                            w,
                            "(err {})",
                            escape_sexpr_str(&format!("function `{}` not found", req_name))
                        )
                        .map_err(|e| e.to_string())?;
                        w.flush().map_err(|e| e.to_string())?;
                        continue;
                    };
                    let raw_args = &parts[2..];
                    if raw_args.len() != tfn.params.len() {
                        let mut w = writer.borrow_mut();
                        writeln!(
                            w,
                            "(err {})",
                            escape_sexpr_str(&format!(
                                "`{}` expects {} args, got {}",
                                tfn.name,
                                tfn.params.len(),
                                raw_args.len()
                            ))
                        )
                        .map_err(|e| e.to_string())?;
                        w.flush().map_err(|e| e.to_string())?;
                        continue;
                    }
                    let mut pargs = Vec::with_capacity(raw_args.len());
                    let mut parse_err = None;
                    for (ra, (_, ty)) in raw_args.iter().zip(tfn.params.iter()) {
                        match parse_interp_arg(ra, *ty) {
                            Ok(v) => pargs.push(v),
                            Err(e) => {
                                parse_err = Some(e);
                                break;
                            }
                        }
                    }
                    if let Some(e) = parse_err {
                        writeln!(writer.borrow_mut(), "(err {})", escape_sexpr_str(&e))
                            .map_err(|e| e.to_string())?;
                    } else {
                        match sess.call(&tfn.name, &pargs) {
                            Ok(InterpResult::Values(vs)) => {
                                let ps: Vec<String> =
                                    vs.iter().map(format_interp_val_sexpr).collect();
                                if ps.is_empty() {
                                    writeln!(writer.borrow_mut(), "(ok)")
                                } else {
                                    writeln!(writer.borrow_mut(), "(ok {})", ps.join(" "))
                                }
                            }
                            Ok(InterpResult::Trap(msg)) => {
                                writeln!(writer.borrow_mut(), "(trap {})", escape_sexpr_str(&msg))
                            }
                            Err(e) => writeln!(writer.borrow_mut(), "(err {})", escape_sexpr_str(&e)),
                        }
                        .map_err(|e| e.to_string())?;
                    }
                }
                other => {
                    writeln!(
                        writer.borrow_mut(),
                        "(err {})",
                        escape_sexpr_str(&format!("unknown batch command `{}`", other))
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
            writer.borrow_mut().flush().map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    let target_fn = if let Some(ref req_name) = a.fn_name {
        if let Some(f) = core_prog.fns.iter().find(|f| &f.name == req_name) {
            f
        } else {
            let suffix = format!("__{}", req_name);
            let matches: Vec<_> = core_prog
                .fns
                .iter()
                .filter(|f| f.name.ends_with(&suffix))
                .collect();
            if matches.len() == 1 {
                matches[0]
            } else {
                return Err(format!("interp: function `{}` not found in Core IR", req_name));
            }
        }
    } else {
        let exported: Vec<_> = core_prog.fns.iter().filter(|f| f.export).collect();
        if exported.len() == 1 {
            exported[0]
        } else {
            return Err("interp requires --fn <name>".to_string());
        }
    };

    if a.fn_args.len() != target_fn.params.len() {
        return Err(format!(
            "interp: `{}` expects {} argument(s), got {}",
            target_fn.name,
            target_fn.params.len(),
            a.fn_args.len()
        ));
    }
    let mut parsed_args = Vec::with_capacity(a.fn_args.len());
    for (raw, (_, ty)) in a.fn_args.iter().zip(target_fn.params.iter()) {
        parsed_args.push(parse_interp_arg(raw, *ty)?);
    }

    let res = interp_core_prog(&core_prog, &target_fn.name, &parsed_args, &interp_opts)?;
    match res {
        InterpResult::Values(vs) => {
            if a.sexpr_out {
                let parts: Vec<String> = vs.iter().map(format_interp_val_sexpr).collect();
                if parts.is_empty() {
                    println!("(ok)");
                } else {
                    println!("(ok {})", parts.join(" "));
                }
            } else if vs.is_empty() {
                println!("void");
            } else {
                let parts: Vec<String> = vs.iter().map(format_interp_val).collect();
                println!("{}", parts.join(" "));
            }
            Ok(())
        }
        InterpResult::Trap(msg) => {
            if a.sexpr_out {
                println!("(trap {})", escape_sexpr_str(&msg));
                Ok(())
            } else {
                Err(format!("TRAP: {}", msg))
            }
        }
    }
}

fn c_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn native_test_tags(a: &BuildArgs) -> String {
    let mut tags = String::new();
    if a.checked {
        tags.push_str(", --checked");
    }
    if let Some(ref san) = a.sanitize {
        tags.push_str(&format!(", --sanitize={}", san));
    }
    tags
}

fn run_test_command(a: &BuildArgs) -> Result<(), String> {
    let clang = find_clang()?;
    let tgt = resolve_target(&clang, a.target.as_deref(), a.march.as_deref())?;
    let need_native = a.test_mode == "native" || a.test_mode == "both";
    let clang_ver = if need_native {
        Some(cached_clang_version(&clang)?)
    } else {
        None
    };

    let mut total_passed = 0usize;
    let mut total_failures = 0usize;
    let mut total_defined = 0usize;
    let mut total_cached = 0usize;
    let files: Vec<PathBuf> = if a.entries.is_empty() {
        vec![a.entry.clone()]
    } else {
        a.entries.clone()
    };
    for entry in &files {
        let (p, f, d, c) = run_test_one_file(a, entry, &clang, &tgt, clang_ver.as_deref())?;
        total_passed += p;
        total_failures += f;
        total_defined += d;
        total_cached += c;
    }
    if total_failures > 0 {
        return Err(format!("{} test(s) failed", total_failures));
    }
    if a.json {
        let out = crate::json::Json::obj(vec![
            ("ok", crate::json::Json::Bool(true)),
            ("passed", crate::json::Json::Int(total_passed as i64)),
            ("failed", crate::json::Json::Int(0)),
            ("defined", crate::json::Json::Int(total_defined as i64)),
            ("cached", crate::json::Json::Int(total_cached as i64)),
            ("diagnostics", crate::json::Json::arr(Vec::new())),
        ]);
        println!("{}", out);
    }
    Ok(())
}

fn run_test_one_file(
    a: &BuildArgs,
    entry: &Path,
    clang: &Path,
    tgt: &BuildTarget,
    clang_ver: Option<&str>,
) -> Result<(usize, usize, usize, usize), String> {
    use crate::kernel::ast::{DExportC, DTest, Expr, ExprKind, FnAttrs, ObligationOutcome, Type};
    use crate::kernel::core_interp::{InterpOptions, InterpResult, InterpSession, InterpVal};
    use crate::kernel::llvm_emit::{emit_core_prog_llvm, LlvmEmitOptions};
    use crate::kernel::lower::{lower_to_core_ir, LowerOptions};
    use crate::kernel::runtime::emit_c_runtime_source;
    use crate::kernel::specialize::specialize_program;
    use crate::kernel::test_cache::{
        analyze_test, decide_test, load_file_state, make_test_record, save_file_state,
        save_passing_verdict, ProgramIndex, TestAnalysis, TestDecision, TestVerdictConfig,
    };
    use crate::kernel::{check_program, CheckOptions};
    use crate::prop_runner::{
        effective_root_seed, make_actor_sim_imports, make_alloc_stats_imports,
        run_prop_test_interp, synthesize_prop_test_wrapper, PropFuzzMode, PropReplay,
        PropRunConfig, C_DST_RUNTIME_PRELUDE, C_PROP_HARNESS_PRELUDE,
    };

    let t_total = Instant::now();
    let proof_cache = resolve_proof_cache_dir(entry, a.cache);
    let cache_dir = resolve_cache_dir(Some(entry), a.cache);
    let rlimit = a.rlimit.unwrap_or(5_000_000);
    let unknown_trap = a.unknown_mode == "trap";
    let check_opts = CheckOptions {
        proof_cache_dir: proof_cache.clone(),
        use_expand_cache: a.cache,
        checked_mode: unknown_trap,
        rlimit,
    };
    let (entry_mod_path, mut arts, ctimings) = check_program(entry, &check_opts)?;
    let root_idx = arts
        .iter()
        .position(|art| art.mod_path == entry_mod_path)
        .ok_or_else(|| format!("internal error: root artifact `{}` not found", entry_mod_path))?;

    let selected_tests: Vec<DTest> = arts[root_idx]
        .tests
        .iter()
        .filter(|t| match &a.test_filter {
            Some(sub) => t.name.contains(sub.as_str()),
            None => true,
        })
        .cloned()
        .collect();

    let quiet = a.quiet || a.json;
    if selected_tests.is_empty() {
        if !quiet {
            println!("No define-test declarations matched in {}", entry.display());
        }
        return Ok((0, 0, 0, 0));
    }

    let need_interp = a.test_mode == "interp" || a.test_mode == "both";
    let need_native = a.test_mode == "native" || a.test_mode == "both";
    let opt_level = a.opt_level.as_deref().unwrap_or("-O2");
    let step_limit = a.step_limit.unwrap_or(5_000_000);
    let eff_ub_attrs = a.ub_attrs && !unknown_trap;
    let prop_seeds = a.prop_seeds.unwrap_or(100);
    let fuzz_jobs = a.fuzz_jobs.or(a.jobs).unwrap_or(1);
    let prop_cfg = PropRunConfig {
        root_seed_override: a.prop_seed,
        seeds: prop_seeds,
        fuzz: a.prop_fuzz.clone(),
        replay: a.prop_replay.clone(),
        trace: a.prop_trace,
        corpus_dir: a.prop_corpus_dir.clone(),
        fuzz_jobs,
        verbose: a.verbose,
    };

    let verdict_cfg = TestVerdictConfig {
        test_mode: a.test_mode.clone(),
        target_triple: tgt.triple.clone(),
        pointer_size: tgt.pointer_size,
        static_cpu_features: tgt.static_cpu_features,
        checked: a.checked,
        unknown_mode: a.unknown_mode.clone(),
        sanitize: a.sanitize.clone(),
        ub_attrs: eff_ub_attrs,
        debug: a.debug,
        frame_pointers: a.frame_pointers,
        opt_level: need_native.then(|| opt_level.to_string()),
        clang_ver: need_native.then(|| clang_ver.unwrap_or("").to_string()),
        step_limit: need_interp.then_some(step_limit),
        has_extra_c: !a.extra_c.is_empty(),
        max_specializations: a.max_specializations,
        unlimited_specializations: a.unlimited_specializations,
        prop_seed: a.prop_seed,
        prop_seeds,
        prop_uncached: a.prop_fuzz.is_some()
            || a.prop_replay.is_some()
            || a.prop_trace
            || a.prop_corpus_dir.is_some(),
    };

    struct TestPlan {
        test: DTest,
        analysis: TestAnalysis,
        cached: bool,
        reason: String,
        run_idx: Option<usize>,
    }

    let mut file_state = cache_dir
        .as_deref()
        .map(|d| load_file_state(d, &entry_mod_path));

    let (plans, to_run_indices, cached_count) = {
        let index = ProgramIndex::new(&arts);
        let mut plans = Vec::with_capacity(selected_tests.len());
        let mut to_run_indices = Vec::new();
        let mut cached_count = 0usize;

        for t in selected_tests {
            let analysis = analyze_test(&index, &entry_mod_path, &t, &verdict_cfg);
            let prev = file_state
                .as_ref()
                .and_then(|st| st.tests.get(&t.name));
            let decision = decide_test(&analysis, cache_dir.as_deref(), prev, a.test_all);
            match decision {
                TestDecision::CachedPass => {
                    cached_count += 1;
                    plans.push(TestPlan {
                        test: t,
                        analysis,
                        cached: true,
                        reason: "cached".to_string(),
                        run_idx: None,
                    });
                }
                TestDecision::Run { reason } => {
                    let run_idx = to_run_indices.len();
                    to_run_indices.push(plans.len());
                    plans.push(TestPlan {
                        test: t,
                        analysis,
                        cached: false,
                        reason,
                        run_idx: Some(run_idx),
                    });
                }
            }
        }
        (plans, to_run_indices, cached_count)
    };

    if a.dry_run {
        if !quiet {
            println!(
                "Dry run ({}): {} to run, {} cached ({} defined)",
                entry.display(),
                to_run_indices.len(),
                cached_count,
                plans.len()
            );
            for plan in &plans {
                if plan.cached {
                    if a.verbose {
                        println!("  [CACHED] {}", plan.test.name);
                    }
                } else {
                    println!("  [RUN]    {} ({})", plan.test.name, plan.reason);
                }
            }
        }
        return Ok((0, 0, plans.len(), cached_count));
    }

    if to_run_indices.is_empty() {
        let mode_count = usize::from(need_interp) + usize::from(need_native);
        let total_pass = plans.len() * mode_count;
        if !quiet {
            if need_interp {
                println!("=== Core IR interpreter tests ({}) ===", entry.display());
                for plan in &plans {
                    println!("  [PASS] (interp) {}", plan.test.name);
                    if a.verbose {
                        println!("    (cached)");
                    }
                }
            }
            if need_native {
                println!(
                    "=== Native tests ({}{}) ===",
                    entry.display(),
                    native_test_tags(a)
                );
                for plan in &plans {
                    println!("  [PASS] (native) {}", plan.test.name);
                    if a.verbose {
                        println!("    (cached)");
                    }
                }
            }
            println!(
                "Tests: {} passed, 0 failed ({} defined) ({} cached)",
                total_pass,
                plans.len(),
                cached_count
            );
            if a.verbose {
                println!(
                    "  (modules: {} checked, {} cached)",
                    ctimings.checked_modules, ctimings.cached_modules
                );
            }
        }
        return Ok((total_pass, 0, plans.len(), cached_count));
    }

    // Wrap ONLY tests in `to_run_indices` as synthetic C entrypoints for specialization/lowering.
    let mut test_name_map: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut test_exports: Vec<DExportC> = Vec::with_capacity(to_run_indices.len());
    let mut any_prop_tests = false;
    let mut added_alloc_stats_imports = false;
    let prog_uses_actors = arts.iter().any(|a| !a.actors.is_empty());
    let mut added_actor_sim_imports = false;
    for (run_idx, &plan_idx) in to_run_indices.iter().enumerate() {
        let t = &plans[plan_idx].test;
        if let Some(ref prop_param) = t.prop_param {
            any_prop_tests = true;
            if !added_alloc_stats_imports {
                arts[root_idx]
                    .imports_c
                    .extend(make_alloc_stats_imports(&t.loc));
                added_alloc_stats_imports = true;
            }
            let enable_actor_sim = t.deterministic && prog_uses_actors;
            if enable_actor_sim && !added_actor_sim_imports {
                arts[root_idx]
                    .imports_c
                    .extend(make_actor_sim_imports(&t.loc));
                added_actor_sim_imports = true;
            }
            let (body_fn, export_c, body_fn_name) = synthesize_prop_test_wrapper(
                &entry_mod_path,
                run_idx,
                t,
                prop_param,
                enable_actor_sim,
            )?;
            test_name_map.insert(t.unit_name(), body_fn_name);
            arts[root_idx].fns.push(body_fn);
            test_exports.push(export_c);
        } else {
            let cname = format!("__bedrock_test_{}", run_idx);
            let body_fn_name = format!("__bedrock_test_body_{}", run_idx);
            test_name_map.insert(t.unit_name(), body_fn_name.clone());
            let body_ret_ty = t.body.ty_ref().clone();
            arts[root_idx].fns.push(crate::kernel::ast::DFn {
                name: body_fn_name.clone(),
                forall: Vec::new(),
                send_tyvars: Vec::new(),
                linear_tyvars: Vec::new(),
                regions: Vec::new(),
                ghosts: Vec::new(),
                params: Vec::new(),
                ret_ty: body_ret_ty.clone(),
                borrow_from: None,
                requires: Vec::new(),
                ensures: Vec::new(),
                effects: Vec::new(),
                body: t.body.clone(),
                loc: t.loc.clone(),
                attrs: FnAttrs::default(),
                derived_for: None,
            });
            let body_call = Expr::new(
                ExprKind::Call {
                    callee: crate::kernel::ast::Callee::TopLevel(
                        crate::kernel::ast::KRef::qualified(&entry_mod_path, &body_fn_name),
                    ),
                    type_args: Vec::new(),
                    ghost_args: Vec::new(),
                    args: Vec::new(),
                },
                Some(body_ret_ty.clone()),
                t.loc.clone(),
            );
            let ty_i32 = Type::Int(32, true);
            let one = Expr::new(ExprKind::Int(1), Some(ty_i32.clone()), t.loc.clone());
            let zero = Expr::new(ExprKind::Int(0), Some(ty_i32.clone()), t.loc.clone());
            let wrapped_body = if body_ret_ty == Type::Bool {
                Expr::new(
                    ExprKind::If {
                        cond: Box::new(body_call),
                        then_br: Box::new(one),
                        else_br: Box::new(zero),
                    },
                    Some(ty_i32.clone()),
                    t.loc.clone(),
                )
            } else {
                Expr::new(
                    ExprKind::Begin(vec![body_call, one]),
                    Some(ty_i32.clone()),
                    t.loc.clone(),
                )
            };
            test_exports.push(DExportC {
                name: cname,
                params: Vec::new(),
                ret_ty: ty_i32,
                body: wrapped_body,
                loc: t.loc.clone(),
                attrs: FnAttrs::default(),
            });
        }
    }

    // Move any existing export-c declarations into internal fns so define-test bodies
    // can call them without pulling unreferenced exports into the test binary.
    let existing_exports = std::mem::replace(&mut arts[root_idx].exports_c, test_exports);
    for ex in existing_exports {
        arts[root_idx].fns.push(crate::kernel::ast::DFn {
            name: ex.name,
            forall: Vec::new(),
            send_tyvars: Vec::new(),
            linear_tyvars: Vec::new(),
            regions: Vec::new(),
            ghosts: Vec::new(),
            params: ex.params,
            ret_ty: ex.ret_ty,
            borrow_from: None,
            requires: Vec::new(),
            ensures: Vec::new(),
            effects: Vec::new(),
            body: ex.body,
            loc: ex.loc,
            attrs: ex.attrs,
            derived_for: None,
        });
    }
    for obl in &mut arts[root_idx].deferred_obls {
        if let Some(mapped) = test_name_map.get(&obl.fn_name) {
            obl.fn_name = mapped.clone();
        }
    }

    let settings = spec_settings(a, &tgt, proof_cache.as_deref());
    let (spec_prog, _, _, trapped_deferred) =
        specialize_program(&entry_mod_path, &arts, &settings)?;

    let mut trapped_obls = Vec::new();
    for art in &arts {
        for o in &art.checked_obls {
            if o.outcome == ObligationOutcome::Trapped {
                trapped_obls.push(o.clone());
            }
        }
    }
    trapped_obls.extend(trapped_deferred);

    let has_trapped = !trapped_obls.is_empty();

    let lower_opts = LowerOptions {
        checked: a.checked,
        static_cpu_features: tgt.static_cpu_features,
        possible_cpu_features: Some(tgt.possible_cpu_features),
        trapped_obls,
    };
    let core_prog = lower_to_core_ir(&spec_prog, tgt, &lower_opts)?;

    let mut total_pass = 0usize;
    let mut total_fail = 0usize;
    let mut interp_ok = vec![true; to_run_indices.len()];
    let mut native_ok = vec![true; to_run_indices.len()];

    if need_interp {
        if !quiet {
            println!("=== Core IR interpreter tests ({}) ===", entry.display());
        }
        let iopts = InterpOptions {
            step_limit,
            ptr_size: tgt.pointer_size,
            static_cpu_features: tgt.static_cpu_features.unwrap_or(0),
        };
        for plan in &plans {
            if plan.cached {
                total_pass += 1;
                if !quiet {
                    println!("  [PASS] (interp) {}", plan.test.name);
                    if a.verbose {
                        println!("    (cached)");
                    }
                }
                continue;
            }
            let run_idx = plan.run_idx.expect("uncached test has run_idx");
            let cname = format!("__bedrock_test_{}", run_idx);
            if plan.test.prop_param.is_some() {
                match run_prop_test_interp(&core_prog, &iopts, &cname, entry, &plan.test, &prop_cfg)
                {
                    Ok(rep) => {
                        interp_ok[run_idx] = rep.passed;
                        if rep.passed {
                            total_pass += 1;
                            if !quiet {
                                println!("  [PASS] (interp) {}", plan.test.name);
                                for l in &rep.info_lines {
                                    println!("{}", l);
                                }
                                if a.verbose {
                                    println!("    (reason: {})", plan.reason);
                                }
                            }
                        } else {
                            total_fail += 1;
                            if !quiet {
                                println!(
                                    "  [FAIL] (interp) {}: {}",
                                    plan.test.name,
                                    rep.fail_msg.as_deref().unwrap_or("property failed")
                                );
                                for l in &rep.info_lines {
                                    println!("{}", l);
                                }
                                if a.verbose {
                                    println!("    (reason: {})", plan.reason);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        interp_ok[run_idx] = false;
                        total_fail += 1;
                        if !quiet {
                            println!("  [FAIL] (interp) {}: {}", plan.test.name, e);
                            if a.verbose {
                                println!("    (reason: {})", plan.reason);
                            }
                        }
                    }
                }
                continue;
            }

            let mut sess = match InterpSession::new(&core_prog, &iopts) {
                Ok(s) => s,
                Err(e) => {
                    interp_ok[run_idx] = false;
                    total_fail += 1;
                    if !quiet {
                        println!("  [FAIL] (interp) {}: {}", plan.test.name, e);
                        if a.verbose {
                            println!("    (reason: {})", plan.reason);
                        }
                    }
                    continue;
                }
            };
            sess.reset_dst_campaign();
            sess.set_dst_trace(a.prop_trace);
            match sess.call(&cname, &[]) {
                Ok(InterpResult::Values(vs)) => {
                    let stats = sess.stats();
                    let val_ok = matches!(vs.first(), Some(InterpVal::Int(n, _)) if *n != 0);
                    let dst_fail = sess.take_dst_assert_fail().or_else(|| {
                        let mut unreached: Vec<(u64, &str)> = sess
                            .dst_expected()
                            .iter()
                            .filter(|(id, _)| !sess.dst_seen_true().contains(id))
                            .map(|(&id, (_, nm))| (id, nm.as_str()))
                            .collect();
                        if unreached.is_empty() {
                            None
                        } else {
                            unreached.sort_by(|a, b| a.1.cmp(b.1).then(a.0.cmp(&b.0)));
                            let names: Vec<&str> = unreached.into_iter().map(|(_, n)| n).collect();
                            Some(format!(
                                "dst vacuity failure: unreached sometimes/reachable site(s): {}",
                                names.join(", ")
                            ))
                        }
                    });
                    let fail_reason = if let Some(df) = dst_fail {
                        Some(df)
                    } else if !val_ok {
                        Some("test returned #f".to_string())
                    } else if let Some(lim) = plan.test.max_allocs {
                        if stats.heap_allocs > lim {
                            Some(format!(
                                "ALLOC_FAIL (got {} allocs, limit {})",
                                stats.heap_allocs, lim
                            ))
                        } else if let Some(blim) = plan.test.max_bytes {
                            if stats.heap_bytes > blim {
                                Some(format!(
                                    "ALLOC_FAIL (got {} bytes, limit {})",
                                    stats.heap_bytes, blim
                                ))
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else if let Some(blim) = plan.test.max_bytes {
                        if stats.heap_bytes > blim {
                            Some(format!(
                                "ALLOC_FAIL (got {} bytes, limit {})",
                                stats.heap_bytes, blim
                            ))
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    if let Some(reason) = fail_reason {
                        interp_ok[run_idx] = false;
                        total_fail += 1;
                        if !quiet {
                            println!("  [FAIL] (interp) {}: {}", plan.test.name, reason);
                            if a.verbose {
                                println!("    (reason: {})", plan.reason);
                            }
                        }
                    } else {
                        interp_ok[run_idx] = true;
                        total_pass += 1;
                        if !quiet {
                            println!("  [PASS] (interp) {}", plan.test.name);
                            if a.verbose {
                                println!("    (reason: {})", plan.reason);
                            }
                        }
                    }
                }
                Ok(InterpResult::Trap(msg)) => {
                    let msg = sess.take_dst_assert_fail().unwrap_or_else(|| format!("TRAP: {}", msg));
                    interp_ok[run_idx] = false;
                    total_fail += 1;
                    if !quiet {
                        println!("  [FAIL] (interp) {}: {}", plan.test.name, msg);
                        if a.verbose {
                            println!("    (reason: {})", plan.reason);
                        }
                    }
                }
                Err(e) => {
                    interp_ok[run_idx] = false;
                    total_fail += 1;
                    if !quiet {
                        println!("  [FAIL] (interp) {}: {}", plan.test.name, e);
                        if a.verbose {
                            println!("    (reason: {})", plan.reason);
                        }
                    }
                }
            }
        }
    }

    if need_native {
        if !quiet {
            println!(
                "=== Native tests ({}{}) ===",
                entry.display(),
                native_test_tags(a)
            );
        }
        let emit_opts = LlvmEmitOptions {
            debug: a.debug,
            ub_attrs: a.ub_attrs && !unknown_trap && !has_trapped,
            frame_pointers: a.frame_pointers,
            sanitize: a.sanitize.clone(),
            static_cpu_features: tgt.static_cpu_features,
            whole_program: true,
            max_fns_per_cgu: 240,
            inline_small_limit: 28,
            symbol_prefix: None,
            coverage_guided: prop_cfg.fuzz.is_some() && any_prop_tests,
        };
        let emitted = emit_core_prog_llvm(&core_prog, tgt, &emit_opts)?;
        let cver = clang_ver.expect("clang_ver computed for native mode");
        let (base_flags, obj_flags, cache_key_flags) = build_clang_flags(a, tgt, opt_level)?;

        let rt_c = emit_c_runtime_source(&emitted.needed_runtime_syms);
        let has_rt = rt_c.is_some();
        let emitted_cgu_count = emitted.cgus.len();
        let mut jobs = Vec::with_capacity(emitted_cgu_count + a.extra_c.len() + 1);
        for cgu in emitted.cgus {
            let key = cache_dir
                .as_ref()
                .map(|_| object_cache_key(cver, "ll", &cache_key_flags, cgu.ir.as_bytes()));
            jobs.push(CompileJob {
                key,
                source: CompileSource::InMemory {
                    ext: "ll",
                    content: cgu.ir,
                },
                flags: obj_flags.clone(),
            });
        }
        if let Some(rt_src) = rt_c {
            // Enable allocation tracking ONLY for native test runtime builds, using a distinct
            // object cache key so production `bedrockc build` objects stay untouched & zero-overhead.
            let mut rt_obj_flags = obj_flags.clone();
            rt_obj_flags.push("-DBEDROCK_ALLOC_TRACKING".to_string());
            let mut rt_cache_flags = cache_key_flags.clone();
            rt_cache_flags.push("-DBEDROCK_ALLOC_TRACKING".to_string());
            let key = cache_dir
                .as_ref()
                .map(|_| object_cache_key(cver, "c", &rt_cache_flags, rt_src.as_bytes()));
            jobs.push(CompileJob {
                key,
                source: CompileSource::InMemory {
                    ext: "c",
                    content: rt_src,
                },
                flags: rt_obj_flags,
            });
        }
        for cf in &a.extra_c {
            let key = cache_dir.as_ref().and_then(|_| {
                hash_c_file_with_includes(cf)
                    .map(|h| object_cache_key(cver, "c-inc", &cache_key_flags, h.as_bytes()))
            });
            jobs.push(CompileJob {
                key,
                source: CompileSource::FilePath(cf.clone()),
                flags: obj_flags.clone(),
            });
        }

        let tmp_dir = std::env::temp_dir().join(format!(
            "bedrockc-test-{}-{}",
            std::process::id(),
            t_total.elapsed().as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;
        let run_res = (|| -> Result<(usize, usize), String> {
            let (obj_paths, _, _) = compile_objects_parallel(
                clang,
                &jobs,
                &tmp_dir,
                cache_dir.as_deref(),
                a.jobs,
            )?;
            let mut c_main = String::from(
                "#if !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE) && !defined(_DARWIN_C_SOURCE)\n\
                 #if defined(__APPLE__)\n#define _DARWIN_C_SOURCE\n#else\n#define _POSIX_C_SOURCE 200809L\n#endif\n#endif\n\
                 #include <stdio.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n\
                 #include <time.h>\n#include <dirent.h>\n#include <sys/stat.h>\n#include <unistd.h>\n",
            );
            if has_rt {
                c_main.push_str(
                    "extern void bedrock_alloc_stats_reset(void);\n\
                     extern uint64_t bedrock_alloc_stats_count(void);\n\
                     extern uint64_t bedrock_alloc_stats_bytes(void);\n\
                     extern uint64_t bedrock_alloc_stats_live(void);\n",
                );
            } else {
                c_main.push_str(
                    "void bedrock_alloc_stats_reset(void) {}\n\
                     uint64_t bedrock_alloc_stats_count(void) { return 0; }\n\
                     uint64_t bedrock_alloc_stats_bytes(void) { return 0; }\n\
                     uint64_t bedrock_alloc_stats_live(void) { return 0; }\n",
                );
            }
            c_main.push_str(C_DST_RUNTIME_PRELUDE);
            c_main.push('\n');
            if any_prop_tests {
                c_main.push_str(C_PROP_HARNESS_PRELUDE);
                c_main.push('\n');
            }
            for (run_idx, &plan_idx) in to_run_indices.iter().enumerate() {
                if plans[plan_idx].test.prop_param.is_some() {
                    c_main.push_str(&format!(
                        "extern int32_t __bedrock_test_{}(uint64_t, uint64_t, const uint64_t *, uint64_t, uint64_t, uint64_t *, uint64_t *, uint64_t *, uint64_t, uint64_t *, uint64_t *, uint64_t *, uint64_t *);\n",
                        run_idx
                    ));
                } else {
                    c_main.push_str(&format!("extern int32_t __bedrock_test_{}(void);\n", run_idx));
                }
            }
            if let Some(PropReplay::Tape(ref words)) = prop_cfg.replay {
                if any_prop_tests {
                    c_main.push_str("static const uint64_t g_cli_replay_words[] = {");
                    if words.is_empty() {
                        c_main.push_str("0ULL");
                    } else {
                        for (wi, &w) in words.iter().enumerate() {
                            if wi > 0 {
                                c_main.push_str(", ");
                            }
                            c_main.push_str(&format!("{}ULL", w));
                        }
                    }
                    c_main.push_str("};\n");
                }
            }
            let entry_esc = c_escape_str(&entry.display().to_string());
            let corpus_dir_c = match prop_cfg.corpus_dir {
                Some(ref p) => format!("\"{}\"", c_escape_str(&p.display().to_string())),
                None => "NULL".to_string(),
            };
            let verbose_i = i32::from(prop_cfg.verbose);
            c_main.push_str(
                "int main(void) {\n  int failed = 0;\n  const char *env_wid = getenv(\"BEDROCK_FUZZ_WORKER_ID\");\n  int is_primary_worker = (!env_wid || atoi(env_wid) == 0);\n",
            );
            for (run_idx, &plan_idx) in to_run_indices.iter().enumerate() {
                let t = &plans[plan_idx].test;
                let esc = c_escape_str(&t.name);
                let has_ma = i32::from(t.max_allocs.is_some());
                let ma_val = t.max_allocs.unwrap_or(0);
                let has_mb = i32::from(t.max_bytes.is_some());
                let mb_val = t.max_bytes.unwrap_or(0);
                if t.prop_param.is_some() {
                    let root_seed = effective_root_seed(&prop_cfg, &t.name);
                    let (mode_id, mode_val, rptr, rlen) = match (&prop_cfg.replay, &prop_cfg.fuzz) {
                        (Some(PropReplay::Seed(s)), _) => (3, *s, "NULL", 0usize),
                        (Some(PropReplay::Tape(ws)), _) => {
                            (4, 0u64, "g_cli_replay_words", ws.len())
                        }
                        (None, Some(PropFuzzMode::Iters(n))) => (1, *n, "NULL", 0usize),
                        (None, Some(PropFuzzMode::DurationMs(ms))) => (2, *ms, "NULL", 0usize),
                        (None, None) => (0, 0u64, "NULL", 0usize),
                    };
                    let trace_i = i32::from(prop_cfg.trace);
                    c_main.push_str(&format!(
                        "  if (!prop_run_test(\"{}\", \"{}\", __bedrock_test_{}, {}ULL, {}ULL, {}, {}ULL, {}, {}ULL, {}, {}, {}, {}, {}ULL, {}, {}ULL)) {{ failed++; }}\n",
                        esc,
                        entry_esc,
                        run_idx,
                        root_seed,
                        prop_cfg.seeds,
                        mode_id,
                        mode_val,
                        rptr,
                        rlen,
                        trace_i,
                        verbose_i,
                        corpus_dir_c,
                        has_ma,
                        ma_val,
                        has_mb,
                        mb_val
                    ));
                } else {
                    c_main.push_str(&format!(
                        "  if (is_primary_worker) {{\n\
                           dst_reset_campaign();\n\
                           dst_reset_trial(~0ULL, 0, 0);\n\
                           bedrock_alloc_stats_reset();\n\
                           int32_t r = __bedrock_test_{}();\n\
                           uint64_t allocs = bedrock_alloc_stats_count();\n\
                           uint64_t bytes = bedrock_alloc_stats_bytes();\n\
                           char vac_buf[512];\n\
                           if (g_dst_assert_failed) {{\n\
                             printf(\"FAIL\\t%s\\t%s\\n\", \"{}\", g_dst_assert_reason);\n\
                             fflush(stdout);\n\
                             failed++;\n\
                           }} else if (r == 0) {{\n\
                             printf(\"FAIL\\t%s\\ttest returned #f\\n\", \"{}\");\n\
                             fflush(stdout);\n\
                             failed++;\n\
                           }} else if ({} && allocs > {}ULL) {{\n\
                             printf(\"ALLOC_FAIL\\t%s\\tgot %llu allocs, limit %llu\\n\", \"{}\", (unsigned long long)allocs, (unsigned long long){}ULL);\n\
                             fflush(stdout);\n\
                             failed++;\n\
                           }} else if ({} && bytes > {}ULL) {{\n\
                             printf(\"ALLOC_FAIL\\t%s\\tgot %llu bytes, limit %llu\\n\", \"{}\", (unsigned long long)bytes, (unsigned long long){}ULL);\n\
                             fflush(stdout);\n\
                             failed++;\n\
                           }} else if (dst_check_vacuity(vac_buf, sizeof(vac_buf))) {{\n\
                             printf(\"FAIL\\t%s\\t%s\\n\", \"{}\", vac_buf);\n\
                             fflush(stdout);\n\
                             failed++;\n\
                           }} else {{\n\
                             printf(\"PASS\\t%s\\n\", \"{}\");\n\
                             fflush(stdout);\n\
                           }}\n\
                         }}\n",
                        run_idx,
                        esc,
                        esc,
                        has_ma,
                        ma_val,
                        esc,
                        ma_val,
                        has_mb,
                        mb_val,
                        esc,
                        mb_val,
                        esc,
                        esc
                    ));
                }
            }
            c_main.push_str("  return failed == 0 ? 0 : 1;\n}\n");
            let c_path = tmp_dir.join("test_main.c");
            let exe_path = tmp_dir.join("test_runner");
            std::fs::write(&c_path, c_main).map_err(|e| e.to_string())?;

            let mut link_cmd = Command::new(clang);
            link_cmd.args(&base_flags);
            link_cmd.arg(&c_path);
            for obj in &obj_paths {
                link_cmd.arg(obj);
            }
            link_cmd.args(["-lpthread", "-lm", "-o"]);
            link_cmd.arg(&exe_path);
            let lout = link_cmd
                .output()
                .map_err(|e| format!("failed to link test runner: {}", e))?;
            if !lout.status.success() {
                return Err(format!(
                    "failed to link test runner:\n{}",
                    String::from_utf8_lossy(&lout.stderr)
                ));
            }

            let parallel_fuzz = prop_cfg.fuzz.is_some()
                && prop_cfg.replay.is_none()
                && any_prop_tests
                && prop_cfg.fuzz_jobs > 1;

            enum NativeOutcome {
                Pass,
                Fail(String),
                AllocFail(String),
            }
            let mut seen: std::collections::HashMap<String, NativeOutcome> =
                std::collections::HashMap::new();
            let mut info_by_test: std::collections::HashMap<String, Vec<String>> =
                std::collections::HashMap::new();
            let mut stderr_s = String::new();
            let mut all_clean_exit = true;

            if parallel_fuzz {
                let nworkers = prop_cfg.fuzz_jobs;
                let sync_dir = match prop_cfg.corpus_dir {
                    Some(ref d) => {
                        let _ = std::fs::create_dir_all(d);
                        d.clone()
                    }
                    None => {
                        let sd = tmp_dir.join("fuzz_sync");
                        let _ = std::fs::create_dir_all(&sd);
                        sd
                    }
                };
                let stop_file = tmp_dir.join("fuzz_stop");
                let mut worker_outs: Vec<Result<std::process::Output, String>> =
                    Vec::with_capacity(nworkers);
                std::thread::scope(|s| {
                    let mut handles = Vec::with_capacity(nworkers);
                    for wid in 0..nworkers {
                        let exe_ref = &exe_path;
                        let sync_ref = &sync_dir;
                        let stop_ref = &stop_file;
                        handles.push(s.spawn(move || {
                            Command::new(exe_ref)
                                .env("BEDROCK_FUZZ_WORKER_ID", wid.to_string())
                                .env("BEDROCK_FUZZ_WORKERS", nworkers.to_string())
                                .env("BEDROCK_FUZZ_SYNC_DIR", sync_ref)
                                .env("BEDROCK_FUZZ_STOP_FILE", stop_ref)
                                .output()
                                .map_err(|e| format!("failed to run fuzz worker {}: {}", wid, e))
                        }));
                    }
                    for h in handles {
                        worker_outs.push(
                            h.join()
                                .map_err(|_| "fuzz worker thread panicked".to_string())
                                .and_then(|r| r),
                        );
                    }
                });

                #[derive(Default)]
                struct MergedStats {
                    edges: u64,
                    cmp: u64,
                    states: u64,
                    corpus: u64,
                    execs: u64,
                    sites: std::collections::HashMap<u64, (bool, String)>,
                }
                let mut merged_stats: std::collections::HashMap<String, MergedStats> =
                    std::collections::HashMap::new();

                for wres in worker_outs {
                    let wout = wres?;
                    let w_stdout = String::from_utf8_lossy(&wout.stdout);
                    let w_stderr = String::from_utf8_lossy(&wout.stderr).trim().to_string();
                    if !w_stderr.is_empty() && stderr_s.is_empty() {
                        stderr_s = w_stderr;
                    }
                    let mut w_info: std::collections::HashMap<String, Vec<String>> =
                        std::collections::HashMap::new();
                    let mut w_had_fail = false;
                    for line in w_stdout.lines() {
                        if let Some((tag, rest)) = line.split_once('\t') {
                            match tag {
                                "INFO" => {
                                    if let Some((nm, msg)) = rest.split_once('\t') {
                                        w_info
                                            .entry(nm.to_string())
                                            .or_default()
                                            .push(msg.to_string());
                                    }
                                }
                                "DST_STATS" => {
                                    let parts: Vec<&str> = rest.split('\t').collect();
                                    if parts.len() == 6 {
                                        let st =
                                            merged_stats.entry(parts[0].to_string()).or_default();
                                        st.edges =
                                            st.edges.max(parts[1].parse::<u64>().unwrap_or(0));
                                        st.cmp = st.cmp.max(parts[2].parse::<u64>().unwrap_or(0));
                                        st.states =
                                            st.states.max(parts[3].parse::<u64>().unwrap_or(0));
                                        st.corpus =
                                            st.corpus.max(parts[4].parse::<u64>().unwrap_or(0));
                                        st.execs = st
                                            .execs
                                            .saturating_add(parts[5].parse::<u64>().unwrap_or(0));
                                    }
                                }
                                "DST_SITE" => {
                                    let parts: Vec<&str> = rest.splitn(5, '\t').collect();
                                    if parts.len() == 5 {
                                        let st =
                                            merged_stats.entry(parts[0].to_string()).or_default();
                                        let sid = parts[1].parse::<u64>().unwrap_or(0);
                                        let hit = parts[3].parse::<i32>().unwrap_or(0) != 0;
                                        let name = parts[4].to_string();
                                        let entry =
                                            st.sites.entry(sid).or_insert((false, name));
                                        if hit {
                                            entry.0 = true;
                                        }
                                    }
                                }
                                "PASS" => {
                                    let nm = rest.split('\t').next().unwrap_or(rest).to_string();
                                    seen.entry(nm).or_insert(NativeOutcome::Pass);
                                }
                                "ALLOC_FAIL" => {
                                    w_had_fail = true;
                                    let (nm, detail) = rest.split_once('\t').unwrap_or((rest, ""));
                                    let nm_s = nm.to_string();
                                    if !matches!(
                                        seen.get(&nm_s),
                                        Some(NativeOutcome::Fail(_) | NativeOutcome::AllocFail(_))
                                    ) {
                                        seen.insert(
                                            nm_s.clone(),
                                            NativeOutcome::AllocFail(detail.to_string()),
                                        );
                                        if let Some(ls) = w_info.remove(&nm_s) {
                                            info_by_test.insert(nm_s, ls);
                                        }
                                    }
                                }
                                "FAIL" => {
                                    w_had_fail = true;
                                    let (nm, detail) = rest
                                        .split_once('\t')
                                        .unwrap_or((rest, "test returned #f"));
                                    let nm_s = nm.to_string();
                                    if !matches!(
                                        seen.get(&nm_s),
                                        Some(NativeOutcome::Fail(_) | NativeOutcome::AllocFail(_))
                                    ) {
                                        seen.insert(
                                            nm_s.clone(),
                                            NativeOutcome::Fail(detail.to_string()),
                                        );
                                        if let Some(ls) = w_info.remove(&nm_s) {
                                            info_by_test.insert(nm_s, ls);
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    if !(wout.status.success() || (w_had_fail && wout.status.code() == Some(1))) {
                        all_clean_exit = false;
                    }
                }

                // Finalize campaign-wide vacuity check & merged coverage summary across all workers.
                for (tname, st) in merged_stats {
                    let total_sites = st.sites.len();
                    let hit_sites = st.sites.values().filter(|(h, _)| *h).count();
                    let summary = format!(
                        "  Coverage: edges={} cmp={} states={} corpus={} execs={} sometimes={}/{} (workers={})",
                        st.edges, st.cmp, st.states, st.corpus, st.execs, hit_sites, total_sites, nworkers
                    );
                    if matches!(seen.get(&tname), Some(NativeOutcome::Pass)) {
                        info_by_test.entry(tname.clone()).or_default().push(summary);
                        let mut unreached: Vec<(u64, &str)> = st
                            .sites
                            .iter()
                            .filter(|(_, (h, _))| !*h)
                            .map(|(&sid, (_, nm))| (sid, nm.as_str()))
                            .collect();
                        if !unreached.is_empty() {
                            unreached.sort_by(|a, b| a.1.cmp(b.1).then(a.0.cmp(&b.0)));
                            let names: Vec<&str> = unreached.into_iter().map(|(_, n)| n).collect();
                            seen.insert(
                                tname,
                                NativeOutcome::Fail(format!(
                                    "dst vacuity failure: unreached sometimes/reachable site(s): {}",
                                    names.join(", ")
                                )),
                            );
                        }
                    }
                }
            } else {
                let out = Command::new(&exe_path)
                    .output()
                    .map_err(|e| format!("failed to run test runner: {}", e))?;
                let stdout_s = String::from_utf8_lossy(&out.stdout);
                stderr_s = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let mut had_fail = false;
                for line in stdout_s.lines() {
                    if let Some((tag, rest)) = line.split_once('\t') {
                        match tag {
                            "INFO" => {
                                if let Some((nm, msg)) = rest.split_once('\t') {
                                    info_by_test
                                        .entry(nm.to_string())
                                        .or_default()
                                        .push(msg.to_string());
                                }
                            }
                            "PASS" => {
                                let nm = rest.split('\t').next().unwrap_or(rest);
                                seen.insert(nm.to_string(), NativeOutcome::Pass);
                            }
                            "ALLOC_FAIL" => {
                                had_fail = true;
                                let (nm, detail) = rest.split_once('\t').unwrap_or((rest, ""));
                                seen.insert(
                                    nm.to_string(),
                                    NativeOutcome::AllocFail(detail.to_string()),
                                );
                            }
                            "FAIL" => {
                                had_fail = true;
                                let (nm, detail) = rest
                                    .split_once('\t')
                                    .unwrap_or((rest, "test returned #f"));
                                seen.insert(nm.to_string(), NativeOutcome::Fail(detail.to_string()));
                            }
                            _ => {}
                        }
                    }
                }
                all_clean_exit =
                    out.status.success() || (had_fail && out.status.code() == Some(1));
            }

            let mut npass = 0usize;
            let mut nfail = 0usize;
            for plan in &plans {
                if plan.cached {
                    npass += 1;
                    if !quiet {
                        println!("  [PASS] (native) {}", plan.test.name);
                        if a.verbose {
                            println!("    (cached)");
                        }
                    }
                    continue;
                }
                let run_idx = plan.run_idx.expect("uncached test has run_idx");
                let info = info_by_test
                    .get(plan.test.name.as_str())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                match seen.get(plan.test.name.as_str()) {
                    Some(NativeOutcome::Pass) => {
                        npass += 1;
                        native_ok[run_idx] = true;
                        if !quiet {
                            println!("  [PASS] (native) {}", plan.test.name);
                            for l in info {
                                println!("{}", l);
                            }
                            if a.verbose {
                                println!("    (reason: {})", plan.reason);
                            }
                        }
                    }
                    Some(NativeOutcome::AllocFail(detail)) => {
                        nfail += 1;
                        native_ok[run_idx] = false;
                        if !quiet {
                            println!(
                                "  [FAIL] (native) {}: ALLOC_FAIL ({})",
                                plan.test.name, detail
                            );
                            for l in info {
                                println!("{}", l);
                            }
                            if a.verbose {
                                println!("    (reason: {})", plan.reason);
                            }
                        }
                    }
                    Some(NativeOutcome::Fail(detail)) => {
                        nfail += 1;
                        native_ok[run_idx] = false;
                        if !quiet {
                            println!("  [FAIL] (native) {}: {}", plan.test.name, detail);
                            for l in info {
                                println!("{}", l);
                            }
                            if a.verbose {
                                println!("    (reason: {})", plan.reason);
                            }
                        }
                    }
                    None => {
                        nfail += 1;
                        native_ok[run_idx] = false;
                        let msg = if stderr_s.is_empty() {
                            "native test runner aborted/trapped before completing".to_string()
                        } else {
                            stderr_s.clone()
                        };
                        if !quiet {
                            println!("  [FAIL] (native) {}: {}", plan.test.name, msg);
                            if a.verbose {
                                println!("    (reason: {})", plan.reason);
                            }
                        }
                    }
                }
            }
            // If the process terminated abnormally (e.g., sanitizer error at exit), never cache
            // any test from this process as passing.
            let clean_exit = all_clean_exit;
            if !clean_exit {
                native_ok.fill(false);
                if nfail == 0 {
                    nfail += 1;
                    if !quiet {
                        println!(
                            "  [FAIL] (native) runner exited with non-zero status: {}",
                            stderr_s
                        );
                    }
                }
            }
            Ok((npass, nfail))
        })();
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let (npass, nfail) = run_res?;
        total_pass += npass;
        total_fail += nfail;
    }

    if let (Some(cdir), Some(mut state)) = (cache_dir.as_deref(), file_state.take()) {
        for (run_idx, &plan_idx) in to_run_indices.iter().enumerate() {
            let plan = &plans[plan_idx];
            let passed = interp_ok[run_idx] && native_ok[run_idx];
            if passed && !plan.analysis.purity.always_run {
                save_passing_verdict(cdir, &plan.analysis.verdict_key);
            }
            state
                .tests
                .insert(plan.test.name.clone(), make_test_record(&plan.analysis, passed));
        }
        if a.test_filter.is_none() {
            let live_names: HashSet<&str> = plans.iter().map(|p| p.test.name.as_str()).collect();
            state.tests.retain(|name, _| live_names.contains(name.as_str()));
        }
        save_file_state(cdir, &state);
    }

    if !quiet {
        if cached_count > 0 {
            println!(
                "Tests: {} passed, {} failed ({} defined) ({} cached)",
                total_pass,
                total_fail,
                plans.len(),
                cached_count
            );
        } else {
            println!(
                "Tests: {} passed, {} failed ({} defined)",
                total_pass,
                total_fail,
                plans.len()
            );
        }
        if a.verbose {
            println!(
                "  (modules: {} checked, {} cached)",
                ctimings.checked_modules, ctimings.cached_modules
            );
        }
    }
    Ok((total_pass, total_fail, plans.len(), cached_count))
}

fn run_emit_artifact_command(a: &BuildArgs) -> Result<(), String> {
    use std::io::Read;
    use crate::kernel::artifact_emit::emit_module_artifact_sexpr;
    use crate::kernel::{check_program_with_root_override, CheckOptions};

    let expanded_root = if a.from_stdin {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read expanded core from stdin: {}", e))?;
        Some(buf)
    } else {
        None
    };

    let proof_cache = resolve_proof_cache_dir(&a.entry, a.cache);
    let rlimit = a.rlimit.unwrap_or(5_000_000);
    let unknown_trap = a.unknown_mode == "trap";
    let check_opts = CheckOptions {
        proof_cache_dir: proof_cache,
        use_expand_cache: a.cache,
        checked_mode: unknown_trap,
        rlimit,
    };
    let (entry_mod_path, arts, _) =
        check_program_with_root_override(&a.entry, expanded_root, &check_opts)?;
    let root_art = arts
        .iter()
        .find(|art| art.mod_path == entry_mod_path)
        .or_else(|| arts.last())
        .ok_or_else(|| format!("internal error: root artifact `{}` not found", entry_mod_path))?;

    let sexpr = emit_module_artifact_sexpr(root_art);
    if let Some(p) = &a.output {
        write_file_if_changed(p, &sexpr)?;
    } else {
        println!("{}", sexpr);
    }
    Ok(())
}

fn run_metadata_cli(args: &[String]) -> Result<(), String> {
    let mut check_only = false;
    let mut root_override: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--check" => check_only = true,
            "--json" => {}
            "--root" => {
                let Some(p) = args.get(i + 1) else {
                    return Err("metadata: --root requires a directory path".to_string());
                };
                root_override = Some(PathBuf::from(p));
                i += 1;
            }
            "-h" | "--help" => {
                print_usage(Some("metadata"));
                return Ok(());
            }
            other => {
                return Err(format!("metadata: unknown option `{}`", other));
            }
        }
        i += 1;
    }
    let cwd = std::env::current_dir().map_err(|e| format!("current_dir: {}", e))?;
    let root = root_override.unwrap_or_else(|| crate::expand::find_repo_root(&cwd));
    let meta = crate::package::collect_workspace_metadata(&root)?;
    if check_only {
        let total_mods: usize = meta.metrics.values().map(|m| m.module_count).sum();
        let total_deps: usize = meta.packages.values().map(|p| p.deps.len()).sum();
        let total_unsafe: usize = meta.metrics.values().map(|m| m.unsafe_modules.len()).sum();
        println!(
            "Bedrock workspace packages valid ({} packages, {} direct package deps, {} modules, {} unsafe modules).",
            meta.packages.len(),
            total_deps,
            total_mods,
            total_unsafe
        );
    } else {
        print!("{}", crate::package::format_workspace_metadata_json(&meta));
    }
    Ok(())
}

fn run_main() -> Result<(), String> {
    let raw_args: Vec<String> = std::env::args().collect();
    match raw_args.get(1).map(|s| s.as_str()) {
        Some("codedb") => return crate::codedb::run_codedb_cli(&raw_args[2..]),
        Some("metadata") => return run_metadata_cli(&raw_args[2..]),
        Some("fmt") => return crate::fmt::run_fmt_cli(&raw_args[2..]),
        Some("lint") => return crate::lint::run_lint_cli(&raw_args[2..]),
        Some("lsp") => return crate::lsp::run_lsp_stdio(),
        _ => {}
    }
    if raw_args.get(1).is_some_and(|s| crate::explore::is_command(s)) {
        return crate::explore::run(&raw_args[1..]);
    }
    let Some(args) = parse_cli()? else {
        return Ok(());
    };
    if args.cmd == "target-info" {
        let clang = find_clang()?;
        let tgt = resolve_target(&clang, args.target.as_deref(), args.march.as_deref())?;
        let flags_s: Vec<String> = tgt.clang_flags.iter().map(|f| escape_sexpr_str(f)).collect();
        println!(
            "(target {} {} {} ({}))",
            escape_sexpr_str(&tgt.name),
            escape_sexpr_str(&tgt.triple),
            tgt.pointer_size,
            flags_s.join(" ")
        );
        return Ok(());
    }
    if args.cmd == "emit-runtime" {
        let src = if let Some(ref syms) = args.runtime_syms {
            let set: HashSet<String> = syms.iter().cloned().collect();
            crate::kernel::runtime::emit_c_runtime_source(&set).unwrap_or_default()
        } else {
            emit_all_c_runtime_source()
        };
        if let Some(p) = &args.output {
            write_file_if_changed(p, &src)?;
        } else {
            print!("{}", src);
        }
        return Ok(());
    }
    if args.cmd == "emit-artifact" {
        return run_emit_artifact_command(&args);
    }
    if args.cmd == "interp" {
        return run_interp_command(&args);
    }
    if args.cmd == "test" {
        return run_test_command(&args);
    }
    let lang = detect_lang(&args.entry)?;
    match lang.as_deref() {
        Some("bedrock/abi") => run_abi_command(&args),
        Some("bedrock") | Some("bedrock/package") => run_kernel_command(&args),
        Some(l) if l.starts_with("db/") || l == "actor" => run_kernel_command(&args),
        other => Err(format!("unsupported #lang {:?} in bedrockc", other)),
    }
}

fn main() {
    let json_flag = std::env::args().skip(1).any(|a| a == "--json");
    // WebAssembly has no threads; its stack size is set when the module is linked.
    if cfg!(target_family = "wasm") {
        if let Err(e) = run_main() {
            if json_flag {
                println!("{}", crate::diag::render_error_envelope(&e));
            } else {
                eprintln!("bedrockc: {}", e);
            }
            std::process::exit(1);
        }
        return;
    }
    let handle = std::thread::Builder::new()
        .name("bedrockc-main".to_string())
        .stack_size(crate::parallel::MAIN_STACK_BYTES)
        .spawn(|| {
            crate::parallel::mark_big_stack();
            run_main()
        })
        .expect("failed to spawn bedrockc main thread");
    match handle.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            if json_flag {
                println!("{}", crate::diag::render_error_envelope(&e));
            } else {
                eprintln!("bedrockc: {}", e);
            }
            std::process::exit(1);
        }
        Err(_) => {
            if json_flag {
                println!(
                    "{}",
                    crate::diag::render_error_envelope("internal compiler panic")
                );
            } else {
                eprintln!("bedrockc: internal compiler panic");
            }
            std::process::exit(101);
        }
    }
}
