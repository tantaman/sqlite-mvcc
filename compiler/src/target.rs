//! Target triple, LLVM data layout, pointer size, CPU feature masks, and clang toolchain discovery.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::cache::write_file_atomic;
use crate::kernel::ast::{cpu_feature_id, CPU_FEATURE_TABLE};

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct BuildTarget {
    pub name: String,
    pub triple: String,
    pub datalayout: String,
    pub pointer_size: usize,
    pub wasm: bool,
    pub clang_flags: Vec<String>,
    /// Static CPU feature bitmask when known at compile time (non-x86 targets, e.g. AArch64/wasm).
    /// `None` on x86 (uses runtime CPUID dispatch).
    pub static_cpu_features: Option<u64>,
    /// Bitmask of CPU features that could possibly exist on this target architecture.
    pub possible_cpu_features: u64,
    /// Whether this clang can compile `preserve_nonecc` functions for this target.
    pub preserve_none: bool,
    /// Whether this clang knows [`NO_DFA_JUMP_THREADING`].
    pub no_dfa_jump_threading: bool,
}

/// Turns off LLVM's DFA jump threading, which sends some state machines to the wrong `switch`
/// case (LLVM issues 239409 and 247035). It is off by default up to LLVM 22, and on from 23.
/// The LLVM emitter does the useful part of it: see `LoopDispatch` there.
pub const NO_DFA_JUMP_THREADING: &str = "-enable-dfa-jump-thread=false";

impl BuildTarget {
    pub fn is_x86(&self) -> bool {
        self.triple.starts_with("x86_64")
            || self.triple.starts_with("i386")
            || self.triple.starts_with("i486")
            || self.triple.starts_with("i586")
            || self.triple.starts_with("i686")
    }

    pub fn is_arm64(&self) -> bool {
        self.triple.starts_with("aarch64") || self.triple.starts_with("arm64")
    }

    pub fn feature_supported(&self, name: &str) -> bool {
        if let Some(row) = crate::kernel::ast::cpu_feature_row(name) {
            if row.cpu_supports_name.is_some() {
                self.is_x86()
            } else {
                self.is_arm64()
            }
        } else {
            false
        }
    }
}

pub fn find_clang() -> Result<PathBuf, String> {
    if cfg!(target_family = "wasm") {
        return Ok(PathBuf::from("clang")); // never run: see `wasm_host_probe`
    }
    if let Ok(env_c) = std::env::var("CLANG") {
        let p = PathBuf::from(env_c.trim());
        if p.exists() {
            return Ok(p);
        }
    }
    if let Some(p) = find_in_path("clang") {
        return Ok(p);
    }
    let fallback = PathBuf::from("/usr/bin/clang");
    if fallback.exists() {
        return Ok(fallback);
    }
    Err("could not find clang executable".to_string())
}

pub fn find_exe(name: &str, fallback: &str) -> Result<PathBuf, String> {
    if let Some(p) = find_in_path(name) {
        return Ok(p);
    }
    let fb = PathBuf::from(fallback);
    if fb.exists() {
        return Ok(fb);
    }
    Err(format!("could not find executable: {}", name))
}

pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub fn clang_version(clang: &Path) -> Result<String, String> {
    let out = Command::new(clang)
        .arg("--version")
        .output()
        .map_err(|e| format!("failed to run clang --version: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "clang --version failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let line = s.lines().next().unwrap_or("").trim();
    if line.is_empty() {
        return Err("clang --version produced empty output".to_string());
    }
    Ok(line.to_string())
}

struct ClangTargetProbe {
    triple: String,
    datalayout: String,
    static_cpu_features: Option<u64>,
    preserve_none: bool,
    no_dfa_jump_threading: bool,
}

// `preserve_none` needs LLVM 19+, and older clangs reject the IR outright. It is never used on
// x86-64: LLVM 19 through 22 all accept it there but fail with "ran out of registers" on the
// SQLite VM's 16-argument handlers.
const TARGET_PROBE_SOURCE: &str = r#"int bedrock_target_probe;
#if defined(__aarch64__) && __has_attribute(preserve_none)
int bedrock_probe_preserve_none;
#endif
#if defined(__x86_64__) || defined(__i386__)
int bedrock_probe_dynamic;
#elif defined(__aarch64__) && !defined(__AARCH64EB__)
#ifdef __ARM_FEATURE_CRC32
int bedrock_probe_crc32;
#endif
#if defined(__ARM_FEATURE_AES) && defined(__ARM_NEON)
int bedrock_probe_pmull;
#endif
#endif
"#;

fn probe_clang_target(clang: &Path, extra_flags: &[String]) -> Result<ClangTargetProbe, String> {
    // Clang rejects LLVM options it does not know, so ask with the option first.
    let mut flags = extra_flags.to_vec();
    flags.extend(["-mllvm".to_string(), NO_DFA_JUMP_THREADING.to_string()]);
    if let Ok(probe) = run_target_probe(clang, &flags) {
        return Ok(ClangTargetProbe { no_dfa_jump_threading: true, ..probe });
    }
    run_target_probe(clang, extra_flags)
}

fn run_target_probe(clang: &Path, extra_flags: &[String]) -> Result<ClangTargetProbe, String> {
    let mut cmd = Command::new(clang);
    for f in extra_flags {
        cmd.arg(f);
    }
    let mut child = cmd
        .args(["-S", "-emit-llvm", "-x", "c", "-", "-o", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run clang target probe: {}", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(TARGET_PROBE_SOURCE.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for clang target probe: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "clang does not support target flags {:?}:\n{}",
            extra_flags,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let txt = String::from_utf8_lossy(&out.stdout);
    let mut dl = None;
    let mut tr = None;
    for line in txt.lines() {
        if let Some(rest) = line.strip_prefix("target datalayout = \"") {
            if let Some(end) = rest.find('"') {
                dl = Some(rest[..end].to_string());
            }
        } else if let Some(rest) = line.strip_prefix("target triple = \"") {
            if let Some(end) = rest.find('"') {
                tr = Some(rest[..end].to_string());
            }
        }
    }
    let static_mask = if txt.contains("@bedrock_probe_dynamic") {
        None
    } else {
        let mut m = 0u64;
        if txt.contains("@bedrock_probe_crc32") {
            if let Some(id) = cpu_feature_id("arm-crc32") {
                m |= 1u64 << id;
            }
        }
        if txt.contains("@bedrock_probe_pmull") {
            if let Some(id) = cpu_feature_id("arm-pmull") {
                m |= 1u64 << id;
            }
        }
        Some(m)
    };
    match (tr, dl) {
        (Some(triple), Some(datalayout)) => Ok(ClangTargetProbe {
            triple,
            datalayout,
            static_cpu_features: static_mask,
            preserve_none: txt.contains("@bedrock_probe_preserve_none"),
            no_dfa_jump_threading: false,
        }),
        _ => Err("could not parse clang target triple/datalayout".to_string()),
    }
}

fn march_to_clang_flag(march: &str, triple: &str) -> Option<String> {
    let m = march.trim();
    if m.is_empty() {
        return None;
    }
    if (triple.starts_with("arm64") || triple.starts_with("aarch64")) && !m.starts_with("armv") {
        Some(format!("-mcpu={}", m))
    } else {
        Some(format!("-march={}", m))
    }
}

fn possible_cpu_mask_for_triple(triple: &str) -> u64 {
    let x86 = triple.starts_with("x86_64")
        || triple.starts_with("i386")
        || triple.starts_with("i486")
        || triple.starts_with("i586")
        || triple.starts_with("i686");
    let arm = triple.starts_with("aarch64") || triple.starts_with("arm64");
    let mut mask = 0u64;
    for row in CPU_FEATURE_TABLE {
        let supported = if row.cpu_supports_name.is_some() { x86 } else { arm };
        if supported {
            mask |= 1u64 << row.id;
        }
    }
    mask
}

/// Resolve host or explicit target, using an atomic temp-dir cache so we don't spawn
/// `clang -S -emit-llvm` on every single invocation (~25ms saved per CLI call!).
pub fn resolve_target(
    clang: &Path,
    target_opt: Option<&str>,
    march: Option<&str>,
) -> Result<BuildTarget, String> {
    let raw_name = target_opt.unwrap_or("native").trim();
    if raw_name.is_empty() {
        return Err("empty --target".to_string());
    }
    let (target_name, explicit_triple): (String, Option<String>) = match raw_name {
        "native" | "host" => (
            "native".to_string(),
            cfg!(target_family = "wasm").then(|| "wasm32-unknown-unknown".to_string()),
        ),
        "wasm32" => (
            "wasm32".to_string(),
            Some("wasm32-unknown-unknown".to_string()),
        ),
        "wasm64" => (
            "wasm64".to_string(),
            Some("wasm64-unknown-unknown".to_string()),
        ),
        other => (other.to_string(), Some(other.to_string())),
    };

    let mut base_flags: Vec<String> = Vec::new();
    if let Some(ref tr) = explicit_triple {
        base_flags.push(format!("--target={}", tr));
        if tr.starts_with("wasm32") || tr.starts_with("wasm64") {
            base_flags.push("-mbulk-memory".to_string());
            base_flags.push("-msimd128".to_string());
        }
    }

    let mut probe = cached_probe_target(clang, &base_flags)?;
    let wasm = probe.triple.starts_with("wasm32") || probe.triple.starts_with("wasm64");

    // Apply `--march` using the resolved triple (matching `bedrock/compiler/target.rkt`)
    let mut final_flags = base_flags;
    if let (Some(m), false) = (march, wasm) {
        if let Some(mf) = march_to_clang_flag(m, &probe.triple) {
            final_flags.push(mf);
            probe = cached_probe_target(clang, &final_flags)?;
        }
    }
    let ClangTargetProbe {
        triple,
        datalayout,
        static_cpu_features,
        preserve_none,
        no_dfa_jump_threading,
    } = probe;

    let pointer_size = parse_pointer_size(&datalayout, &triple)?;
    let possible_cpu_features = possible_cpu_mask_for_triple(&triple);

    Ok(BuildTarget {
        name: target_name,
        triple,
        datalayout,
        pointer_size,
        wasm,
        clang_flags: final_flags,
        static_cpu_features,
        possible_cpu_features,
        preserve_none,
        no_dfa_jump_threading,
    })
}

fn parse_pointer_size(datalayout: &str, triple: &str) -> Result<usize, String> {
    for part in datalayout.split('-') {
        if let Some(rest) = part.strip_prefix("p:") {
            if let Some(bits_str) = rest.split(':').next() {
                if let Ok(bits) = bits_str.parse::<usize>() {
                    let bytes = bits / 8;
                    if bytes == 4 || bytes == 8 {
                        return Ok(bytes);
                    }
                    return Err(format!(
                        "unsupported pointer size {} bytes for target {} (expected 4 or 8)",
                        bytes, triple
                    ));
                }
            }
        }
    }
    if triple.starts_with("wasm32") {
        Ok(4)
    } else {
        Ok(8)
    }
}

/// What clang reports for wasm32, for `bedrockc` compiled to WebAssembly: it cannot run
/// clang, so it can check, interpret and emit LLVM IR for wasm32 only.
fn wasm_host_probe(flags: &[String]) -> Result<ClangTargetProbe, String> {
    if !flags.iter().any(|f| f == "--target=wasm32-unknown-unknown") {
        return Err("this build of bedrockc runs in WebAssembly and only targets wasm32".to_string());
    }
    Ok(ClangTargetProbe {
        triple: "wasm32-unknown-unknown".to_string(),
        datalayout: "e-m:e-p:32:32-p10:8:8-p20:8:8-i64:64-n32:64-S128-ni:1:10:20".to_string(),
        static_cpu_features: Some(0),
        preserve_none: false,
        no_dfa_jump_threading: false,
    })
}

fn cached_probe_target(clang: &Path, flags: &[String]) -> Result<ClangTargetProbe, String> {
    if cfg!(target_family = "wasm") {
        return wasm_host_probe(flags);
    }
    let mtime = std::fs::metadata(clang)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0));
    let dev_dir = std::env::var("DEVELOPER_DIR").unwrap_or_default();
    let key_input = format!(
        "v4|{}|{}.{}|{}|{:?}",
        clang.display(),
        mtime.0,
        mtime.1,
        dev_dir,
        flags
    );
    let key = crate::sha256::sha256_hex(key_input.as_bytes());
    let cache_path = std::env::temp_dir().join(format!("bedrockc-target-{}.txt", &key[..16]));
    if let Ok(txt) = std::fs::read_to_string(&cache_path) {
        let mut lines = txt.lines();
        if let (Some(tr), Some(dl), Some(ms), Some(pn), Some(nj)) =
            (lines.next(), lines.next(), lines.next(), lines.next(), lines.next())
        {
            if !tr.is_empty() && !dl.is_empty() {
                let mask = if ms == "none" {
                    Some(None)
                } else {
                    ms.parse::<u64>().ok().map(Some)
                };
                if let Some(parsed_mask) = mask {
                    return Ok(ClangTargetProbe {
                        triple: tr.to_string(),
                        datalayout: dl.to_string(),
                        static_cpu_features: parsed_mask,
                        preserve_none: pn == "1",
                        no_dfa_jump_threading: nj == "1",
                    });
                }
            }
        }
    }
    let probe = probe_clang_target(clang, flags)?;
    let mask_s = match probe.static_cpu_features {
        None => "none".to_string(),
        Some(v) => v.to_string(),
    };
    write_file_atomic(
        &cache_path,
        format!(
            "{}\n{}\n{}\n{}\n{}\n",
            probe.triple,
            probe.datalayout,
            mask_s,
            probe.preserve_none as u8,
            probe.no_dfa_jump_threading as u8
        )
        .as_bytes(),
    );
    Ok(probe)
}
