//! Content-addressed native/wasm object cache & parallel clang compilation.
//!
//! Stores compiled `.o` files under `<cache-dir>/obj/<2-hex>/<62-hex>.o`
//! with atomic rename, matching the Racket build cache layout.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

use crate::sha256::{sha256_hex, to_hex, Sha256};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub enum CompileSource {
    InMemory { ext: &'static str, content: String },
    /// Its object was in the cache already.
    Cached,
    FilePath(PathBuf),
}

pub struct CompileJob {
    pub key: Option<String>,
    pub source: CompileSource,
    pub flags: Vec<String>,
}

pub fn resolve_cache_dir(entry_path: Option<&Path>, enabled: bool) -> Option<PathBuf> {
    if !enabled {
        return None;
    }
    if let Ok(env) = std::env::var("BEDROCK_BUILD_CACHE_DIR") {
        let trimmed = env.trim();
        let lower = trimmed.to_ascii_lowercase();
        if matches!(lower.as_str(), "none" | "off" | "0") {
            return None;
        }
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let entry = entry_path?;
    if entry.is_dir() {
        Some(entry.join(".bedrock-build-cache"))
    } else {
        let parent = entry.parent().unwrap_or_else(|| Path::new("."));
        Some(parent.join(".bedrock-build-cache"))
    }
}

pub fn write_file_atomic(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "tmp".to_string());
        let stage = parent.join(format!(".{}.{}.{}.tmp", name, std::process::id(), seq));
        if std::fs::write(&stage, content).is_err() || std::fs::rename(&stage, path).is_err() {
            let _ = std::fs::remove_file(&stage);
        }
    }
}

pub fn cached_clang_version(clang: &Path) -> Result<String, String> {
    let mtime = std::fs::metadata(clang)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0));
    let dev_dir = std::env::var("DEVELOPER_DIR").unwrap_or_default();
    let xcode_link = std::fs::read_link("/var/db/xcode_select_link")
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let user = std::env::var("USER").unwrap_or_default();
    let key = sha256_hex(
        format!(
            "clang-ver-v3|{}|{}.{}|{}|{}|{}",
            clang.display(),
            mtime.0,
            mtime.1,
            dev_dir,
            xcode_link,
            user
        )
        .as_bytes(),
    );
    let cache_path = std::env::temp_dir().join(format!("bedrockc-cver-{}.txt", &key[..16]));
    if std::fs::symlink_metadata(&cache_path).is_ok_and(|m| m.file_type().is_file()) {
        if let Ok(s) = std::fs::read_to_string(&cache_path) {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !trimmed.contains("(unknown)") {
                return Ok(trimmed.to_string());
            }
        }
    }
    let ver = crate::target::clang_version(clang)?;
    write_file_atomic(&cache_path, ver.as_bytes());
    Ok(ver)
}

pub fn object_cache_key(clang_ver: &str, kind: &str, flags: &[String], payload: &[u8]) -> String {
    let payload_hash = sha256_hex(payload);
    let env_vars: [(&str, String); 4] = [
        ("MACOSX_DEPLOYMENT_TARGET", std::env::var("MACOSX_DEPLOYMENT_TARGET").unwrap_or_default()),
        ("SDKROOT", std::env::var("SDKROOT").unwrap_or_default()),
        ("CPATH", std::env::var("CPATH").unwrap_or_default()),
        ("C_INCLUDE_PATH", std::env::var("C_INCLUDE_PATH").unwrap_or_default()),
    ];
    let meta = format!(
        "bedrockc-obj/v3|{}|{}|{:?}|{:?}|{}",
        clang_ver, kind, flags, env_vars, payload_hash
    );
    sha256_hex(meta.as_bytes())
}

fn is_valid_cached_obj(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0)
}

/// The objects that a build can take from the cache, given its compiler and flags.
pub struct ObjectCache {
    pub dir: Option<PathBuf>,
    pub clang_version: String,
    pub flags: Vec<String>,
}

impl ObjectCache {
    /// What the object for a source is called. None if there is no cache.
    pub fn key(&self, kind: &str, source: &[u8]) -> Option<String> {
        self.dir.as_ref()?;
        Some(object_cache_key(&self.clang_version, kind, &self.flags, source))
    }

    pub fn has(&self, key: &str) -> bool {
        self.dir.as_ref().is_some_and(|dir| is_valid_cached_obj(&cache_obj_path(dir, key)))
    }
}

/// Hash a C source file AND any local `#include "..."` files recursively so
/// files like `sqlite/s3_store.c` (which includes `"s3_store.h"`) cache cleanly.
/// Returns `None` (disabling caching for this C file) if any include cannot be
/// resolved deterministically (non-UTF-8, `#include_next`, macro include,
/// backslash continuation on `#`, or unresolved `-I` include).
pub fn hash_c_file_with_includes(path: &Path) -> Option<String> {
    let mut visited = HashSet::new();
    let mut hasher = Sha256::new();
    fn visit(p: &Path, visited: &mut HashSet<PathBuf>, hasher: &mut Sha256) -> Option<()> {
        let canon = std::fs::canonicalize(p).ok()?;
        if !visited.insert(canon.clone()) {
            return Some(());
        }
        let content = std::fs::read(&canon).ok()?;
        hasher.update(canon.to_string_lossy().as_bytes());
        hasher.update(b"\0");
        hasher.update(&content);
        hasher.update(b"\0");
        let dir = canon.parent().unwrap_or_else(|| Path::new("."));
        let text = std::str::from_utf8(&content).ok()?;
        let mut in_block_comment = false;
        for line in text.lines() {
            // Strip/track C block and line comments while ignoring comment tokens inside string/char literals.
            let bytes = line.as_bytes();
            let mut cleaned = String::with_capacity(line.len());
            let mut i = 0usize;
            let mut quote: Option<u8> = None;
            while i < bytes.len() {
                if in_block_comment {
                    if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        in_block_comment = false;
                        i += 2;
                    } else {
                        i += 1;
                    }
                } else if let Some(q) = quote {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        cleaned.push('\\');
                        i += 1;
                        let ch = line[i..].chars().next().unwrap();
                        cleaned.push(ch);
                        i += ch.len_utf8();
                    } else {
                        if bytes[i] == q {
                            quote = None;
                        }
                        let ch = line[i..].chars().next().unwrap();
                        cleaned.push(ch);
                        i += ch.len_utf8();
                    }
                } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                    break;
                } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    in_block_comment = true;
                    i += 2;
                } else {
                    if bytes[i] == b'"' || bytes[i] == b'\'' {
                        quote = Some(bytes[i]);
                    }
                    let ch = line[i..].chars().next().unwrap();
                    cleaned.push(ch);
                    i += ch.len_utf8();
                }
            }
            let trimmed = cleaned.trim_start();
            if let Some(rest) = trimmed.strip_prefix('#') {
                if cleaned.trim_end().ends_with('\\') {
                    // Backslash continuation on a preprocessor directive — bail conservatively
                    return None;
                }
                let rest = rest.trim_start();
                if rest.starts_with("include_next") {
                    return None;
                }
                if let Some(after_inc) = rest.strip_prefix("include") {
                    if after_inc
                        .chars()
                        .next()
                        .map_or(false, |c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        continue;
                    }
                    let after_inc = after_inc.trim_start();
                    if let Some(q) = after_inc.strip_prefix('"') {
                        let end = q.find('"')?;
                        let inc_rel = &q[..end];
                        let inc_path = dir.join(inc_rel);
                        if inc_path.is_file() {
                            visit(&inc_path, visited, hasher)?;
                        } else {
                            // Unresolved local include (e.g. from -I path) — bail on caching
                            return None;
                        }
                    } else if after_inc.starts_with('<') {
                        // System include
                    } else {
                        // Computed macro `#include HEADER_MACRO` — bail conservatively
                        return None;
                    }
                }
            }
        }
        Some(())
    }
    visit(path, &mut visited, &mut hasher)?;
    Some(to_hex(&hasher.finalize()))
}

fn cache_obj_path(cache_dir: &Path, key: &str) -> PathBuf {
    cache_dir
        .join("obj")
        .join(&key[..2])
        .join(format!("{}.o", &key[2..]))
}

pub fn default_jobs(override_jobs: Option<usize>) -> usize {
    if let Some(n) = override_jobs {
        return n.max(1);
    }
    if let Ok(v) = std::env::var("BEDROCK_BUILD_JOBS") {
        if let Ok(n) = v.trim().parse::<usize>() {
            if n > 0 {
                return n;
            }
        }
    }
    std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 16))
        .unwrap_or(4)
}

pub fn compile_objects_parallel(
    clang: &Path,
    jobs: &[CompileJob],
    tmp_dir: &Path,
    cache_dir: Option<&Path>,
    jobs_override: Option<usize>,
) -> Result<(Vec<PathBuf>, usize, usize), String> {
    let n = jobs.len();
    let mut out_paths: Vec<Option<PathBuf>> = vec![None; n];
    let mut misses: Vec<usize> = Vec::new();
    let mut hits = 0usize;

    for (idx, job) in jobs.iter().enumerate() {
        if let (Some(cdir), Some(key)) = (cache_dir, job.key.as_deref()) {
            let cached = cache_obj_path(cdir, key);
            if is_valid_cached_obj(&cached) {
                out_paths[idx] = Some(cached);
                hits += 1;
                continue;
            }
        }
        misses.push(idx);
    }

    let n_miss = misses.len();
    if n_miss > 0 {
        let next = AtomicUsize::new(0);
        let results: Mutex<Vec<(usize, PathBuf)>> = Mutex::new(Vec::with_capacity(n_miss));
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        let worker_count = n_miss.min(default_jobs(jobs_override));

        std::thread::scope(|s| {
            for _ in 0..worker_count {
                s.spawn(|| loop {
                    if first_err.lock().unwrap().is_some() {
                        break;
                    }
                    let mi = next.fetch_add(1, Ordering::Relaxed);
                    if mi >= n_miss {
                        break;
                    }
                    let idx = misses[mi];
                    let job = &jobs[idx];
                    match compile_one(clang, job, idx, tmp_dir, cache_dir) {
                        Ok(p) => results.lock().unwrap().push((idx, p)),
                        Err(e) => {
                            let mut err_slot = first_err.lock().unwrap();
                            if err_slot.is_none() {
                                *err_slot = Some(e);
                            }
                            break;
                        }
                    }
                });
            }
        });

        if let Some(err) = first_err.into_inner().unwrap() {
            return Err(err);
        }
        for (idx, path) in results.into_inner().unwrap() {
            out_paths[idx] = Some(path);
        }
    }

    let final_paths = out_paths
        .into_iter()
        .map(|p| p.expect("all jobs must produce an object path"))
        .collect();
    Ok((final_paths, hits, n_miss))
}

fn compile_one(
    clang: &Path,
    job: &CompileJob,
    idx: usize,
    tmp_dir: &Path,
    cache_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let src_file = match &job.source {
        CompileSource::InMemory { ext, content } => {
            let p = tmp_dir.join(format!("unit_{}.{}", idx, ext));
            std::fs::write(&p, content.as_bytes())
                .map_err(|e| format!("failed to write {}: {}", p.display(), e))?;
            p
        }
        CompileSource::Cached => {
            return Err("an object was removed from the build cache meanwhile. Build again".to_string());
        }
        CompileSource::FilePath(p) => p.clone(),
    };
    let tmp_obj = tmp_dir.join(format!("unit_{}.o", idx));
    let mut cmd = Command::new(clang);
    cmd.args(&job.flags)
        .arg("-c")
        .arg(&src_file)
        .arg("-o")
        .arg(&tmp_obj);
    let out = cmd
        .output()
        .map_err(|e| format!("failed to invoke clang: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "clang failed on {}:\n{}{}",
            src_file.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    if let (Some(cdir), Some(key)) = (cache_dir, job.key.as_deref()) {
        let dest = cache_obj_path(cdir, key);
        if let Some(parent) = dest.parent() {
            if std::fs::create_dir_all(parent).is_ok() {
                let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let stage = parent.join(format!(".tmp-{}-{}-{}.o", std::process::id(), seq, idx));
                if std::fs::copy(&tmp_obj, &stage).is_ok() && std::fs::rename(&stage, &dest).is_ok() {
                    return Ok(dest);
                }
                let _ = std::fs::remove_file(&stage);
            }
        }
    }
    Ok(tmp_obj)
}
