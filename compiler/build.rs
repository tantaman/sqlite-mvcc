//! Sets `BEDROCKC_SOURCE_ID` to a hash of the compiler's sources, which keys the cached
//! results that depend on what the compiler checks.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read source directory").flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=build.rs");
    let mut files = Vec::new();
    collect(Path::new("src"), &mut files);
    files.sort();
    let mut id = String::new();
    for half in 0..2 {
        let mut h = DefaultHasher::new();
        half.hash(&mut h);
        for f in &files {
            f.hash(&mut h);
            std::fs::read(f).expect("read source file").hash(&mut h);
        }
        id += &format!("{:016x}", h.finish());
    }
    println!("cargo:rustc-env=BEDROCKC_SOURCE_ID={id}");
}
