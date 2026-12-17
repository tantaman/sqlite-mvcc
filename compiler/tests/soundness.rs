use std::path::PathBuf;
use std::process::Command;

#[test]
fn bedrockc_soundness_suite() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .expect("compiler crate should live under repo root");
    let script = repo_root.join("tests").join("test_soundness_bedrockc.py");
    let bedrockc = env!("CARGO_BIN_EXE_bedrockc");

    let out = Command::new("python3")
        .arg(&script)
        .current_dir(repo_root)
        .env("BEDROCKC_BIN", bedrockc)
        .output()
        .expect("failed to execute tests/test_soundness_bedrockc.py");

    if !out.status.success() {
        panic!(
            "bedrockc soundness suite failed (status {:?}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }
}
