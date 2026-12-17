//! A `release/build-old-glibc.sh` konténer-csatolásai (`--show-mounts`, nem fut konténer):
//! a repó csak olvashatóan kerül a konténerbe, írni egyedül a `target/old-glibc/` mappába lehet.
//! Így a konténerben futó build sem mozgathat át mappát (pl. `scripts/`) a `release-out/` alá.
#![cfg(target_os = "linux")]

use std::process::Command;

#[test]
fn old_glibc_container_mounts_repo_read_only() {
    let root = std::fs::canonicalize(env!("CARGO_MANIFEST_DIR")).unwrap();
    let out = Command::new("bash")
        .arg("release/build-old-glibc.sh")
        .arg("--show-mounts")
        .current_dir(&root)
        .output()
        .expect("bash is needed for this test");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    let specs: Vec<&str> = text.lines().filter(|l| *l != "-v").collect();
    let root = root.to_str().unwrap();
    assert_eq!(
        specs,
        vec![
            format!("{root}:/src:ro"),
            format!("{root}/target/old-glibc:/src/target/old-glibc:rw"),
        ],
        "the repo must be read-only in the container; only target/old-glibc may be writable"
    );
}
