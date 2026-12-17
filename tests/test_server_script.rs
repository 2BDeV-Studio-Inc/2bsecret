//! A `scripts/test-server.sh` takarításának öntesztje (`--self-test`): a szkript csak a saját
//! `mktemp` mappáját törölheti. Üres, `/`, a projekten belüli, a TMPDIR-en kívüli, idegen nevű,
//! beágyazott és symlink útvonalat nem; rossz TMPDIR-rel el sem indul. Nincs build, nincs szerver.
#![cfg(target_os = "linux")]

use std::process::Command;

#[test]
fn test_server_script_cleanup_only_deletes_its_own_temp_dir() {
    let root = env!("CARGO_MANIFEST_DIR");
    let script = std::path::Path::new(root).join("scripts/test-server.sh");
    assert!(script.is_file(), "missing {}", script.display());
    let out = Command::new("bash")
        .arg(&script)
        .arg("--self-test")
        .current_dir(root)
        .output()
        .expect("bash is needed for this test");
    assert!(
        out.status.success(),
        "self-test failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(script.is_file(), "the script must still exist after its own self-test");

    // Rossz TMPDIR (a projekt maga): a szkript hibával áll meg, semmit nem töröl.
    let out = Command::new("bash")
        .arg(&script)
        .arg("--self-test")
        .env("TMPDIR", root)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(!out.status.success(), "TMPDIR inside the project must be refused");
    assert!(script.is_file());
}
