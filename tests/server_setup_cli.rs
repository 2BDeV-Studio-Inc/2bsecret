//! `twobsecret-server` paraméter nélkül: a súgó a stdout-ra, 0-s kilépés, semmi nem jön létre (a CI és a
//! szkriptek erre építenek). `setup` nem-terminálon: nem kérdez, nem blokkol, 2-es kóddal kilép, semmit
//! nem ír. A valódi binárist futtatja, a szabványos bemenet `/dev/null`.
#![cfg(feature = "server")]

use std::process::{Command, Output, Stdio};

fn srv(cwd: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_twobsecret-server"))
        .current_dir(cwd)
        .args(args)
        .env_remove("TWOBSECRET_SERVER_DIR")
        .stdin(Stdio::null())
        .output()
        .expect("twobsecret-server runs")
}

fn entries(d: &std::path::Path) -> usize {
    std::fs::read_dir(d).unwrap().count()
}

#[test]
fn no_arguments_print_usage_and_exit_zero() {
    let tmp = tempfile::tempdir().unwrap();
    let o = srv(tmp.path(), &[]);
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.starts_with("2BSecret mailbox server\n\nUSAGE:\n"), "{out}");
    assert!(out.contains("\n  setup ") && out.contains("\n  init --public HOST:PORT"), "{out}");
    // A tipp csak terminálra megy; itt az stderr nem terminál.
    assert!(o.stderr.is_empty(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(entries(tmp.path()), 0, "nothing is created");

    // --dir-rel ugyanígy.
    let o = srv(tmp.path(), &["--dir", "nowhere"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&o.stdout), out);
    assert_eq!(entries(tmp.path()), 0);
}

#[test]
fn setup_without_a_terminal_exits_2_and_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    for args in [&["setup"][..], &["--dir", "srv", "setup"][..]] {
        let o = srv(tmp.path(), args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("needs a terminal") && err.contains("init --public"), "{err}");
        assert!(o.stdout.is_empty(), "no question is printed");
        assert_eq!(entries(tmp.path()), 0, "{args:?}");
    }
}
