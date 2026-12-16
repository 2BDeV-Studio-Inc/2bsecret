//! A parancssor figyelmeztet a régi (0.8.x) kliensekről, és megerősítést kér, mielőtt a dolgozói TOTP-t
//! kötelezővé teszi vagy a házirendben kikapcsolja a vendégeket. Megerősítés nélkül semmi nem változik,
//! `--yes`-szel igen. A valódi `twobsecret-server` binárist futtatja, nem interaktív bemenettel; hálózat és
//! kulcstár nem kell.
#![cfg(all(unix, feature = "server"))]

use std::path::Path;
use std::process::{Command, Output, Stdio};

fn srv(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_twobsecret-server"))
        .arg("--dir")
        .arg(dir)
        .args(args)
        .env_remove("TWOBSECRET_ORG_PASSWORD_FILE")
        .stdin(Stdio::null())
        .output()
        .expect("twobsecret-server runs")
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn totp_require_and_guests_off_warn_about_old_clients_and_need_confirmation() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("srv");
    let o = srv(&dir, &["init", "--public", "127.0.0.1:7443", "--listen", "127.0.0.1:0"]);
    assert!(o.status.success(), "{}", text(&o));
    let marker = dir.join("totp").join("required");

    // TOTP: megerősítés nélkül (nem interaktív bemenet) hiba, a jelző nem jön létre.
    let o = srv(&dir, &["staff", "totp", "require", "on"]);
    let t = text(&o);
    assert!(!o.status.success(), "{t}");
    assert!(t.contains("Older apps (0.8.x)") && t.contains("0.9.0") && t.contains("--yes"), "{t}");
    assert!(!marker.exists(), "nothing changes without confirmation");
    // --yes-szel bekapcsol, a figyelmeztetés akkor is kiíródik.
    let o = srv(&dir, &["staff", "totp", "require", "on", "--yes"]);
    let t = text(&o);
    assert!(o.status.success() && t.contains("Older apps (0.8.x)") && t.contains("now required"), "{t}");
    assert!(marker.exists());
    // A kikapcsolás nem kérdez (a működés változatlan).
    let o = srv(&dir, &["staff", "totp", "require", "off"]);
    assert!(o.status.success() && !text(&o).contains("WARNING"), "{}", text(&o));
    assert!(!marker.exists());

    // Házirend: allow_guests=off.
    let pw = tmp.path().join("pw");
    std::fs::write(&pw, "Correct-Horse-Battery-Staple-91\n").unwrap();
    let pw = pw.to_str().unwrap();
    let o = srv(&dir, &["org", "init", "--password-file", pw]);
    assert!(o.status.success(), "{}", text(&o));
    let policy = dir.join("policy.json");
    let o = srv(&dir, &["org", "policy", "set", "allow_guests=off", "--password-file", pw]);
    let t = text(&o);
    assert!(t.contains("Older apps (0.8.x) can then no longer send files") && t.contains("Cancelled"), "{t}");
    assert!(!policy.exists(), "nothing is signed without confirmation");
    let o = srv(&dir, &["org", "policy", "set", "allow_guests=off", "--yes", "--password-file", pw]);
    let t = text(&o);
    assert!(o.status.success() && t.contains("Older apps (0.8.x)") && t.contains("Policy signed"), "{t}");
    let o = srv(&dir, &["org", "policy", "show"]);
    assert!(text(&o).contains("allow_guests") && text(&o).contains("off"), "{}", text(&o));
}
