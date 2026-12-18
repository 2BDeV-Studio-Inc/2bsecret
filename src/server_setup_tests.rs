//! A vezetett beállítás tesztjei: a `ScriptedPrompter` adja a válaszokat, így terminál és hálózat
//! nélkül fut. Minden hibás esetnél ellenőrizzük, hogy semmi nem maradt a lemezen.

use super::*;

fn opts(dir: &Path) -> SetupOptions {
    SetupOptions {
        dir: dir.to_path_buf(),
        dir_given: true,
        candidates: Some(vec!["192.0.2.10".into(), "host.example".into()]),
    }
}

/// Az ideiglenes építőmappák (`.<név>.setup-…`) a szülőben.
fn leftovers(parent: &Path) -> Vec<String> {
    std::fs::read_dir(parent)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".setup-"))
        .collect()
}

/// Válaszok egy teljes személyes beállításhoz (1. felajánlott cím, alapértékek, igen, nem indít).
const PERSONAL_DEFAULTS: [&str; 6] = ["1", "", "", "", "", "n"];

#[test]
fn personal_setup_creates_server_and_one_time_code() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    let mut p = ScriptedPrompter::new(PERSONAL_DEFAULTS);
    let out = run(&mut p, &opts(&dir)).unwrap();

    assert_eq!(out.dir, dir);
    assert_eq!(out.public_addr, "192.0.2.10:7443");
    assert!(out.enroll_code.starts_with(crate::proto::SERVER_CODE_PREFIX));
    assert!(!out.start_now);
    assert_eq!(p.remaining(), 0, "every answer was used");
    let s = crate::server::load_settings(&dir).unwrap();
    assert_eq!(s.public_addr, "192.0.2.10:7443");
    assert_eq!(s.listen, "0.0.0.0:7443");
    assert_eq!(crate::server::server_pins(&dir).unwrap(), out.pins);
    // A kód a szerverre mutat, és a pin is benne van.
    let code = crate::proto::ServerCode::decode(&out.enroll_code).unwrap();
    assert_eq!(code.addr, "192.0.2.10:7443");

    let text = p.output();
    assert!(text.contains(out.enroll_code.as_str()));
    assert!(text.contains("works only once") && text.contains("scrollback"), "{text}");
    assert!(text.contains("Firewall"), "{text}");
    assert!(text.contains(&format!("--dir {} run", dir.display())), "{text}");
    assert!(!text.contains("sudo") && !text.contains("systemctl"), "{text}");
    assert!(leftovers(t.path()).is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
}

#[test]
fn asks_for_the_directory_when_not_given_and_takes_typed_values() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("a").join("data");
    let o = SetupOptions { dir: PathBuf::from("ignored-default"), dir_given: false, candidates: Some(vec![]) };
    let answers = [dir.to_str().unwrap(), "host.example", "8443", "127.0.0.1", "1", "y", "y"];
    let mut p = ScriptedPrompter::new(answers);
    let out = run(&mut p, &o).unwrap();
    assert_eq!(out.dir, dir);
    assert_eq!(out.public_addr, "host.example:8443");
    assert!(out.start_now);
    let s = crate::server::load_settings(&dir).unwrap();
    assert_eq!(s.listen, "127.0.0.1:8443");
    assert!(p.output().contains("ignored-default"), "the default is offered");
    assert!(p.output().contains("No local address was found"));
}

#[test]
fn ipv6_host_and_listen_address_are_bracketed() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    let mut p = ScriptedPrompter::new(["fd00::5", "", "::", "", "", ""]);
    let out = run(&mut p, &opts(&dir)).unwrap();
    assert_eq!(out.public_addr, "[fd00::5]:7443");
    assert_eq!(crate::server::load_settings(&dir).unwrap().listen, "[::]:7443");
}

#[test]
fn invalid_answers_are_asked_again() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    let mut p = ScriptedPrompter::new(["7", "host:7443", "2", "70000", "abc", "9443", "nope", "", "3", "", "x", "", "n"]);
    let out = run(&mut p, &opts(&dir)).unwrap();
    assert_eq!(out.public_addr, "host.example:9443");
    let text = p.output();
    assert!(text.contains("Choose 1-2"), "{text}");
    assert!(text.contains("without a port"), "{text}");
    assert!(text.contains("1 to 65535"), "{text}");
    assert!(text.contains("Answer 1 or 2"), "{text}");
    assert!(text.contains("Please answer y or n"), "{text}");
}

#[test]
fn three_bad_answers_stop_and_write_nothing() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    let mut p = ScriptedPrompter::new(["bad host!", "0.0.0.0", ""]);
    let e = format!("{:#}", run(&mut p, &opts(&dir)).err().unwrap());
    assert!(e.contains("No valid answer") && e.contains("nothing was written"), "{e}");
    assert!(!dir.exists());
    assert!(leftovers(t.path()).is_empty());
    assert!(p.output().contains("listen address"), "0.0.0.0 is refused as a public host");
}

#[test]
fn running_out_of_answers_stops_and_writes_nothing() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    for n in 0..PERSONAL_DEFAULTS.len() - 1 {
        let mut p = ScriptedPrompter::new(PERSONAL_DEFAULTS[..n].iter().copied());
        let e = format!("{:#}", run(&mut p, &opts(&dir)).err().unwrap());
        assert!(e.contains("No more scripted answers"), "{n}: {e}");
        // A „nem indít” válasz előtt (n = 5) a szerver már elkészült; korábban semmi nem íródhat.
        assert!(!dir.exists(), "{n}");
        assert!(leftovers(t.path()).is_empty(), "{n}");
    }
}

#[test]
fn cancel_at_the_summary_writes_nothing() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    let mut p = ScriptedPrompter::new(["1", "", "", "", "n"]);
    let e = format!("{:#}", run(&mut p, &opts(&dir)).err().unwrap());
    assert!(e.contains("Cancelled"), "{e}");
    assert!(!dir.exists());
    assert!(leftovers(t.path()).is_empty());
}

#[test]
fn initialised_directory_is_refused_before_any_question() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    run(&mut ScriptedPrompter::new(PERSONAL_DEFAULTS), &opts(&dir)).unwrap();
    let before = std::fs::read(dir.join("config.json")).unwrap();
    let names = |d: &Path| {
        let mut v: Vec<_> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name()).collect();
        v.sort();
        v
    };
    let listing = names(&dir);

    let mut p = ScriptedPrompter::new(Vec::<String>::new());
    let e = format!("{:#}", run(&mut p, &opts(&dir)).err().unwrap());
    assert!(e.contains("already contains a server (config.json)") && e.contains("Nothing was changed"), "{e}");
    assert!(!p.output().contains('?') && !p.output().contains("Public host"), "no question was asked");
    assert_eq!(std::fs::read(dir.join("config.json")).unwrap(), before);
    assert_eq!(names(&dir), listing);
    assert!(leftovers(t.path()).is_empty());
}

#[test]
fn non_empty_directory_and_file_are_refused() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("notes.txt"), b"keep me").unwrap();
    let e = format!("{:#}", run(&mut ScriptedPrompter::new(PERSONAL_DEFAULTS), &opts(&dir)).err().unwrap());
    assert!(e.contains("is not empty (found: notes.txt)"), "{e}");
    assert_eq!(std::fs::read(dir.join("notes.txt")).unwrap(), b"keep me");
    assert!(!dir.join("config.json").exists());

    let file = t.path().join("plain-file");
    std::fs::write(&file, b"x").unwrap();
    let e = format!("{:#}", run(&mut ScriptedPrompter::new(PERSONAL_DEFAULTS), &opts(&file)).err().unwrap());
    assert!(e.contains("not a directory"), "{e}");
    assert_eq!(std::fs::read(&file).unwrap(), b"x");
}

#[cfg(unix)]
#[test]
fn symlinked_directory_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let real = t.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = t.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let e = format!("{:#}", run(&mut ScriptedPrompter::new(PERSONAL_DEFAULTS), &opts(&link)).err().unwrap());
    assert!(e.contains("symbolic link"), "{e}");
    assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0);
}

#[test]
fn empty_existing_directory_is_filled() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    std::fs::create_dir(&dir).unwrap();
    run(&mut ScriptedPrompter::new(PERSONAL_DEFAULTS), &opts(&dir)).unwrap();
    assert!(dir.join("config.json").is_file());
    assert!(leftovers(t.path()).is_empty());
}

/// Tesztben előállított tanúsítvány és kulcs (nem titok, csak ennek a tesztnek a mappájában él).
fn write_test_cert(dir: &Path, stem: &str) -> (PathBuf, PathBuf) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = dir.join(format!("{stem}-cert.pem"));
    let key = dir.join(format!("{stem}-key.pem"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    (cert, key)
}

#[test]
fn own_certificate_is_used_with_an_absolute_path() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    let (cert, key) = write_test_cert(t.path(), "own");
    let missing = t.path().join("missing.pem");
    let answers = [
        "1",
        "",
        "",
        "2",
        missing.to_str().unwrap(),
        cert.to_str().unwrap(),
        key.to_str().unwrap(),
        "",
        "",
    ];
    let mut p = ScriptedPrompter::new(answers);
    let out = run(&mut p, &opts(&dir)).unwrap();
    let s = crate::server::load_settings(&dir).unwrap();
    assert_eq!(PathBuf::from(&s.cert_path), cert);
    assert_eq!(PathBuf::from(&s.key_path), key);
    assert!(p.output().contains("is not a file"));
    assert_eq!(out.pins.len(), 1);
}

#[test]
fn unusable_certificate_key_leaves_nothing_behind() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    let (cert, _) = write_test_cert(t.path(), "a");
    let key = t.path().join("not-a-key.txt");
    std::fs::write(&key, b"this is not a PEM key").unwrap();
    let answers = ["1", "", "", "2", cert.to_str().unwrap(), key.to_str().unwrap(), ""];
    let e = format!("{:#}", run(&mut ScriptedPrompter::new(answers), &opts(&dir)).err().unwrap());
    assert!(e.contains("nothing was left behind"), "{e}");
    assert!(!dir.exists());
    assert!(leftovers(t.path()).is_empty());
}

#[test]
fn firewall_advice_never_assumes_sudo_systemd_or_ufw() {
    let none = |_: &str| false;
    let ufw = |n: &str| n == "ufw";
    let termux = firewall_advice(7443, true, &ufw).join("\n");
    assert!(termux.contains("Android") && !termux.contains("ufw"), "{termux}");
    if !cfg!(windows) {
        let v = firewall_advice(7443, false, &ufw).join("\n");
        assert!(v.contains("ufw allow 7443/tcp") && v.contains("nothing was run"), "{v}");
        let v = firewall_advice(9000, false, &none).join("\n");
        assert!(v.contains("no firewall tool was found") && v.contains("9000"), "{v}");
        assert!(!v.contains("ufw"), "{v}");
    }
    let all = |_: &str| true;
    for v in [firewall_advice(7443, false, &all), firewall_advice(7443, false, &none)] {
        let v = v.join("\n");
        assert!(!v.contains("sudo") && !v.contains("systemctl"), "{v}");
    }
}

#[test]
fn local_addresses_are_usable_public_hosts() {
    for a in local_addresses() {
        assert!(parse_host(&a, &[]).is_ok(), "{a}");
        assert!(!is_local_only(&a), "{a}");
    }
}

/// Kérdező, amely egy adott kérdésnél (a válasz előtt) lefuttat egy műveletet: így a cél a kérdések
/// alatt, az első ellenőrzés UTÁN változik meg (mint amikor közben más is ír a lemezre).
struct Meddling {
    inner: ScriptedPrompter,
    at: &'static str,
    action: Option<Box<dyn FnOnce()>>,
}

impl Prompter for Meddling {
    fn say(&mut self, text: &str) {
        self.inner.say(text)
    }
    fn ask(&mut self, question: &str) -> Result<String> {
        if question.contains(self.at) {
            if let Some(f) = self.action.take() {
                f();
            }
        }
        self.inner.ask(question)
    }
    fn ask_secret(&mut self, question: &str) -> Result<Zeroizing<String>> {
        self.inner.ask_secret(question)
    }
}

fn meddling(at: &'static str, action: impl FnOnce() + 'static) -> Meddling {
    Meddling { inner: ScriptedPrompter::new(PERSONAL_DEFAULTS), at, action: Some(Box::new(action)) }
}

#[test]
fn target_filled_during_the_questions_is_kept_and_refused() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    std::fs::create_dir(&dir).unwrap();
    let d = dir.clone();
    let mut p = meddling("Create the server now?", move || std::fs::write(d.join("late.txt"), b"mine").unwrap());
    let e = format!("{:#}", run(&mut p, &opts(&dir)).err().unwrap());
    assert!(e.contains("is not empty (found: late.txt)") && e.contains("nothing was left behind"), "{e}");
    assert_eq!(std::fs::read(dir.join("late.txt")).unwrap(), b"mine");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    assert!(leftovers(t.path()).is_empty());
}

#[cfg(unix)]
#[test]
fn target_replaced_by_a_symlink_during_the_questions_is_not_followed() {
    for real_has_file in [false, true] {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("srv");
        std::fs::create_dir(&dir).unwrap();
        let real = t.path().join("real");
        std::fs::create_dir(&real).unwrap();
        if real_has_file {
            std::fs::write(real.join("keep.txt"), b"keep").unwrap();
        }
        let (d, r) = (dir.clone(), real.clone());
        let mut p = meddling("Create the server now?", move || {
            std::fs::remove_dir(&d).unwrap();
            std::os::unix::fs::symlink(&r, &d).unwrap();
        });
        let e = format!("{:#}", run(&mut p, &opts(&dir)).err().unwrap());
        assert!(e.contains("symbolic link") && e.contains("nothing was left behind"), "{e}");
        assert!(std::fs::symlink_metadata(&dir).unwrap().file_type().is_symlink(), "the link stays");
        let inside: Vec<_> = std::fs::read_dir(&real).unwrap().map(|e| e.unwrap().file_name()).collect();
        if real_has_file {
            assert_eq!(inside, vec![std::ffi::OsString::from("keep.txt")]);
            assert_eq!(std::fs::read(real.join("keep.txt")).unwrap(), b"keep");
        } else {
            assert!(inside.is_empty(), "{inside:?}");
        }
        assert!(leftovers(t.path()).is_empty());
    }
}

#[cfg(unix)]
#[test]
fn dangling_symlink_target_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let link = t.path().join("srv");
    let gone = t.path().join("does-not-exist");
    std::os::unix::fs::symlink(&gone, &link).unwrap();
    let e = format!("{:#}", run(&mut ScriptedPrompter::new(PERSONAL_DEFAULTS), &opts(&link)).err().unwrap());
    assert!(e.contains("symbolic link"), "{e}");
    assert!(!gone.exists(), "nothing is created through the link");
    assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert!(leftovers(t.path()).is_empty());
}

/// A hibaág csak a saját ideiglenes mappáját törli: a benne lévő symlinket nem követi, a link célja
/// (mappa és fájl) megmarad.
#[cfg(unix)]
#[test]
fn discard_removes_only_the_temp_dir_and_does_not_follow_links_inside() {
    let t = tempfile::tempdir().unwrap();
    let outside = t.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("keep.txt"), b"keep").unwrap();
    let tmp = t.path().join(".srv.setup-0000000000000001");
    std::fs::create_dir_all(tmp.join("mailboxes")).unwrap();
    std::fs::write(tmp.join("config.json"), b"{}").unwrap();
    std::os::unix::fs::symlink(&outside, tmp.join("dir-link")).unwrap();
    std::os::unix::fs::symlink(outside.join("keep.txt"), tmp.join("mailboxes").join("file-link")).unwrap();

    let e = format!("{:#}", discard(&tmp, anyhow!("boom")));
    assert!(e.contains("nothing was left behind") && e.contains("boom"), "{e}");
    assert!(std::fs::symlink_metadata(&tmp).is_err(), "the temp dir is gone");
    assert_eq!(std::fs::read(outside.join("keep.txt")).unwrap(), b"keep");
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
}
