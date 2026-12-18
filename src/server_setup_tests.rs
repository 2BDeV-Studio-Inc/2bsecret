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

/// Válaszok egy teljes személyes beállításhoz (1. felajánlott cím, alapértékek: port, figyelő cím,
/// tanúsítvány, mód; igen, nem indít).
const PERSONAL_DEFAULTS: [&str; 7] = ["1", "", "", "", "", "", "n"];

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
    assert!(text.contains("privately AND unaltered") && text.contains("attacker's server"), "{text}");
    assert!(!text.contains("org approve"), "personal mode has no approval step: {text}");
    assert!(text.contains("Firewall"), "{text}");
    // A várt szót ugyanaz a függvény idézi, mint a kiírást: Windowson a temp útvonal (pl. 8.3-as
    // `RUNNER~1`) kettős idézőjelbe kerül, unixon a tempdir útvonala általában idézetlen.
    assert!(text.contains(&format!("--dir {} run", shell_word(&out.dir.to_string_lossy()))), "{text}");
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
    let answers = [dir.to_str().unwrap(), "host.example", "8443", "127.0.0.1", "1", "1", "y", "y"];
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
    let mut p = ScriptedPrompter::new(["fd00::5", "", "::", "", "", "", ""]);
    let out = run(&mut p, &opts(&dir)).unwrap();
    assert_eq!(out.public_addr, "[fd00::5]:7443");
    assert_eq!(crate::server::load_settings(&dir).unwrap().listen, "[::]:7443");
}

#[test]
fn invalid_answers_are_asked_again() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    let mut p = ScriptedPrompter::new(["7", "host:7443", "2", "70000", "abc", "9443", "nope", "", "3", "", "9", "", "x", "", "n"]);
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
        // A „nem indít” válasz előtt (n = 6) a szerver már elkészült; korábban semmi nem íródhat.
        assert!(!dir.exists(), "{n}");
        assert!(leftovers(t.path()).is_empty(), "{n}");
    }
}

#[test]
fn cancel_at_the_summary_writes_nothing() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    let mut p = ScriptedPrompter::new(["1", "", "", "", "", "n"]);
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
    let answers = ["1", "", "", "2", cert.to_str().unwrap(), key.to_str().unwrap(), "", ""];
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
    meddling_with(PERSONAL_DEFAULTS.iter().map(|s| s.to_string()).collect(), at, action)
}

fn meddling_with(answers: Vec<String>, at: &'static str, action: impl FnOnce() + 'static) -> Meddling {
    Meddling { inner: ScriptedPrompter::new(answers), at, action: Some(Box::new(action)) }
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

// ───────────────────────── B: cégmód ─────────────────────────

/// Erős teszt-jelszó (csak itt él; a tesztek ellenőrzik, hogy sehol nem jelenik meg).
const ORG_PW: &str = "violet-Harbor-lantern-57-mosaic-Quill";

/// Teljes cégmódú beállítás: 1. cím, alapértékek, cégmód, admin neve, jelszó kétszer, igen, nem indít.
fn business_answers(name: &str) -> Vec<String> {
    ["1", "", "", "", "2", name, ORG_PW, ORG_PW, "", "n"].iter().map(|s| s.to_string()).collect()
}

/// A mappa összes fájlja (rekurzívan) bájtként, a jelszó kereséséhez.
fn all_file_bytes(d: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(d).unwrap() {
        let path = e.unwrap().path();
        if path.is_dir() {
            out.extend(all_file_bytes(&path));
        } else {
            out.push((path.clone(), std::fs::read(&path).unwrap()));
        }
    }
    out
}

fn assert_no_password(text: &str) {
    assert!(!text.contains(ORG_PW), "the password leaked into: {text}");
    // Részletek sem (pl. levágva vagy idézve).
    assert!(!text.contains("lantern-57"), "part of the password leaked into: {text}");
}

#[test]
fn business_setup_creates_org_key_admin_and_v2_code() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("company srv");
    let mut p = ScriptedPrompter::new(business_answers("Anna Admin"));
    let out = run(&mut p, &opts(&dir)).unwrap();
    assert_eq!(p.remaining(), 0, "every answer was used");

    // Cégkulcs: a megadott jelszóval nyílik, az ujjlenyomat a kódban is benne van.
    let fp = out.org_fp.clone().expect("business mode has an org fingerprint");
    assert_eq!(crate::server::org::org_fingerprint(&dir).unwrap().as_deref(), Some(fp.as_str()));
    crate::server::org::check_password(&dir, ORG_PW.as_bytes()).unwrap();
    assert!(crate::server::org::check_password(&dir, b"not-the-password-at-all-XY").is_err());
    let code = crate::proto::ServerCode::decode(&out.enroll_code).unwrap();
    assert_eq!(code.v, 2);
    assert_eq!(code.org_fp.as_deref(), Some(fp.as_str()));
    assert_eq!(code.pins, out.pins);

    // Az első admin: név, admin szerep, függő kód.
    assert_eq!(out.admin_name.as_deref(), Some("Anna Admin"));
    let staff = crate::server::staff::list_staff(&dir).unwrap();
    assert_eq!(staff.len(), 1);
    assert_eq!(staff[0].name, "Anna Admin");
    assert!(staff[0].admin && !staff[0].disabled);
    assert!(staff[0].pending_until.is_some());

    let text = p.output();
    assert!(text.contains(&crate::format_fingerprint(&fp)), "{text}");
    assert!(text.contains(out.enroll_code.as_str()));
    assert!(text.contains("works only once") && text.contains("scrollback"), "{text}");
    assert!(text.contains("org devices"), "{text}");
    assert!(text.contains("privately AND unaltered") && text.contains("fingerprint check before `org approve`"), "{text}");
    // Szóköz van a névben és a mappában: unixon '…', Windowson "…" (shell_word).
    let (q_name, q_dir) = (shell_word("Anna Admin"), shell_word(&out.dir.to_string_lossy()));
    assert!(q_dir.starts_with(if cfg!(windows) { '"' } else { '\'' }), "{q_dir}");
    assert!(text.contains(&format!("org approve {q_name} --fingerprint FINGERPRINT")), "{text}");
    assert!(text.contains(&format!("--dir {q_dir} run")), "{text}");
    assert!(text.contains("admin password   set (not shown)"), "{text}");
    // Az emlékeztető a végén, a kód és a következő lépések után.
    let reminder = text.find("back up the organisation key and its password OFFLINE").expect("reminder");
    assert!(reminder > text.find("org approve").unwrap(), "{text}");
    assert!(text[reminder..].contains("org.key.json") && text[reminder..].contains("NO recovery"), "{text}");
    assert!(dir.join("org.key.json").is_file());

    // A jelszó sehol: kimenet, kérdések, fájlok.
    assert_no_password(&text);
    for (path, bytes) in all_file_bytes(&dir) {
        let hay = String::from_utf8_lossy(&bytes);
        assert!(!hay.contains(ORG_PW) && !hay.contains("lantern-57"), "password in {}", path.display());
    }
    assert!(leftovers(t.path()).is_empty());
}

#[test]
fn weak_admin_password_is_refused_and_nothing_is_written() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    // Rövid; 16+ karakter, de ismétlődő; 16+ karakter, de kevés különböző karakter.
    let weak = ["Kx9-mPq2-Lr7#zW", "abcXYZ12abcXYZ12abcXYZ12", "zzzzzzzzzzzzzzzzzzzzzzz9"];
    let mut answers: Vec<&str> = vec!["1", "", "", "", "2", "Anna"];
    answers.extend(weak);
    let mut p = ScriptedPrompter::new(answers);
    let e = format!("{:#}", run(&mut p, &opts(&dir)).err().unwrap());
    assert!(e.contains("No acceptable organisation password") && e.contains("nothing was written"), "{e}");
    assert!(!dir.exists(), "the data directory is not created");
    assert!(leftovers(t.path()).is_empty());
    let text = p.output();
    assert!(text.contains("at least 16 characters"), "{text}");
    assert!(!text.contains("Repeat the password"), "a weak password is not asked again: {text}");
    for w in weak {
        assert!(!text.contains(w) && !e.contains(w), "{w}");
    }
}

#[test]
fn password_confirmation_must_match() {
    // Egy elírás után újra kéri mindkettőt, és utána sikerül.
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    let typo = "violet-Harbor-lantern-57-mosaic-Quil";
    let answers = ["1", "", "", "", "2", "Anna", ORG_PW, typo, ORG_PW, ORG_PW, "", "n"];
    let mut p = ScriptedPrompter::new(answers);
    run(&mut p, &opts(&dir)).unwrap();
    assert!(p.output().contains("do not match"));
    crate::server::org::check_password(&dir, ORG_PW.as_bytes()).unwrap();
    assert_no_password(&p.output());
    assert!(!p.output().contains(typo));

    // Háromszor nem egyezik: megáll, semmi nem íródik.
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    let answers = ["1", "", "", "", "2", "Anna", ORG_PW, typo, ORG_PW, typo, ORG_PW, typo];
    let mut p = ScriptedPrompter::new(answers);
    let e = format!("{:#}", run(&mut p, &opts(&dir)).err().unwrap());
    assert!(e.contains("No acceptable organisation password"), "{e}");
    assert_no_password(&e);
    assert!(!dir.exists());
    assert!(leftovers(t.path()).is_empty());
}

#[test]
fn invalid_admin_names_are_refused() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    let long = "x".repeat(65);
    // Üres, túl hosszú, láthatatlan irányváltó: háromszor rossz = megáll, jelszót nem kér.
    let answers = ["1", "", "", "", "2", "   ", long.as_str(), "Eve\u{202E}nimda"];
    let mut p = ScriptedPrompter::new(answers);
    let e = format!("{:#}", run(&mut p, &opts(&dir)).err().unwrap());
    assert!(e.contains("No valid answer") && e.contains("nothing was written"), "{e}");
    let text = p.output();
    assert!(text.contains("empty name") && text.contains("too long") && text.contains("invisible"), "{text}");
    assert!(!text.contains("Organisation (admin) password"), "{text}");
    assert!(!dir.exists());

    // Egy rossz név után a jó elfogadott (a szélek levágva).
    let mut answers = business_answers("  Bob Builder ");
    answers.insert(5, "Tab\there".into());
    let mut p = ScriptedPrompter::new(answers);
    let out = run(&mut p, &opts(&dir)).unwrap();
    assert_eq!(out.admin_name.as_deref(), Some("Bob Builder"));
    assert!(p.output().contains("control character"));
}

#[test]
fn cancel_after_the_password_writes_nothing() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    let mut answers = business_answers("Anna");
    answers[8] = "n".into(); // „Create the server now?” → nem
    answers.truncate(9);
    let mut p = ScriptedPrompter::new(answers);
    let e = format!("{:#}", run(&mut p, &opts(&dir)).err().unwrap());
    assert!(e.contains("Cancelled") && e.contains("nothing was written"), "{e}");
    assert!(!dir.exists());
    assert!(leftovers(t.path()).is_empty());
    let text = p.output();
    assert!(text.contains("first admin      Anna") && text.contains("set (not shown)"), "{text}");
    assert_no_password(&text);
    assert_no_password(&e);
}

#[test]
fn business_running_out_of_answers_writes_nothing() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    let all = business_answers("Anna");
    // Az utolsó („nem indít”) válasz előtt a szerver már elkészült; korábban semmi nem íródhat.
    for n in 0..all.len() - 1 {
        let mut p = ScriptedPrompter::new(all[..n].iter().cloned());
        let e = format!("{:#}", run(&mut p, &opts(&dir)).err().unwrap());
        assert!(e.contains("No more scripted answers"), "{n}: {e}");
        assert_no_password(&e);
        assert_no_password(&p.output());
        assert!(!dir.exists(), "{n}");
        assert!(leftovers(t.path()).is_empty(), "{n}");
    }
}

#[test]
fn business_failure_after_the_org_key_removes_only_the_temp_dir() {
    // A cél a kérdések alatt megtelik: a cégkulcs már elkészül az ideiglenes mappában, utána az
    // újraellenőrzés megállítja. Az ideiglenes mappa az org.key.json-nal együtt eltűnik, a célmappa
    // tartalma érintetlen, a jelszó nincs a hibában.
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("srv");
    std::fs::create_dir(&dir).unwrap();
    let d = dir.clone();
    let mut p = meddling_with(business_answers("Anna"), "Create the server now?", move || {
        std::fs::write(d.join("late.txt"), b"mine").unwrap()
    });
    let e = format!("{:#}", run(&mut p, &opts(&dir)).err().unwrap());
    assert!(e.contains("is not empty (found: late.txt)") && e.contains("nothing was left behind"), "{e}");
    assert_no_password(&e);
    assert_no_password(&p.inner.output());
    assert_eq!(std::fs::read(dir.join("late.txt")).unwrap(), b"mine");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    assert!(leftovers(t.path()).is_empty());
}

#[test]
fn shell_words_are_quoted_for_the_printed_commands() {
    assert_eq!(shell_word("/srv/data"), "/srv/data");
    if !cfg!(windows) {
        assert_eq!(shell_word("Anna Admin"), "'Anna Admin'");
        assert_eq!(shell_word("O'Brien $HOME"), "'O'\\''Brien $HOME'");
        assert_eq!(shell_word(""), "''");
    } else {
        // cmd és PowerShell: kettős idézőjel; a 8.3-as rövid név (`~`) és a szóköz miatt idéz.
        assert_eq!(shell_word("Anna Admin"), "\"Anna Admin\"");
        assert_eq!(shell_word(r"C:\Users\RUNNER~1\Temp\srv"), r#""C:\Users\RUNNER~1\Temp\srv""#);
        assert_eq!(shell_word(r"C:\srv\data"), r"C:\srv\data");
        assert_eq!(shell_word(""), "\"\"");
    }
}
