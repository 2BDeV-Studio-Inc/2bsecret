// 3f-2b: a távoli panel (`twobsecret-admin --server`) CSV-importja végponttól végpontig, valódi szerverrel.
// Kódkérés az indításkor, a lejárt ablaknál és az elhasznált kódnál („várd meg a következőt”); előrehaladás;
// a kódok csak a 0600-s fájlban, a felületen soha; megszakadás név szerint, folytatás ugyanazzal a
// request_id-vel, a maradék a kifejezett jelölőnégyzettel; rossz kód = a 3d-3 viselkedése (új munkamenet).
//
// A `mailbox::phase2_tests::admin3d::import` modul része (`include!`, csak `gui`), az ottani segédekkel.

use crate::remote_admin_ui::{Phase, RemoteAdminApp};
use crate::server::staff::csv_import::PANEL_SKIP_LABEL;

/// A panel egy képkockája, a kirajzolt szövegekkel.
fn panel_text(app: &mut RemoteAdminApp) -> String {
    crate::import_ui::tests::drawn(|ctx| app.show(ctx))
}

/// A futás végéig: minden kódkérésre a `answer` ad kódot (a kérés okával); minden képkockán ellenőrzi, hogy
/// kód nem jelenik meg. Vissza: a kérések okai és a kódkéréskor kirajzolt szövegek.
fn drive(
    app: &mut RemoteAdminApp,
    answer: &mut dyn FnMut(ImportCodeReason) -> Option<String>,
) -> (Vec<ImportCodeReason>, Vec<String>) {
    let (mut asked, mut texts) = (Vec::new(), Vec::new());
    let t0 = std::time::Instant::now();
    loop {
        let t = panel_text(app);
        assert!(!t.contains(SERVER_CODE_PREFIX), "an enrolment code on screen: {t}");
        if let Some(why) = app.import.asking {
            asked.push(why);
            texts.push(t);
            match answer(why) {
                Some(c) => {
                    *app.import.code = c;
                    app.import.send_code();
                }
                None => app.import.stop_at_code(),
            }
        }
        if !app.import.running() {
            let t = panel_text(app);
            assert!(!t.contains(SERVER_CODE_PREFIX), "{t}");
            return (asked, texts);
        }
        assert!(t0.elapsed() < std::time::Duration::from_secs(60), "the import did not finish");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn prepare(app: &mut RemoteAdminApp, csv: &Path, out: &Path, skip: bool) {
    app.import.csv_path = csv.display().to_string();
    app.import.skip_existing = skip;
    app.import_preview();
    app.import.out_path = out.display().to_string();
    app.import.check_out();
}

#[test]
fn remote_panel_imports_with_code_prompts_progress_resume_and_the_rest() {
    let e = import_env();
    let data = e.data.clone();
    let mut app = RemoteAdminApp::build(e.remote(), true);
    assert_eq!(app.phase, Phase::Ready, "{:?}", app.status);
    let dir = tempfile::tempdir().unwrap();
    let csv = dir.path().join("dolgozok.csv");
    let list = names("Panel", 120);
    fs::write(&csv, csv_of(&list)).unwrap();

    // ── előnézet a szerver listájával: hibás fájlnál nincs gomb ──
    let bad = dir.path().join("rossz.csv");
    fs::write(&bad, "name\nKISS ANNA\nValaki\n".as_bytes()).unwrap();
    prepare(&mut app, &bad, &dir.path().join("k0.csv"), false);
    let t = panel_text(&mut app);
    assert!(t.contains("1 problem(s)") && t.contains("line 2:") && t.contains("already exists"), "{t}");
    assert!(!t.contains("Import…") && !app.import.can_start(), "{t}");

    // ── a teljes út: indító kód, a 2. köteg előtt lejár az ablak, az indító kód már elhasznált ──
    let out = dir.path().join("kodok.csv");
    prepare(&mut app, &csv, &out, false);
    let t = panel_text(&mut app);
    assert!(t.contains("120 employee(s) to add; 120 get a code now"), "{t}");
    assert!(app.import.can_start());
    let st = e.st().clone();
    *app.ra.hooks.before_batch.lock().unwrap() = Some(Box::new(move |i| if i == 1 { st.import_expire_windows() }));
    app.import.confirming = true;
    app.import_start();
    let start_code = std::cell::RefCell::new(String::new());
    let (asked, texts) = drive(&mut app, &mut |why| {
        Some(match why {
            ImportCodeReason::WindowExpired => start_code.borrow().clone(), // szándékosan az elhasznált
            _ => {
                let c = e.code();
                *start_code.borrow_mut() = c.clone();
                c
            }
        })
    });
    *app.ra.hooks.before_batch.lock().unwrap() = None;
    assert_eq!(asked, vec![ImportCodeReason::Start, ImportCodeReason::WindowExpired, ImportCodeReason::CodeUsed]);
    assert!(texts[0].contains("to start the import"), "{}", texts[0]);
    assert!(texts[1].contains("window of this import closed"), "{}", texts[1]);
    assert!(texts[2].contains("Wait for the next code") && texts[2].contains("Batch 1 of 3: 50 of 120"), "{}", texts[2]);
    let (ok, text) = app.import.result.clone().unwrap();
    assert!(ok, "{text}");
    assert!(text.contains("120 employee(s) added, 120 with a code") && text.contains(&out.display().to_string()), "{text}");
    assert_eq!(app.import.progress.map(|p| (p.batch, p.batches, p.rows_done)), Some((3, 3, 120)));
    assert_eq!(fs::read_to_string(&out).unwrap().matches(SERVER_CODE_PREFIX).count(), 120);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(app.staff.iter().any(|s| s.name == "Panel 119"), "the list was refreshed");
    assert_eq!(app.phase, Phase::Ready);

    // ── megszakadás: a 2. köteg kódjait nem lehet kiírni → név szerint, „Resume” ugyanazzal a kéréssel ──
    let csv2 = dir.path().join("masodik.csv");
    let list2 = names("Második", 120);
    fs::write(&csv2, csv_of(&list2)).unwrap();
    let out2 = dir.path().join("kodok2.csv");
    prepare(&mut app, &csv2, &out2, false);
    *app.ra.hooks.fail_codes_write_at.lock().unwrap() = Some(1);
    app.import_start();
    drive(&mut app, &mut |_| Some(e.code()));
    *app.ra.hooks.fail_codes_write_at.lock().unwrap() = None;
    let (ok, text) = app.import.result.clone().unwrap();
    assert!(!ok && text.contains("Resume the import within 10 minutes") && text.contains("line 52"), "{text}");
    assert!(app.import.unfinished && app.import.resend_until.is_some());
    let t = panel_text(&mut app);
    assert!(t.contains("did not finish") && t.contains("with the same request") && t.contains("Resume"), "{t}");
    let before = staff::list_staff(&data).unwrap().len();
    app.import_resume();
    drive(&mut app, &mut |_| panic!("resume never asks for a code"));
    let (ok, text) = app.import.result.clone().unwrap();
    assert!(ok, "{text}");
    assert!(text.contains("Codes fetched again with the same request") && text.contains("Második 050") && text.contains("Második 099"), "{text}");
    assert!(text.contains("did not finish") && text.contains(PANEL_SKIP_LABEL), "{text}");
    assert_eq!(staff::list_staff(&data).unwrap().len(), before, "nobody was added twice");
    assert!(!app.import.unfinished && out2.exists() && !import_journal_path(&out2).exists());
    assert_eq!(fs::read_to_string(&out2).unwrap().matches(SERVER_CODE_PREFIX).count(), 100);

    // ── a maradék: kifejezett jelölőnégyzet, a kihagyottak kiírva, új kódfájl ──
    let out3 = dir.path().join("kodok3.csv");
    prepare(&mut app, &csv2, &out3, true);
    let t = panel_text(&mut app);
    assert!(t.contains("20 employee(s) to add") && t.contains("Skipped (already exist, 100):"), "{t}");
    assert!(t.contains("line 2: Második 000 (waiting for enrolment)"), "{t}");
    app.import_start();
    drive(&mut app, &mut |_| Some(e.code()));
    let (ok, text) = app.import.result.clone().unwrap();
    assert!(ok && text.contains("20 employee(s) added") && text.contains("Skipped (already exist, 100)"), "{text}");

    // ── rossz kód az induláskor: a 3d-3 viselkedése (a munkamenet véget ér, új kód kell), senki nem jön létre ──
    let csv4 = dir.path().join("harmadik.csv");
    fs::write(&csv4, csv_of(&names("Harmadik", 3))).unwrap();
    prepare(&mut app, &csv4, &dir.path().join("kodok4.csv"), false);
    let n = staff::list_staff(&data).unwrap().len();
    app.import_start();
    drive(&mut app, &mut |_| Some(wrong_code(&e.sa)));
    let (ok, text) = app.import.result.clone().unwrap();
    assert!(!ok && text.contains("No employee was added"), "{text}");
    assert_eq!(app.phase, Phase::NeedCode, "{:?}", app.status);
    assert_eq!(staff::list_staff(&data).unwrap().len(), n);
    assert!(!dir.path().join("kodok4.csv").exists() && !imp::partial_path(&dir.path().join("kodok4.csv")).exists());
}

/// Új panel, régebbi szerver (nincs `staff-import-v1`): az előnézet érthető hibát ad, semmi nem megy el.
#[test]
fn remote_panel_import_on_an_older_server_explains_and_sends_nothing() {
    let e = import_env();
    let mut app = RemoteAdminApp::build(e.remote(), true);
    assert_eq!(app.phase, Phase::Ready);
    e.st().emulate_without_caps(&[CAP_STAFF_IMPORT]);
    let dir = tempfile::tempdir().unwrap();
    let csv = dir.path().join("d.csv");
    fs::write(&csv, csv_of(&names("Régi", 2))).unwrap();
    prepare(&mut app, &csv, &dir.path().join("k.csv"), false);
    assert!(app.import.preview.is_none() && !app.import.can_start());
    let t = panel_text(&mut app);
    assert!(t.contains("older version") && t.contains("staff import"), "{t}");
    assert!(!sadmin::admin_counters(&e.data).ops.contains_key("staff_import"));
    assert_eq!(app.phase, Phase::Ready, "not a gate error: the panel stays usable");
    e.st().emulate_without_caps(&[]);
}

/// A 10 perces ablak után a „Resume” név szerint mondja meg, kinek kell új kód; utána a panel felkínálja a
/// maradék importját a kihagyás jelölőnégyzetével (alapból kikapcsolva), és a kihagyottakat név szerint kiírja.
#[test]
fn remote_panel_resume_after_ten_minutes_offers_the_rest_with_skip_existing() {
    let e = import_env();
    let data = e.data.clone();
    let mut app = RemoteAdminApp::build(e.remote(), true);
    assert_eq!(app.phase, Phase::Ready);
    let dir = tempfile::tempdir().unwrap();
    let csv = dir.path().join("dolgozok.csv");
    fs::write(&csv, csv_of(&names("Késő", 120))).unwrap();
    let out = dir.path().join("kodok.csv");
    prepare(&mut app, &csv, &out, false);
    *app.ra.hooks.fail_codes_write_at.lock().unwrap() = Some(1);
    app.import_start();
    drive(&mut app, &mut |_| Some(e.code()));
    *app.ra.hooks.fail_codes_write_at.lock().unwrap() = None;
    assert!(app.import.unfinished);

    // 11 perc telt el: a napló `pending` sora régi, a szerver elfelejtette a választ
    let jp = import_journal_path(&out);
    let aged: String = fs::read_to_string(&jp)
        .unwrap()
        .lines()
        .map(|l| {
            let mut v: serde_json::Value = serde_json::from_str(l).unwrap();
            if let Some(p) = v.get_mut("pending") {
                p["sent_unix"] = (now_secs() - 660).into();
            }
            format!("{v}\n")
        })
        .collect();
    fs::write(&jp, aged).unwrap();
    e.st().admin_purge_after(sadmin::IDEMPOTENCY_SECS + 1);
    app.import.check_out();
    let t = panel_text(&mut app);
    assert!(t.contains("no longer keeps the answer") && t.contains("Resume"), "{t}");

    app.import_resume();
    drive(&mut app, &mut |_| panic!("resume never asks for a code"));
    let (ok, text) = app.import.result.clone().unwrap();
    assert!(ok, "{text}");
    assert!(text.contains("their codes were lost") && text.contains("Késő 050") && text.contains("Késő 099"), "{text}");
    assert!(!text.contains("Codes fetched again"), "{text}");
    // a felkínált folytatás: a jelölőnégyzet NINCS bejelölve
    assert!(app.import.offer_rest && !app.import.skip_existing);
    let t = panel_text(&mut app);
    assert!(t.contains("Part of the file was not imported") && t.contains("off by default") && t.contains(PANEL_SKIP_LABEL), "{t}");

    // kapcsoló nélkül a meglévők hibák; bejelölve a kihagyottak név szerint, a maradék felvehető
    let out2 = dir.path().join("kodok2.csv");
    prepare(&mut app, &csv, &out2, false);
    assert!(!app.import.can_start());
    let t = panel_text(&mut app);
    assert!(t.contains("line 2:") && t.contains("already exists"), "{t}");
    prepare(&mut app, &csv, &out2, true);
    let t = panel_text(&mut app);
    assert!(t.contains("20 employee(s) to add") && t.contains("Skipped (already exist, 100):"), "{t}");
    assert!(t.contains("line 2: Késő 000 (waiting for enrolment)") && t.contains("Késő 099"), "{t}");
    let n = staff::list_staff(&data).unwrap().len();
    app.import_start();
    drive(&mut app, &mut |_| Some(e.code()));
    let (ok, text) = app.import.result.clone().unwrap();
    assert!(ok && text.contains("20 employee(s) added"), "{text}");
    assert_eq!(staff::list_staff(&data).unwrap().len(), n + 20);
    assert!(!app.import.offer_rest, "nothing left to offer");
}
