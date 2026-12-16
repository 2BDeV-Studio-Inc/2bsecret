// 3f-2b tesztek: a közös importfelület kirajzolása (előnézet, hibás fájl gomb nélkül, megerősítés,
// előrehaladás, kódkérések, megszakadás), és a helyi panel végponttól végpontig (a CLI-vel azonos kód).
// A kódok soha nem jelennek meg a felületen.

use super::*;
use crate::server::{self, staff};
use crate::staff_ui::AdminApp;

/// A kirajzolt szövegek egy képkockán (nagy képernyőn, hogy minden kiférjen).
/// Mint a [`drawn`], de ugyanazzal a kontextussal két képkockát rajzol, és a másodikat adja: az egui az
/// új ablakokat (`egui::Window`) az első képkockán csak láthatatlanul méretezi.
pub(crate) fn drawn_settled(mut draw: impl FnMut(&egui::Context)) -> String {
    fn collect(shape: &egui::Shape, out: &mut String) {
        match shape {
            egui::Shape::Text(t) => {
                out.push_str(t.galley.text());
                out.push('\n');
            }
            egui::Shape::Vec(v) => v.iter().for_each(|s| collect(s, out)),
            _ => {}
        }
    }
    let ctx = egui::Context::default();
    let input = || egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1800.0, 30000.0))),
        ..Default::default()
    };
    let _ = ctx.run(input(), &mut draw);
    let out = ctx.run(input(), &mut draw);
    let mut text = String::new();
    for s in &out.shapes {
        collect(&s.shape, &mut text);
    }
    text
}

pub(crate) fn drawn(draw: impl FnOnce(&egui::Context)) -> String {
    fn collect(shape: &egui::Shape, out: &mut String) {
        match shape {
            egui::Shape::Text(t) => {
                out.push_str(t.galley.text());
                out.push('\n');
            }
            egui::Shape::Vec(v) => v.iter().for_each(|s| collect(s, out)),
            _ => {}
        }
    }
    let ctx = egui::Context::default();
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1800.0, 30000.0))),
        ..Default::default()
    };
    let mut draw = Some(draw);
    let out = ctx.run(input, |ctx| (draw.take().unwrap())(ctx));
    let mut text = String::new();
    for s in &out.shapes {
        collect(&s.shape, &mut text);
    }
    text
}

fn editor_text(d: &mut ImportDraft) -> String {
    drawn(|ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            import_editor(ui, d, false);
        });
    })
}

fn names(prefix: &str, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{prefix} {i:03}")).collect()
}

fn csv_of(names: &[String]) -> Vec<u8> {
    let mut s = String::from("name\r\n");
    for n in names {
        s.push_str(n);
        s.push_str("\r\n");
    }
    s.into_bytes()
}

fn server_dir() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let data = d.path().join("srv");
    server::init(&data, "127.0.0.1:0", "127.0.0.1:7443", None).unwrap();
    (d, data)
}

/// Kézi futás (eseményekkel a tesztből): az előrehaladás és a kódkérés kirajzolásához.
fn fake_job(d: &mut ImportDraft) -> (mpsc::Sender<ImportEvent>, mpsc::Receiver<Option<Zeroizing<String>>>) {
    let (tx, rx) = mpsc::channel();
    let (codes_tx, codes_rx) = mpsc::channel();
    d.job = Some(ImportJob { rx, codes: codes_tx });
    (tx, codes_rx)
}

#[test]
fn import_editor_shows_preview_errors_without_button_confirmation_and_progress() {
    let (_t, data) = server_dir();
    staff::add_staff(&data, "Kiss Anna", 3600).unwrap();
    let out_dir = tempfile::tempdir().unwrap();

    // ── üres állapot: fájlválasztó, kihagyás jelölőnégyzet (alapból NINCS bejelölve) ──
    let mut d = ImportDraft::new(false);
    let t = editor_text(&mut d);
    assert!(t.contains("CSV file:") && t.contains("Check file") && t.contains(PANEL_SKIP_LABEL), "{t}");
    assert!(!d.skip_existing);
    assert!(!t.contains("Import…") && !t.contains("Codes file:"), "{t}");

    // ── hibás fájl: minden hiba sorszámmal, és nincs importgomb (akkor sem, ha a kódfájl meg van adva). A közös
    //    ellenőrzés előbb a fájl formai hibáit adja (mint a CLI); a meglévő nevek ezek javítása után jönnek. ──
    let bad = "name\nKiss Anna\n\nTab\tTamás\nJó Név\njó név\n".as_bytes().to_vec();
    let plan = imp::plan_import(&data, &bad, false).unwrap();
    assert!(plan.errors.len() >= 3, "{:?}", plan.errors);
    d.out_path = out_dir.path().join("kodok.csv").display().to_string();
    d.set_preview(bad, plan, false);
    let t = editor_text(&mut d);
    assert!(t.contains("problem(s); nothing can be imported"), "{t}");
    assert!(t.contains("line 3: empty name") && t.contains("line 4:") && t.contains("line 6:"), "{t}");
    assert!(!t.contains("Import…") && !t.contains("Confirm import") && !t.contains("Codes file:"), "{t}");
    assert!(!d.can_start());
    // a formailag jó, de meglévő nevet tartalmazó fájl: a meglévő név is hiba sorszámmal, gomb nélkül
    let dup = "name\nKiss Anna\nÚj Ember\n".as_bytes().to_vec();
    let plan = imp::plan_import(&data, &dup, false).unwrap();
    d.set_preview(dup, plan, false);
    let t = editor_text(&mut d);
    assert!(t.contains("1 problem(s)") && t.contains("line 2:") && t.contains("already exists"), "{t}");
    assert!(!t.contains("Import…") && !d.can_start(), "{t}");

    // ── jó fájl: darabszámok, kódfájl helye, majd „Import…” ──
    let good = csv_of(&names("Új", 3));
    let plan = imp::plan_import(&data, &good, false).unwrap();
    d.out_path.clear();
    d.set_preview(good.clone(), plan, false);
    let t = editor_text(&mut d);
    assert!(t.contains("3 employee(s) to add; 3 get a code now, 0 without a code") && t.contains("1 employee(s) exist already"), "{t}");
    assert!(t.contains("Codes file:") && t.contains("never overwritten") && !t.contains("Import…"), "{t}");
    // meglévő kódfájl: a közös szabály üzenete, nincs gomb
    let existing = out_dir.path().join("van.csv");
    std::fs::write(&existing, b"x").unwrap();
    d.out_path = existing.display().to_string();
    d.check_out();
    let t = editor_text(&mut d);
    assert!(t.contains("already exists; it is not overwritten") && !t.contains("Import…"), "{t}");
    d.out_path = out_dir.path().join("kodok.csv").display().to_string();
    d.check_out();
    assert!(d.can_start());
    let t = editor_text(&mut d);
    assert!(t.contains("Import…"), "{t}");
    // a kihagyás átállítása után újra kell nézni a fájlt
    d.skip_existing = true;
    let t = editor_text(&mut d);
    assert!(t.contains("check the file again") && !t.contains("Import…"), "{t}");
    assert!(!d.can_start());
    d.skip_existing = false;

    // ── megerősítés ──
    d.confirming = true;
    let t = editor_text(&mut d);
    assert!(t.contains("Confirm the import") && t.contains("Add 3 employee(s) as members, 3 with a code"), "{t}");
    assert!(t.contains("Confirm import") && t.contains("Cancel"), "{t}");

    // ── futás: előrehaladás, kódkérések (távoli), és a futás alatt nincs más gomb ──
    let mut r = ImportDraft::new(true);
    let (tx, codes) = fake_job(&mut r);
    tx.send(ImportEvent::Progress(ImportProgress { batch: 2, batches: 3, rows_done: 100, rows_total: 120 })).unwrap();
    assert!(r.poll().is_none());
    let t = editor_text(&mut r);
    assert!(t.contains("Batch 2 of 3: 100 of 120 employees added"), "{t}");
    assert!(!t.contains("Check file") && !t.contains("Import…"), "{t}");
    for (why, want) in [
        (ImportCodeReason::Start, "to start the import"),
        (ImportCodeReason::WindowExpired, "window of this import closed"),
        (ImportCodeReason::CodeUsed, "Wait for the next code"),
    ] {
        tx.send(ImportEvent::NeedCode(why)).unwrap();
        r.poll();
        let t = editor_text(&mut r);
        assert!(t.contains(want) && t.contains("Continue") && t.contains("Stop the import"), "{why:?}: {t}");
    }
    *r.code = "123 456".into();
    r.send_code();
    assert_eq!(codes.recv().unwrap().as_deref().map(|s| s.as_str()), Some("123 456"));
    assert!(r.asking.is_none() && r.code.is_empty());
    // vége hibával: a szöveg látszik, a futás lezárult
    tx.send(ImportEvent::Finished(Err(anyhow::anyhow!("The batch starting at line 52 was not added.")))).unwrap();
    assert!(r.poll().is_some());
    assert!(!r.running());
    let t = editor_text(&mut r);
    assert!(t.contains("line 52 was not added"), "{t}");
    // a futás váratlan vége (a szál meghalt)
    let (tx, _codes) = fake_job(&mut r);
    drop(tx);
    r.poll();
    assert!(!r.running() && r.result.as_ref().unwrap().1.contains("stopped unexpectedly"));

    // ── távoli: be nem fejezett import (napló) → „Resume” és a 10 perces ablak ──
    let out = out_dir.path().join("tavoli.csv");
    std::fs::write(ra::import_journal_path(&out), format!(
        "{}\n{}\n",
        serde_json::json!({ "start": { "run_id": "ab".repeat(16), "batches": 2, "hours": 24 } }),
        serde_json::json!({ "pending": { "batch": 0, "request_id": "cd".repeat(16), "names": ["Egy"], "sent_unix": now_unix() } })
    ))
    .unwrap();
    let mut r = ImportDraft::new(true);
    r.out_path = out.display().to_string();
    r.check_out();
    assert!(r.unfinished && r.resend_until.is_some());
    let t = editor_text(&mut r);
    assert!(t.contains("did not finish") && t.contains("with the same request") && t.contains("Resume"), "{t}");
}

/// A helyi panel: előnézet, import a közös kóddal (köteg-előrehaladással), a kódok csak a 0600-s fájlban; egy
/// megszakadás név szerint (ugyanaz, mint a CLI), utána a maradék a kifejezett jelölőnégyzettel.
#[test]
fn local_panel_imports_reports_an_interruption_by_name_and_imports_the_rest() {
    let (_t, data) = server_dir();
    let out_dir = tempfile::tempdir().unwrap();
    let csv = out_dir.path().join("dolgozok.csv");
    let list = names("Helyi", 120);
    std::fs::write(&csv, csv_of(&list)).unwrap();
    let mut app = AdminApp::new(data.clone());
    app.import.sync = true;
    let panel = |app: &mut AdminApp| drawn(|ctx| app.show(ctx));

    // ── megszakadás a 2. köteg előtt (az első 50 bent van) ──
    app.import.csv_path = csv.display().to_string();
    app.import_preview();
    let (_, plan, _) = app.import.preview.as_ref().unwrap();
    assert_eq!((plan.rows.len(), plan.with_code, plan.errors.len()), (120, 120, 0));
    let out1 = out_dir.path().join("kodok1.csv");
    app.import.out_path = out1.display().to_string();
    app.import.check_out();
    imp::STOP_BEFORE_BATCH.with(|c| c.set(Some(1)));
    app.import_start();
    imp::STOP_BEFORE_BATCH.with(|c| c.set(None));
    let t = panel(&mut app);
    let (ok, text) = app.import.result.clone().unwrap();
    assert!(!ok);
    assert!(text.contains("Added before the stop (lines 2-51, 50 employees)") && text.contains("Helyi 000") && text.contains("Helyi 049"), "{text}");
    assert!(text.contains(&imp::partial_path(&out1).display().to_string()) && text.contains(PANEL_SKIP_LABEL), "{text}");
    assert!(t.contains("Added before the stop"), "the panel shows it: {t}");
    assert!(!t.contains(crate::proto::SERVER_CODE_PREFIX), "no code on screen");
    // ugyanabba a kimenetbe: a közös üzenet név szerint (a .partial-t nem írja felül)
    assert!(app.import.out_problem.as_deref().unwrap_or("").contains("holds the codes of 50 employee(s)"), "{:?}", app.import.out_problem);
    assert_eq!(staff::list_staff(&data).unwrap().len(), 50);

    // ── kapcsoló nélkül a meglévők hibák (sorszámmal), nincs gomb ──
    app.import_preview();
    let t = panel(&mut app);
    assert!(t.contains("line 2:") && t.contains("already exists") && !t.contains("Import…"), "{t}");

    // ── a maradék: kifejezett kihagyás, a kihagyottak kiírva, új kódfájl, a teljes futás ──
    app.import.skip_existing = true;
    app.import_preview();
    let (_, plan, _) = app.import.preview.as_ref().unwrap();
    assert_eq!((plan.rows.len(), plan.skipped.len()), (70, 50));
    let t = panel(&mut app);
    assert!(t.contains("Skipped (already exist, 50):") && t.contains("line 2: Helyi 000 (waiting for enrolment)"), "{t}");
    let out2 = out_dir.path().join("kodok2.csv");
    app.import.out_path = out2.display().to_string();
    app.import.check_out();
    assert!(app.import.can_start());
    app.import_start();
    let t = panel(&mut app);
    let (ok, text) = app.import.result.clone().unwrap();
    assert!(ok, "{text}");
    assert!(text.contains("70 employee(s) added, 70 with a code") && text.contains("Skipped (already exist, 50)"), "{text}");
    assert!(t.contains("70 employee(s) added"), "{t}");
    assert_eq!(app.import.progress, Some(ImportProgress { batch: 2, batches: 2, rows_done: 70, rows_total: 70 }));
    assert_eq!(staff::list_staff(&data).unwrap().len(), 120);
    let codes = std::fs::read_to_string(&out2).unwrap();
    assert_eq!(codes.matches(crate::proto::SERVER_CODE_PREFIX).count(), 70);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&out2).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(!t.contains(crate::proto::SERVER_CODE_PREFIX), "no code on screen");
    // siker után az előnézet és a kódfájl mezője törlődik (új import = új fájl)
    assert!(app.import.preview.is_none() && app.import.out_path.is_empty());
}
