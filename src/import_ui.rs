//! 3f-2b: dolgozók felvétele CSV-fájlból, a két admin panel közös felülete (`twobsecret-admin --dir` és
//! `--server`), ahogy a csoportszerkesztő is közös.
//!
//! A felület csak megjelenít és vezet: **szabályt és ellenőrzést nem tartalmaz**. Az előnézet a közös kódból
//! jön (helyben `csv_import::plan_import`, távolról `RemoteAdmin::plan_import`, mindkettő ugyanarra a
//! `parse_staff_csv` / `split_existing` / `capacity_error` útra épül), a kódfájl helyét a közös
//! `codes_out_problem` ellenőrzi, a futás a meglévő `apply_import_with` / `run_import`.
//!
//! Menet: fájl → előnézet (sorok, kódok, minden hiba sorszámmal; hibás fájlnál nincs „Import” gomb) → a
//! kódfájl helye (0600, új fájl, meglévőt nem ír felül) → megerősítés → futás köteg-előrehaladással.
//!
//! **A kódokat a felület soha nem látja:** a futás közvetlenül a fájlba írja őket, és utána nullázza; a
//! felülethez csak darabszám, név és fájlnév jut. Vágólapra sem kerülnek.

use crate::mailbox::remote_admin::{self as ra, ImportCodeReason};
use crate::server::staff::csv_import::{self as imp, ImportPlan, ImportProgress, PANEL_SKIP_LABEL};
use eframe::egui;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use zeroize::Zeroizing;

/// A meglévők kihagyásának neve a panelek hibaüzeneteiben.
pub(crate) fn panel_skip_flag() -> String {
    format!("the \"{PANEL_SKIP_LABEL}\" box")
}

/// A CSV-fájl beolvasása legfeljebb a megengedett méret + 1 bájtig: a túl nagy fájlt a közös ellenőrzés
/// utasítja el (`parse_staff_csv`), a panel nem olvas be egy óriási fájlt a memóriába.
pub(crate) fn read_csv_file(path: &Path) -> anyhow::Result<Vec<u8>> {
    let f = std::fs::File::open(path).map_err(|e| anyhow::anyhow!("Cannot open {}: {e}", path.display()))?;
    let mut data = Vec::new();
    f.take(imp::MAX_CSV_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| anyhow::anyhow!("Cannot read {}: {e}", path.display()))?;
    Ok(data)
}

/// Egy futás eseménye a háttérszálról.
pub(crate) enum ImportEvent {
    Progress(ImportProgress),
    /// TOTP-kód kell (csak a távoli importnál).
    NeedCode(ImportCodeReason),
    /// A folytatás után maradt felveendő rész: a panel felkínálja a maradék importját a kihagyással.
    OfferRest,
    /// Vége: összefoglaló (nevek, fájlnév; kód soha), vagy a hiba (a szerver hibakódjával, ha az volt).
    Finished(anyhow::Result<String>),
}

/// A futás oldala: ide jelez, és innen kapja a kódot.
pub(crate) struct ImportSink {
    tx: mpsc::Sender<ImportEvent>,
    codes: mpsc::Receiver<Option<Zeroizing<String>>>,
    /// Ugyanazon a szálon fut (tesztek, helyi import): kódot nem tud kérni.
    sync: bool,
}

impl ImportSink {
    pub(crate) fn progress(&self, p: ImportProgress) {
        let _ = self.tx.send(ImportEvent::Progress(p));
    }

    pub(crate) fn offer_rest(&self) {
        let _ = self.tx.send(ImportEvent::OfferRest);
    }

    /// Kód kérése a felülettől (a futás addig vár). `None`: az admin megállította a futást.
    pub(crate) fn code(&self, why: ImportCodeReason) -> Option<String> {
        if self.sync {
            return None;
        }
        self.tx.send(ImportEvent::NeedCode(why)).ok()?;
        // a `Zeroizing` tartalmát átmozgatjuk (másolat nélkül); a hívó újra `Zeroizing`-be teszi
        self.codes.recv().ok().flatten().map(|mut z| std::mem::take(&mut *z))
    }
}

/// Egy futó import (háttérszál), vagy tesztben ugyanazon a szálon lefutott.
pub(crate) struct ImportJob {
    rx: mpsc::Receiver<ImportEvent>,
    codes: mpsc::Sender<Option<Zeroizing<String>>>,
}

impl ImportJob {
    pub(crate) fn start(sync: bool, work: impl FnOnce(&ImportSink) -> anyhow::Result<String> + Send + 'static) -> ImportJob {
        let (tx, rx) = mpsc::channel();
        let (codes_tx, codes_rx) = mpsc::channel();
        let sink = ImportSink { tx, codes: codes_rx, sync };
        let run = move || {
            let r = work(&sink);
            let _ = sink.tx.send(ImportEvent::Finished(r));
        };
        if sync {
            run();
        } else {
            std::thread::spawn(run);
        }
        ImportJob { rx, codes: codes_tx }
    }
}

/// A gomb, amit az admin megnyomott; a panel hajtja végre a saját útján (helyben vagy távolról).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImportAction {
    /// A fájl beolvasása és előnézete.
    Preview,
    /// A megerősített import indítása.
    Start,
    /// Egy be nem fejezett távoli import folytatása (a napló alapján).
    Resume,
}

/// Az importfelület állapota (mindkét panelen ugyanez).
pub(crate) struct ImportDraft {
    /// Távoli panel (TOTP-kód, napló, folytatás).
    pub(crate) remote: bool,
    pub(crate) csv_path: String,
    pub(crate) out_path: String,
    pub(crate) hours: u32,
    /// A meglévők kihagyása: csak ha az admin kifejezetten bejelöli.
    pub(crate) skip_existing: bool,
    /// A beolvasott fájl és a közös kód előnézete (a kihagyás akkori állásával).
    pub(crate) preview: Option<(Vec<u8>, ImportPlan, bool)>,
    /// A beolvasás hibája (nem a fájl tartalmáé: azok a terv `errors` listájában vannak).
    pub(crate) load_error: Option<String>,
    /// A kódfájl helyének gondja (közös ellenőrzés), vagy `None`.
    pub(crate) out_problem: Option<String>,
    /// Távoli: van be nem fejezett import ehhez a kódfájlhoz; és meddig kérhető vissza ugyanazzal a kéréssel.
    pub(crate) unfinished: bool,
    pub(crate) resend_until: Option<u64>,
    pub(crate) confirming: bool,
    pub(crate) job: Option<ImportJob>,
    pub(crate) progress: Option<ImportProgress>,
    pub(crate) asking: Option<ImportCodeReason>,
    pub(crate) code: Zeroizing<String>,
    /// Az utolsó futás eredménye (siker?, szöveg: nevek és fájlnevek, kód soha).
    pub(crate) result: Option<(bool, String)>,
    /// Egy folytatás után maradt felveendő rész (a 10 perces ablak lejárt, vagy egy köteg el sem ment): a
    /// panel felkínálja a maradék importját a kihagyás jelölőnégyzetével (azt az admin jelöli be, alapból ki).
    pub(crate) offer_rest: bool,
    /// Tesztekben: a futás ugyanazon a szálon (csak helyi importhoz; kódot nem kérhet).
    pub(crate) sync: bool,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl ImportDraft {
    pub(crate) fn new(remote: bool) -> ImportDraft {
        ImportDraft {
            remote,
            csv_path: String::new(),
            out_path: String::new(),
            hours: 72,
            skip_existing: false,
            preview: None,
            load_error: None,
            out_problem: None,
            unfinished: false,
            resend_until: None,
            confirming: false,
            job: None,
            progress: None,
            asking: None,
            code: Zeroizing::new(String::new()),
            result: None,
            offer_rest: false,
            sync: false,
        }
    }

    pub(crate) fn running(&self) -> bool {
        self.job.is_some()
    }

    /// A kódfájl helyének újraellenőrzése (a közös szabállyal).
    pub(crate) fn check_out(&mut self) {
        let out = self.out_path.trim();
        if out.is_empty() {
            (self.out_problem, self.unfinished, self.resend_until) = (None, false, None);
            return;
        }
        let out = Path::new(out);
        if self.remote {
            self.unfinished = ra::import_unfinished(out);
            self.resend_until = if self.unfinished { ra::import_resend_deadline(out) } else { None };
            self.out_problem = ra::remote_codes_out_problem(out);
        } else {
            self.out_problem = imp::codes_out_problem(out);
        }
    }

    /// Az előnézet beállítása (a panel a közös kóddal készítette).
    pub(crate) fn set_preview(&mut self, data: Vec<u8>, plan: ImportPlan, skip_existing: bool) {
        self.preview = Some((data, plan, skip_existing));
        self.load_error = None;
        self.confirming = false;
        self.result = None;
        self.check_out();
    }

    /// Az előnézet a mostani kihagyás-beállítással készült-e (különben újra kell nézni a fájlt).
    fn preview_current(&self) -> bool {
        self.preview.as_ref().map(|p| p.2 == self.skip_existing).unwrap_or(false)
    }

    /// Indítható-e az import: hibátlan, a mostani beállítással készült előnézet, van mit felvenni, és a
    /// kódfájl helye jó.
    pub(crate) fn can_start(&self) -> bool {
        let Some((_, plan, _)) = &self.preview else { return false };
        self.preview_current()
            && plan.errors.is_empty()
            && !plan.rows.is_empty()
            && !self.out_path.trim().is_empty()
            && self.out_problem.is_none()
            && self.job.is_none()
    }

    /// A kért kód elküldése a futásnak.
    pub(crate) fn send_code(&mut self) {
        if let Some(job) = &self.job {
            let code = std::mem::replace(&mut self.code, Zeroizing::new(String::new()));
            let _ = job.codes.send(Some(code));
            self.asking = None;
        }
    }

    /// A futás megállítása a kódkérésnél (a futás név szerint jelenti, mi készült el).
    pub(crate) fn stop_at_code(&mut self) {
        if let Some(job) = &self.job {
            let _ = job.codes.send(None);
        }
        self.code = Zeroizing::new(String::new());
        self.asking = None;
    }

    /// A futás eseményeinek feldolgozása. Ha a futás hibával ért véget, a hibát visszaadja (a távoli panel a
    /// kapu hibáit a 3d-3 szerint kezeli: pl. rossz kódnál új munkamenet kell).
    pub(crate) fn poll(&mut self) -> Option<anyhow::Error> {
        let mut failed = None;
        while let Some(job) = &self.job {
            match job.rx.try_recv() {
                Ok(ImportEvent::Progress(p)) => self.progress = Some(p),
                Ok(ImportEvent::OfferRest) => self.offer_rest = true,
                Ok(ImportEvent::NeedCode(why)) => {
                    self.code = Zeroizing::new(String::new());
                    self.asking = Some(why);
                }
                Ok(ImportEvent::Finished(r)) => {
                    self.job = None;
                    self.asking = None;
                    self.code = Zeroizing::new(String::new());
                    match r {
                        Ok(text) => {
                            self.result = Some((true, text));
                            // egy sikeres import után nincs mit felkínálni; egy folytatás után az esemény
                            // (`OfferRest`) mondja meg
                            if self.preview.is_some() {
                                self.offer_rest = false;
                            }
                            self.preview = None;
                            self.out_path.clear();
                        }
                        Err(e) => {
                            self.result = Some((false, format!("{e:#}")));
                            // a fájl állapota megváltozhatott: új előnézet kell
                            self.preview = None;
                            failed = Some(e);
                        }
                    }
                    self.confirming = false;
                    self.check_out();
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.job = None;
                    self.asking = None;
                    self.result = Some((false, "The import stopped unexpectedly. Check the codes file and the employee list.".into()));
                    self.check_out();
                    break;
                }
            }
        }
        failed
    }
}

/// Egy sikeres helyi import összefoglalója.
pub(crate) fn local_summary(o: &imp::ImportOutcome) -> String {
    summary(o.added, o.with_code, &o.codes_file, &o.skipped)
}

/// Egy sikeres távoli import összefoglalója.
pub(crate) fn remote_summary(o: &ra::RemoteImportOutcome) -> String {
    summary(o.added, o.with_code, &o.codes_file, &o.skipped)
}

fn summary(added: usize, with_code: usize, file: &Path, skipped: &[imp::SkippedRow]) -> String {
    let mut s = format!(
        "{added} employee(s) added, {with_code} with a code. The codes are in {} (readable only by you): hand each \
         code to its owner on a trusted channel, then delete the file.",
        file.display()
    );
    if with_code < added {
        s.push_str(&format!(
            "\n{} employee(s) got no code yet (at most 256 open codes): give them one later with \"New code\".",
            added - with_code
        ));
    }
    if !skipped.is_empty() {
        s.push_str(&format!("\nSkipped (already exist, {}):", skipped.len()));
        for r in skipped {
            s.push_str(&format!("\n  {r}"));
        }
    }
    s
}

/// Egy folytatás jelentése, név szerint (ugyanaz a tartalom, mint a CLI-é).
pub(crate) fn resume_summary(r: &ra::ImportResumeReport) -> String {
    let mut s = String::new();
    if !r.recovered.is_empty() {
        s.push_str(&format!(
            "Codes fetched again with the same request and written to {} ({}): {}.\n",
            r.codes_file.display(),
            r.recovered.len(),
            r.recovered.join(", ")
        ));
    }
    if !r.need_new_code.is_empty() {
        s.push_str(&format!(
            "Added, but their codes were lost (more than 10 minutes passed): give them a new code with \"New code\" ({}): {}.\n",
            r.need_new_code.len(),
            r.need_new_code.join(", ")
        ));
    }
    if !r.not_created.is_empty() {
        s.push_str(&format!("Not added ({}): {}.\n", r.not_created.len(), r.not_created.join(", ")));
    }
    s.push_str(&format!("The codes so far are in {} (readable only by you).", r.codes_file.display()));
    if !r.complete {
        s.push_str(&format!(
            "\nThe import did not finish. To add the rest, check the same CSV file again with \"{PANEL_SKIP_LABEL}\" \
             ticked and choose a NEW codes file: the employees already added are skipped and listed by name."
        ));
    }
    s
}

fn mmss(secs: u64) -> String {
    format!("{}:{:02}", secs / 60, secs % 60)
}

/// A közös importfelület kirajzolása. `busy`: a panel épp mást csinál (a gombok tiltva). Vissza: a gomb,
/// amit a panelnek végre kell hajtania.
pub(crate) fn import_editor(ui: &mut egui::Ui, d: &mut ImportDraft, busy: bool) -> Option<ImportAction> {
    let red = egui::Color32::from_rgb(200, 60, 60);
    let amber = egui::Color32::from_rgb(190, 130, 20);
    let green = egui::Color32::from_rgb(40, 150, 70);
    let mut action = None;
    let idle = !busy && d.job.is_none();
    ui.small(
        "One column, \"name\", with a header row; UTF-8. Everyone becomes a member. The codes go to a new file that only \
         you can read; they are never shown here.",
    );
    if d.remote {
        ui.small("At most 500 employees per 24 hours remotely. You are asked for a code from your authenticator app; one \
                  code covers 5 minutes of the import.");
    }

    // ── a futás ──
    if d.job.is_some() {
        if let Some(p) = d.progress {
            let frac = if p.rows_total == 0 { 0.0 } else { p.rows_done as f32 / p.rows_total as f32 };
            ui.add(egui::ProgressBar::new(frac).text(format!(
                "Batch {} of {}: {} of {} employees added",
                p.batch, p.batches, p.rows_done, p.rows_total
            )));
        } else {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Starting the import…");
            });
        }
        if let Some(why) = d.asking {
            let text = match why {
                ImportCodeReason::Start => "Enter the code from your authenticator app to start the import.",
                ImportCodeReason::WindowExpired => {
                    "The 5-minute window of this import closed. Enter a new code to continue; the employees added so \
                     far stay."
                }
                ImportCodeReason::CodeUsed => {
                    "This code was already used. Wait for the next code in your app (it changes every 30 seconds), \
                     then enter it."
                }
            };
            ui.colored_label(if why == ImportCodeReason::Start { egui::Color32::GRAY } else { amber }, text);
            ui.horizontal(|ui| {
                ui.label("Code:");
                let r = ui.add(egui::TextEdit::singleline(&mut *d.code).desired_width(80.0));
                let ok = crate::totp::normalize_code(&d.code).is_some();
                if ui.add_enabled(ok, egui::Button::new("Continue")).clicked()
                    || (ok && r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    d.send_code();
                }
                if ui.button("Stop the import").clicked() {
                    d.stop_at_code();
                }
            });
        }
        return None;
    }

    // ── az előző futás eredménye ──
    if let Some((ok, text)) = &d.result {
        ui.colored_label(if *ok { green } else { red }, text);
    }

    // ── a maradék felkínálása egy folytatás után ──
    if d.offer_rest && !d.unfinished {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.colored_label(amber, "Part of the file was not imported.");
            ui.label(format!(
                "To add the rest: tick \"{PANEL_SKIP_LABEL}\" below (it is off by default), check the same CSV file \
                 again and choose a NEW codes file. The employees already added are skipped and listed by name; \
                 nobody is added twice."
            ));
            if d.skip_existing {
                ui.colored_label(green, "Skipping is on: check the file again.");
            }
        });
    }

    // ── be nem fejezett távoli import ──
    if d.remote && d.unfinished {
        ui.colored_label(amber, format!("An earlier remote import into {} did not finish.", d.out_path.trim()));
        match d.resend_until.map(|t| t.saturating_sub(now_unix())) {
            Some(left) if left > 0 => {
                ui.label(format!(
                    "For {} more the missing codes can be fetched again with the same request (nobody is added twice).",
                    mmss(left)
                ));
            }
            _ => {
                ui.label("The server no longer keeps the answer: resume lists by name who was added and needs a new \
                          code, and who was not added.");
            }
        }
        if ui.add_enabled(idle, egui::Button::new("Resume")).clicked() {
            action = Some(ImportAction::Resume);
        }
        ui.separator();
    }

    // ── fájl és előnézet ──
    ui.horizontal(|ui| {
        ui.label("CSV file:");
        ui.add(egui::TextEdit::singleline(&mut d.csv_path).desired_width(300.0));
        if ui.add_enabled(idle, egui::Button::new("Browse…")).clicked() {
            if let Some(p) = rfd::FileDialog::new().add_filter("CSV", &["csv"]).pick_file() {
                d.csv_path = p.display().to_string();
            }
        }
        if ui.add_enabled(idle && !d.csv_path.trim().is_empty(), egui::Button::new("Check file")).clicked() {
            action = Some(ImportAction::Preview);
        }
    });
    ui.checkbox(&mut d.skip_existing, PANEL_SKIP_LABEL)
        .on_hover_text("Only for importing the rest of a file after an interrupted import. Every skipped row is listed.");
    ui.horizontal(|ui| {
        ui.label("Codes valid for");
        ui.add(egui::DragValue::new(&mut d.hours).clamp_range(1..=720).suffix(" h"));
    });
    if let Some(e) = &d.load_error {
        ui.colored_label(red, e);
    }
    let Some((_, plan, skip_used)) = &d.preview else { return action };
    if *skip_used != d.skip_existing {
        ui.colored_label(amber, "The skip setting changed: check the file again.");
        return action;
    }
    if !plan.errors.is_empty() {
        // hibás fájl: minden hiba sorszámmal, és NINCS importgomb
        ui.colored_label(red, format!("The file has {} problem(s); nothing can be imported until they are fixed:", plan.errors.len()));
        for e in plan.errors.iter().take(200) {
            ui.monospace(e.to_string());
        }
        if plan.errors.len() > 200 {
            ui.label(format!("… and {} more", plan.errors.len() - 200));
        }
        return action;
    }
    ui.label(format!(
        "{} employee(s) to add; {} get a code now, {} without a code (issue one later). {} employee(s) exist already.",
        plan.rows.len(),
        plan.with_code,
        plan.rows.len() - plan.with_code.min(plan.rows.len()),
        plan.existing
    ));
    if !plan.skipped.is_empty() {
        ui.label(format!("Skipped (already exist, {}):", plan.skipped.len()));
        for r in &plan.skipped {
            ui.monospace(r.to_string());
        }
    }
    if plan.rows.is_empty() {
        ui.label("Nothing to import.");
        return action;
    }
    let (rows, codes) = (plan.rows.len(), plan.with_code);

    // ── a kódfájl helye ──
    let before = d.out_path.clone();
    ui.horizontal(|ui| {
        ui.label("Codes file:");
        ui.add(egui::TextEdit::singleline(&mut d.out_path).desired_width(300.0));
        if ui.add_enabled(idle, egui::Button::new("Choose…")).clicked() {
            if let Some(p) = rfd::FileDialog::new().add_filter("CSV", &["csv"]).set_file_name("codes.csv").save_file() {
                d.out_path = p.display().to_string();
            }
        }
    });
    if d.out_path != before {
        d.confirming = false;
        d.check_out();
    }
    ui.small("A new file only you can read (0600). An existing file is never overwritten.");
    if let Some(p) = &d.out_problem {
        ui.colored_label(red, p);
    }

    // ── megerősítés ──
    if !d.confirming {
        if d.can_start() && ui.add_enabled(idle, egui::Button::new("Import…")).clicked() {
            d.confirming = true;
        }
        return action;
    }
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.strong("Confirm the import");
        ui.label(format!(
            "Add {rows} employee(s) as members{}. The codes go to {} (a new file, readable only by you).",
            if d.remote { format!(", up to {codes} with a code (the server decides the exact number)") } else { format!(", {codes} with a code") },
            d.out_path.trim()
        ));
        ui.label("Batches of 50; each batch is added completely or not at all. If the import stops, this panel tells \
                  you by name who was added.");
        ui.horizontal(|ui| {
            if ui.add_enabled(idle && d.can_start(), egui::Button::new("Confirm import")).clicked() {
                action = Some(ImportAction::Start);
            }
            if ui.button("Cancel").clicked() {
                d.confirming = false;
            }
        });
    });
    action
}

/// A helyi panel futása (ugyanaz a kód, mint a CLI `staff import`-é).
pub(crate) fn start_local(d: &mut ImportDraft, dir: PathBuf) {
    let Some((data, _, skip)) = d.preview.clone() else { return };
    let (out, ttl) = (PathBuf::from(d.out_path.trim()), d.hours as u64 * 3600);
    d.result = None;
    d.progress = None;
    d.job = Some(ImportJob::start(d.sync, move |sink| {
        imp::apply_import_with(&dir, &data, ttl, &out, skip, &panel_skip_flag(), &mut |p| sink.progress(p))
            .map(|o| local_summary(&o))
    }));
}

/// A távoli panel futása (`RemoteAdmin::run_import`, a kódot a felülettől kéri).
pub(crate) fn start_remote(d: &mut ImportDraft, ra: ra::RemoteAdmin) {
    let Some((_, plan, _)) = d.preview.clone() else { return };
    let (out, hours) = (PathBuf::from(d.out_path.trim()), d.hours);
    d.result = None;
    d.progress = None;
    d.job = Some(ImportJob::start(false, move |sink| {
        ra.run_import(&plan, hours, &out, &panel_skip_flag(), &mut |why| sink.code(why), &mut |p| sink.progress(p))
            .map(|o| remote_summary(&o))
    }));
}

/// Egy be nem fejezett távoli import folytatása (kódot nem kér).
pub(crate) fn start_resume(d: &mut ImportDraft, ra: ra::RemoteAdmin) {
    let out = PathBuf::from(d.out_path.trim());
    d.result = None;
    d.progress = None;
    d.offer_rest = false;
    d.job = Some(ImportJob::start(false, move |sink| {
        let r = ra.resume_import(&out)?;
        if !r.complete {
            sink.offer_rest();
        }
        Ok(resume_summary(&r))
    }));
}

#[cfg(test)]
#[path = "import_ui_tests.rs"]
pub(crate) mod tests;
