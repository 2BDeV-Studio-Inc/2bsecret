//! Az önfrissítés felülete (Settings → Updates). A hálózati és telepítő munka
//! háttérszálon fut, a felület közben nem fagy le; a logika az `update` modulban van.

use super::*;
use crate::update::{self, UpdatePayload, UpdateStatus, UpdaterConfig};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;

const WARN: egui::Color32 = egui::Color32::from_rgb(220, 140, 0);
const GOOD: egui::Color32 = egui::Color32::from_rgb(60, 170, 90);
const BAD: egui::Color32 = egui::Color32::from_rgb(220, 70, 70);

#[derive(Clone, Debug)]
pub(crate) enum Phase {
    Idle,
    NeedConsent,
    UpToDate,
    Available(Box<UpdatePayload>),
    Installed { exe: PathBuf, version: String },
    Saved { path: PathBuf, kind: String, exe: PathBuf },
}

enum Msg {
    Progress(u64, u64),
    Done(Done),
}

enum Done {
    Checked(std::result::Result<UpdateStatus, String>),
    Installed(std::result::Result<Phase, String>),
}

pub(crate) struct UpdateUi {
    pub(crate) phase: Phase,
    cfg: Option<UpdaterConfig>,
    busy: Option<String>,
    progress: (u64, u64),
    cancel: Arc<AtomicBool>,
    rx: Option<Receiver<Msg>>,
    // Csak a tesztek állítják be.
    pub(crate) url_override: Option<String>,
    pub(crate) keys_override: Option<Vec<update::TrustedKey>>,
    pub(crate) exe_override: Option<PathBuf>,
    pub(crate) cfg_path_override: Option<PathBuf>,
    pub(crate) save_dir_override: Option<PathBuf>,
}

impl Default for UpdateUi {
    fn default() -> Self {
        Self {
            phase: Phase::Idle,
            cfg: None,
            busy: None,
            progress: (0, 0),
            cancel: Arc::new(AtomicBool::new(false)),
            rx: None,
            url_override: None,
            keys_override: None,
            exe_override: None,
            cfg_path_override: None,
            save_dir_override: None,
        }
    }
}

/// Unix-időből `ÉÉÉÉ-HH-NN` (UTC).
fn ymd(unix: u64) -> String {
    let z = (unix / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

fn size_text(n: u64) -> String {
    format!("{:.1} MiB", n as f64 / (1024.0 * 1024.0))
}

/// A letöltött fájl neve az URL utolsó szakaszából (csak biztonságos karakterekkel).
fn safe_file_name(url: &str, fallback: &str, want_ext: Option<&str>) -> String {
    let last = url.rsplit('/').next().unwrap_or("");
    let mut name: String = last
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(80)
        .collect();
    name = name.trim_start_matches('.').to_string();
    if name.is_empty() {
        name = fallback.to_string();
    }
    if let Some(ext) = want_ext {
        if !name.ends_with(ext) {
            name.push_str(ext);
        }
    }
    name
}

fn unused_path(dir: &Path, name: &str) -> PathBuf {
    let mut p = dir.join(name);
    let mut i = 1;
    while p.exists() {
        p = dir.join(format!("{i}-{name}"));
        i += 1;
    }
    p
}

impl App {
    fn upd_cfg_path(&self) -> PathBuf {
        self.ui_state.upd.cfg_path_override.clone().unwrap_or_else(update::config_path)
    }

    fn upd_cfg(&mut self) -> UpdaterConfig {
        if self.ui_state.upd.cfg.is_none() {
            let path = self.upd_cfg_path();
            self.ui_state.upd.cfg = Some(update::load_config_from(&path));
        }
        self.ui_state.upd.cfg.clone().unwrap_or_default()
    }

    fn upd_save_cfg(&mut self, cfg: UpdaterConfig) {
        let path = self.upd_cfg_path();
        if let Err(e) = update::save_config_to(&path, &cfg) {
            self.status = format!("Could not save the update settings: {e:#}");
        }
        self.ui_state.upd.cfg = Some(cfg);
    }

    fn upd_spawn<F>(&mut self, ctx: &egui::Context, label: &str, f: F)
    where
        F: FnOnce(&mut dyn FnMut(u64, u64), &AtomicBool) -> Done + Send + 'static,
    {
        if self.ui_state.upd.busy.is_some() {
            return;
        }
        let (tx, rx) = channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let (c2, ctx2, tx2) = (cancel.clone(), ctx.clone(), tx.clone());
        std::thread::spawn(move || {
            let mut prog = |a: u64, b: u64| {
                let _ = tx2.send(Msg::Progress(a, b));
                ctx2.request_repaint();
            };
            let done = f(&mut prog, &c2);
            let _ = tx.send(Msg::Done(done));
            ctx2.request_repaint();
        });
        let u = &mut self.ui_state.upd;
        u.busy = Some(label.to_string());
        u.progress = (0, 0);
        u.cancel = cancel;
        u.rx = Some(rx);
    }

    /// „Check for updates": beleegyezés után háttérszálon lekéri és ellenőrzi a jegyzéket.
    pub(crate) fn start_update_check(&mut self, ctx: &egui::Context) {
        if !self.upd_cfg().consented {
            self.ui_state.upd.phase = Phase::NeedConsent;
            return;
        }
        let url = self.ui_state.upd.url_override.clone().unwrap_or_else(update::update_url);
        let keys = match self.ui_state.upd.keys_override.clone() {
            Some(k) => Ok(k),
            None => update::builtin_keys(),
        };
        let keys = match keys {
            Ok(k) => k,
            Err(e) => {
                self.status = format!("Update check failed: {e:#}");
                return;
            }
        };
        let mut cfg = self.upd_cfg();
        cfg.last_check_unix = update::now_secs();
        self.upd_save_cfg(cfg);
        self.upd_spawn(ctx, "Checking for updates…", move |_, _| {
            let now = update::now_secs();
            Done::Checked(
                update::check_for_update(&url, &keys, update::current_version(), now)
                    .map_err(|e| format!("{e:#}")),
            )
        });
    }

    fn start_update_install(&mut self, ctx: &egui::Context, p: UpdatePayload) {
        let exe_override = self.ui_state.upd.exe_override.clone();
        let save_dir = self.ui_state.upd.save_dir_override.clone();
        let version = p.version.clone();
        self.upd_spawn(ctx, "Downloading the update…", move |prog, cancel| {
            Done::Installed(
                install_update(&p, exe_override, save_dir, prog, cancel).map_err(|e| format!("{e:#}")),
            )
        });
        let _ = version;
    }

    /// Minden képkockán: a háttérfeladat eredményének feldolgozása.
    pub(crate) fn update_background(&mut self, ctx: &egui::Context) {
        let mut finished: Option<Done> = None;
        let mut lost = false;
        if let Some(rx) = &self.ui_state.upd.rx {
            loop {
                match rx.try_recv() {
                    Ok(Msg::Progress(a, b)) => self.ui_state.upd.progress = (a, b),
                    Ok(Msg::Done(d)) => {
                        finished = Some(d);
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        lost = true;
                        break;
                    }
                }
            }
        }
        if lost {
            self.ui_state.upd.busy = None;
            self.ui_state.upd.rx = None;
            self.status = "The update task stopped unexpectedly.".to_string();
        }
        let Some(done) = finished else { return };
        self.ui_state.upd.busy = None;
        self.ui_state.upd.rx = None;
        let _ = ctx;
        match done {
            Done::Checked(Ok(UpdateStatus::UpToDate)) => {
                self.ui_state.upd.phase = Phase::UpToDate;
                self.status = format!("You have the latest version ({}).", update::current_version());
            }
            Done::Checked(Ok(UpdateStatus::Available(p))) => {
                self.status = format!(
                    "Version {} is available (you have {}). See Settings → Updates.",
                    p.version,
                    update::current_version()
                );
                self.ui_state.upd.phase = Phase::Available(Box::new(p));
                self.ui_state.tab = crate::ui::Tab::Settings;
            }
            Done::Checked(Err(e)) => {
                self.ui_state.upd.phase = Phase::Idle;
                self.status = format!("Update check failed: {e}");
            }
            Done::Installed(Ok(phase)) => {
                self.status = match &phase {
                    Phase::Installed { version, .. } => {
                        format!("Updated to version {version}. Restart to use it.")
                    }
                    Phase::Saved { path, .. } => {
                        format!("Update downloaded and verified: {}", path.display())
                    }
                    _ => String::new(),
                };
                self.ui_state.upd.phase = phase;
            }
            Done::Installed(Err(e)) => {
                // A futó program érintetlen; marad az elérhető-frissítés nézet.
                self.status = format!("Update failed: {e}");
            }
        }
    }

    fn restart_into(&mut self, ctx: &egui::Context, exe: &Path) {
        match std::process::Command::new(exe).spawn() {
            Ok(_) => {
                // A bezárás után az App eldobódik, és a jelszavak nullázódnak.
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Err(e) => {
                self.status = format!("Could not start the new version: {e}. Start it manually: {}", exe.display());
            }
        }
    }

    pub(crate) fn updates_card(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let url = self.ui_state.upd.url_override.clone().unwrap_or_else(update::update_url);
        ui.label(format!("Installed version: {}", update::current_version()));
        ui.weak(format!(
            "The program contacts {url} only when you press the button. Every update is checked against the \
             2BSecret release signature and a checksum before anything is installed; a bad or older update is \
             refused and the running program is left untouched."
        ));

        if let Some(label) = self.ui_state.upd.busy.clone() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(label);
                let (a, b) = self.ui_state.upd.progress;
                if b > 0 {
                    ui.add(
                        egui::ProgressBar::new((a as f32 / b as f32).clamp(0.0, 1.0))
                            .desired_width(200.0)
                            .text(format!("{} / {}", size_text(a), size_text(b))),
                    );
                }
                if ui.button("Cancel").clicked() {
                    self.ui_state.upd.cancel.store(true, Ordering::SeqCst);
                }
            });
            return;
        }

        match self.ui_state.upd.phase.clone() {
            Phase::Idle | Phase::UpToDate => {
                if matches!(self.ui_state.upd.phase, Phase::UpToDate) {
                    ui.colored_label(GOOD, "You have the latest version.");
                }
                if ui.button("Check for updates").clicked() {
                    self.start_update_check(&ctx);
                }
            }
            Phase::NeedConsent => {
                ui.group(|ui| {
                    ui.label(egui::RichText::new("Allow contacting the update server?").strong());
                    ui.label(format!(
                        "2BSecret is an offline program and never connects anywhere on its own. If you allow it, \
                         pressing \"Check for updates\" downloads one small signed file from {url}. The server \
                         sees your IP address and the program version, nothing else: no files, contacts or keys."
                    ));
                    ui.horizontal(|ui| {
                        if ui.button("Allow and check").clicked() {
                            let mut cfg = self.upd_cfg();
                            cfg.consented = true;
                            self.upd_save_cfg(cfg);
                            self.ui_state.upd.phase = Phase::Idle;
                            self.start_update_check(&ctx);
                        }
                        if ui.button("Not now").clicked() {
                            self.ui_state.upd.phase = Phase::Idle;
                        }
                    });
                });
            }
            Phase::Available(p) => {
                let exe = self.ui_state.upd.exe_override.clone().or_else(|| update::current_exe_path().ok());
                let dir_ok = exe
                    .as_ref()
                    .and_then(|e| e.parent().map(update::dir_is_writable))
                    .unwrap_or(false);
                let art = update::pick_artifact(&p, &update::platform_target(), dir_ok).cloned();
                ui.group(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "Version {} is available (you have {})",
                            p.version,
                            update::current_version()
                        ))
                        .strong()
                        .size(16.0),
                    );
                    ui.weak(format!("Released {}", ymd(p.released_unix)));
                    let warnings = update::compat_warnings(&p);
                    if !warnings.is_empty() {
                        ui.add_space(4.0);
                        ui.colored_label(WARN, egui::RichText::new("Read before updating").strong());
                        for w in &warnings {
                            ui.colored_label(BAD, format!("• {w}"));
                        }
                    }
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new("What is new").strong());
                    if p.notes.is_empty() {
                        ui.weak("No release notes.");
                    }
                    egui::ScrollArea::vertical()
                        .id_source("upd_notes")
                        .max_height(160.0)
                        .show(ui, |ui| {
                            for n in &p.notes {
                                ui.label(format!("• {n}"));
                            }
                        });
                    ui.add_space(4.0);
                    match &art {
                        Some(a) if a.kind == "binary" && dir_ok => {
                            ui.label(format!(
                                "Download: {} (checksum verified). The new program replaces this one; the old version is removed. A restart is needed afterwards, and you will have to unlock again.",
                                size_text(a.size)
                            ));
                        }
                        Some(a) if a.kind == "deb" => {
                            ui.colored_label(WARN, format!(
                                "This installation is in a protected folder, so the program cannot replace itself. It will download the .deb package ({}) and show the command to install it.",
                                size_text(a.size)
                            ));
                        }
                        Some(a) => {
                            ui.colored_label(WARN, format!(
                                "The program's folder is not writable. The new program ({}) will be downloaded to your Downloads folder for you to put in place.",
                                size_text(a.size)
                            ));
                        }
                        None => {
                            ui.colored_label(BAD, format!(
                                "This release has no download for your system ({}).",
                                update::platform_target()
                            ));
                        }
                    }
                    ui.horizontal(|ui| {
                        if ui.add_enabled(art.is_some(), egui::Button::new("Download and install")).clicked() {
                            self.start_update_install(&ctx, (*p).clone());
                        }
                        if ui.button("Not now").clicked() {
                            self.ui_state.upd.phase = Phase::Idle;
                        }
                    });
                });
            }
            Phase::Installed { exe, version } => {
                ui.colored_label(GOOD, format!("Updated to version {version}."));
                ui.label("The old version has been removed. Restart to use the new one (your passwords are cleared on restart).");
                ui.horizontal(|ui| {
                    if ui.button("Restart now").clicked() {
                        self.restart_into(&ctx, &exe);
                    }
                    ui.weak("or just close and start the program again");
                });
            }
            Phase::Saved { path, kind, exe } => {
                ui.colored_label(GOOD, "Downloaded and verified.");
                ui.label(format!("File: {}", path.display()));
                let cmd = if kind == "deb" {
                    format!("sudo apt install '{}'", path.display())
                } else {
                    format!("sudo install -m 755 '{}' '{}'", path.display(), exe.display())
                };
                ui.label("Install it with:");
                ui.horizontal_wrapped(|ui| {
                    ui.monospace(&cmd);
                    if ui.small_button("Copy").clicked() {
                        ui.output_mut(|o| o.copied_text = cmd.clone());
                    }
                });
                if ui.button("Done").clicked() {
                    self.ui_state.upd.phase = Phase::Idle;
                }
            }
        }
    }
}

/// A telepítés háttérszálon futó része.
fn install_update(
    p: &UpdatePayload,
    exe_override: Option<PathBuf>,
    save_dir: Option<PathBuf>,
    progress: &mut dyn FnMut(u64, u64),
    cancel: &AtomicBool,
) -> Result<Phase> {
    let exe = match exe_override {
        Some(e) => e,
        None => update::current_exe_path()?,
    };
    let dir = exe.parent().ok_or_else(|| anyhow!("Cannot find the program's folder"))?.to_path_buf();
    let writable = update::dir_is_writable(&dir);
    let target = update::platform_target();
    let art = update::pick_artifact(p, &target, writable)
        .ok_or_else(|| anyhow!("This release has no download for your system ({target})"))?
        .clone();

    if art.kind == "binary" && writable {
        let tmp = update::temp_path_next_to(&exe);
        update::download_verified(&art.url, &art.sha256_hex, art.size, &tmp, progress, cancel)?;
        if let Err(e) = update::replace_executable(&tmp, &exe) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        return Ok(Phase::Installed { exe, version: p.version.clone() });
    }

    // Nem írható mappa (pl. /usr/bin): letöltjük a Letöltések mappába, a telepítést te indítod.
    let out_dir = save_dir.unwrap_or_else(update::default_save_dir_for_manual);
    fs::create_dir_all(&out_dir)?;
    let ext = if art.kind == "deb" { Some(".deb") } else { None };
    let name = safe_file_name(&art.url, &format!("2bsecret-{}", p.version), ext);
    let dest = unused_path(&out_dir, &name);
    update::download_verified(&art.url, &art.sha256_hex, art.size, &dest, progress, cancel)?;
    Ok(Phase::Saved { path: dest, kind: art.kind, exe })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update::tests::{payload, TestServer};
    use crate::update::{generate_release_keys, sign_payload, trusted_key_from_b64, UpdateArtifact};

    fn wait_idle(app: &mut App, ctx: &egui::Context) {
        for _ in 0..1500 {
            app.update_background(ctx);
            if app.ui_state.upd.busy.is_none() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("update task did not finish");
    }

    fn frame(app: &mut App) {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.updates_card(ui));
        });
    }

    fn sha(d: &[u8]) -> String {
        Sha256::digest(d).iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn date_and_names() {
        assert_eq!(ymd(0), "1970-01-01");
        assert_eq!(ymd(1_700_000_000), "2023-11-14");
        assert_eq!(safe_file_name("https://x/a/b/../evil name.deb", "f", None), "evilname.deb");
        assert_eq!(safe_file_name("https://x/", "fallback", Some(".deb")), "fallback.deb");
        assert_eq!(safe_file_name("https://x/.hidden", "f", None), "hidden");
    }

    #[test]
    fn full_update_flow_consent_check_install() {
        let k = generate_release_keys().unwrap();
        let keys = vec![trusted_key_from_b64(&k.ed25519_pk_b64, &k.ml_dsa_pk_b64).unwrap()];
        let srv = TestServer::start();
        // A futó rendszer fejléce: a telepítő csak ilyet fogad el (Linux ELF, Windows MZ, macOS Mach-O).
        let mut program = update::tests::native_program_header().to_vec();
        program.extend((0..50_000u32).map(|i| (i % 249) as u8));
        let art = UpdateArtifact {
            target: update::platform_target(),
            kind: "binary".into(),
            url: srv.url("/prog"),
            sha256_hex: sha(&program),
            size: program.len() as u64,
        };
        let mut p = payload("99.1.0", vec![art]);
        p.writes_format = update::APP_WRITES_FORMAT + 1;
        srv.serve("/latest.json", 200, sign_payload(&k.seeds_b64, &p).unwrap().as_bytes());
        srv.serve("/prog", 200, &program);

        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("twobsecret");
        fs::write(&exe, [update::tests::native_program_header(), b"-old-version".as_slice()].concat()).unwrap();
        let ctx = egui::Context::default();
        let mut app = App::default();
        app.device_dir = dir.path().join("dev");
        let u = &mut app.ui_state.upd;
        u.url_override = Some(srv.url("/latest.json"));
        u.keys_override = Some(keys);
        u.exe_override = Some(exe.clone());
        u.cfg_path_override = Some(dir.path().join("updater.json"));

        // beleegyezés nélkül nem megy a hálózatra
        app.start_update_check(&ctx);
        assert!(matches!(app.ui_state.upd.phase, Phase::NeedConsent));
        assert!(app.ui_state.upd.busy.is_none());
        frame(&mut app);
        // beleegyezés + ellenőrzés
        let mut cfg = app.upd_cfg();
        cfg.consented = true;
        app.upd_save_cfg(cfg);
        assert!(update::load_config_from(&dir.path().join("updater.json")).consented);
        app.start_update_check(&ctx);
        wait_idle(&mut app, &ctx);
        let Phase::Available(got) = app.ui_state.upd.phase.clone() else {
            panic!("expected Available, status: {}", app.status)
        };
        assert_eq!(got.version, "99.1.0");
        assert!(update::compat_warnings(&got).iter().any(|w| w.contains("format")));
        frame(&mut app);
        // telepítés
        app.start_update_install(&ctx, (*got).clone());
        wait_idle(&mut app, &ctx);
        assert!(matches!(app.ui_state.upd.phase, Phase::Installed { .. }), "{}", app.status);
        assert_eq!(fs::read(&exe).unwrap(), program);
        // Nincs szemét; Windowson a régi program `.exe.old` néven marad a következő indulásig
        // (a futó exe nem törölhető; `cleanup_leftovers` takarítja).
        let mut left: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n != "dev" && n != "updater.json")
            .collect();
        left.sort();
        let want: &[&str] = if cfg!(windows) { &["twobsecret", "twobsecret.exe.old"] } else { &["twobsecret"] };
        assert_eq!(left, want);
        frame(&mut app);

        // hamis fájl a szerveren: a telepítés elbukik, a futó program érintetlen
        let before = fs::read(&exe).unwrap();
        srv.serve("/prog", 200, &vec![0u8; program.len()]);
        app.ui_state.upd.phase = Phase::Available(got.clone());
        app.start_update_install(&ctx, (*got).clone());
        wait_idle(&mut app, &ctx);
        assert!(app.status.contains("Update failed"), "{}", app.status);
        assert!(app.status.contains("checksum"), "{}", app.status);
        assert_eq!(fs::read(&exe).unwrap(), before);
        assert!(matches!(app.ui_state.upd.phase, Phase::Available(_)));

        // nem aláírt jegyzék
        srv.serve("/latest.json", 200, b"{\"payload_b64\":\"e30=\",\"sig_ed25519_b64\":\"AA==\",\"sig_ml_dsa_b64\":\"AA==\"}");
        app.start_update_check(&ctx);
        wait_idle(&mut app, &ctx);
        assert!(app.status.contains("Update check failed"), "{}", app.status);

        // ugyanazon verzió → naprakész
        let same = payload(update::current_version(), p.artifacts.clone());
        srv.serve("/latest.json", 200, sign_payload(&k.seeds_b64, &same).unwrap().as_bytes());
        app.start_update_check(&ctx);
        wait_idle(&mut app, &ctx);
        assert!(matches!(app.ui_state.upd.phase, Phase::UpToDate));
        frame(&mut app);
    }

    #[test]
    fn protected_install_dir_downloads_for_manual_install() {
        let k = generate_release_keys().unwrap();
        let srv = TestServer::start();
        let data = b"deb-package-bytes".to_vec();
        let art = UpdateArtifact {
            target: update::platform_target(),
            kind: "deb".into(),
            url: srv.url("/2bsecret_9.9.9_amd64"),
            sha256_hex: sha(&data),
            size: data.len() as u64,
        };
        srv.serve("/2bsecret_9.9.9_amd64", 200, &data);
        let p = payload("9.9.9", vec![art]);
        let _ = k;
        let dir = tempfile::tempdir().unwrap();
        // az exe mappája nem létezik → nem írható
        let exe = dir.path().join("nonexistent-dir").join("twobsecret");
        let out = dir.path().join("downloads");
        let phase = install_update(&p, Some(exe), Some(out.clone()), &mut |_, _| {}, &AtomicBool::new(false)).unwrap();
        match phase {
            Phase::Saved { path, kind, .. } => {
                assert_eq!(kind, "deb");
                assert!(path.to_string_lossy().ends_with(".deb"), "{path:?}");
                assert_eq!(fs::read(path).unwrap(), data);
            }
            _ => panic!("expected Saved"),
        }
        // a nem létező cél miatt a letöltési mappa jött létre, a futó program nem módosult
        assert!(out.exists());
    }
}
