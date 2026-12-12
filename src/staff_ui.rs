//! A szerver-adminisztrációs felület (vállalati mód, 1. fázis): dolgozók felvétele,
//! egyszer használatos kód kiadása, letiltás, törlés. A `twobsecret-admin` program használja.
//!
//! A felület a szerver adatkönyvtárával dolgozik (ugyanazon a gépen, vagy egy oda mutató
//! mappán). Aki az adatkönyvtárhoz írási joggal fér hozzá, az a rendszergazda: ennek védelme
//! az operációs rendszer fájljogosultságaira van bízva (a könyvtár legyen csak a szerver
//! üzemeltetőjéé).

use crate::server::{self, staff};
use eframe::egui;
use staff::StaffView;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const REFRESH: Duration = Duration::from_secs(4);

struct CodePopup {
    name: String,
    code: String,
    expires_unix: u64,
}

pub struct AdminApp {
    dir: PathBuf,
    staff: Vec<StaffView>,
    server_info: Result<String, String>,
    counts: String,
    new_name: String,
    hours: u64,
    popup: Option<CodePopup>,
    confirm_remove: Option<(String, String)>,
    status: Option<(bool, String)>,
    last_refresh: Instant,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn remaining(until: u64) -> String {
    let left = until.saturating_sub(now_unix());
    if left >= 3600 {
        format!("{} h left", left / 3600)
    } else {
        format!("{} min left", (left / 60).max(1))
    }
}

impl AdminApp {
    pub fn new(dir: PathBuf) -> AdminApp {
        let mut a = AdminApp {
            dir,
            staff: Vec::new(),
            server_info: Err(String::new()),
            counts: String::new(),
            new_name: String::new(),
            hours: 72,
            popup: None,
            confirm_remove: None,
            status: None,
            last_refresh: Instant::now(),
        };
        a.refresh();
        a
    }

    pub fn refresh(&mut self) {
        self.last_refresh = Instant::now();
        self.server_info = match (server::load_settings(&self.dir), server::server_pins(&self.dir)) {
            (Ok(s), Ok(p)) => Ok(format!("Public address: {}\nKey pin: {}", s.public_addr, p.join(", "))),
            (Err(e), _) | (_, Err(e)) => Err(format!("{e:#}")),
        };
        self.counts = server::status(&self.dir).unwrap_or_default();
        match staff::list_staff(&self.dir) {
            Ok(v) => self.staff = v,
            Err(e) => self.status = Some((false, format!("{e:#}"))),
        }
    }

    fn ok(&mut self, msg: impl Into<String>) {
        self.status = Some((true, msg.into()));
    }

    fn err(&mut self, e: anyhow::Error) {
        self.status = Some((false, format!("{e:#}")));
    }

    fn add(&mut self) {
        match staff::add_staff(&self.dir, &self.new_name, self.hours.saturating_mul(3600)) {
            Ok((view, code)) => {
                let expires = now_unix() + self.hours.saturating_mul(3600);
                self.popup = Some(CodePopup { name: view.name.clone(), code, expires_unix: expires });
                self.new_name.clear();
                self.ok(format!("{} added. Give them the code below.", view.name));
            }
            Err(e) => self.err(e),
        }
        self.refresh();
    }

    fn new_code(&mut self, s: &StaffView) {
        match staff::issue_code(&self.dir, &s.id, self.hours.saturating_mul(3600)) {
            Ok(code) => {
                let expires = now_unix() + self.hours.saturating_mul(3600);
                self.popup = Some(CodePopup { name: s.name.clone(), code, expires_unix: expires });
                self.ok(format!("New code for {}.", s.name));
            }
            Err(e) => self.err(e),
        }
        self.refresh();
    }

    fn toggle(&mut self, s: &StaffView) {
        match staff::set_disabled(&self.dir, &s.id, !s.disabled) {
            Ok(()) => self.ok(format!("{} is now {}.", s.name, if s.disabled { "enabled" } else { "disabled" })),
            Err(e) => self.err(e),
        }
        self.refresh();
    }

    fn remove(&mut self, id: &str, name: &str) {
        match staff::remove_staff(&self.dir, id) {
            Ok(()) => self.ok(format!("{name} and their mailboxes were removed.")),
            Err(e) => self.err(e),
        }
        self.refresh();
    }

    /// Egy képkocka kirajzolása (a program és a tesztek is ezt hívják).
    pub fn show(&mut self, ctx: &egui::Context) {
        if self.last_refresh.elapsed() > REFRESH {
            self.refresh();
        }
        ctx.request_repaint_after(REFRESH);
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("2BSecret server administration");
            ui.label(format!("Data directory: {}", self.dir.display()));
            match &self.server_info {
                Ok(info) => {
                    ui.label(info);
                }
                Err(e) => {
                    ui.colored_label(
                        egui::Color32::from_rgb(200, 60, 60),
                        format!("This directory is not an initialised server ({e}). Create one with: twobsecret-server --dir <folder> init --public HOST:PORT"),
                    );
                    return;
                }
            }
            if !self.counts.is_empty() {
                ui.collapsing("Server status", |ui| {
                    ui.label(&self.counts);
                });
            }
            ui.small("Changes apply immediately; the server itself keeps running (twobsecret-server run). Whoever can write to the data directory is an administrator.");
            ui.separator();

            ui.strong("Add an employee");
            let mut add_clicked = false;
            ui.horizontal(|ui| {
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.new_name)
                        .hint_text("Full name")
                        .desired_width(240.0)
                        .char_limit(64),
                );
                ui.label("code valid for");
                ui.add(egui::DragValue::new(&mut self.hours).clamp_range(1..=720).suffix(" h"));
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if ui.add_enabled(!self.new_name.trim().is_empty(), egui::Button::new("Add and create code")).clicked() || (enter && !self.new_name.trim().is_empty()) {
                    add_clicked = true;
                }
            });
            if add_clicked {
                self.add();
            }
            if let Some((good, msg)) = &self.status {
                let color = if *good { egui::Color32::from_rgb(40, 150, 70) } else { egui::Color32::from_rgb(200, 60, 60) };
                ui.colored_label(color, msg);
            }
            ui.separator();

            ui.strong(format!("Employees ({})", self.staff.len()));
            if self.staff.is_empty() {
                ui.label("Nobody yet. Add the first employee above: they get a one-time code, enter it in the app (Server tab) and are ready.");
            }
            let mut action: Option<(char, StaffView)> = None;
            egui::ScrollArea::vertical().auto_shrink([false, true]).show(ui, |ui| {
                egui::Grid::new("staff_grid").striped(true).num_columns(4).spacing([14.0, 6.0]).show(ui, |ui| {
                    ui.strong("Name");
                    ui.strong("Status");
                    ui.strong("Devices");
                    ui.strong("");
                    ui.end_row();
                    for s in &self.staff {
                        ui.label(&s.name);
                        let mut st = s.status().to_string();
                        if let (Some(u), false) = (s.pending_until, s.disabled) {
                            if s.devices == 0 {
                                st = format!("{st} ({})", remaining(u));
                            }
                        }
                        let color = match s.status() {
                            "active" => egui::Color32::from_rgb(40, 150, 70),
                            "disabled" | "code expired" => egui::Color32::from_rgb(200, 60, 60),
                            _ => egui::Color32::from_rgb(190, 130, 20),
                        };
                        ui.colored_label(color, st);
                        ui.label(s.devices.to_string());
                        ui.horizontal(|ui| {
                            if ui.add_enabled(!s.disabled, egui::Button::new("New code")).on_hover_text("A one-time code for another device or a replacement").clicked() {
                                action = Some(('c', s.clone()));
                            }
                            let label = if s.disabled { "Enable" } else { "Disable" };
                            if ui.button(label).on_hover_text("Blocks (or unblocks) all of this person's devices").clicked() {
                                action = Some(('t', s.clone()));
                            }
                            if ui.button("Remove…").clicked() {
                                action = Some(('r', s.clone()));
                            }
                        });
                        ui.end_row();
                    }
                });
            });
            match action {
                Some(('c', s)) => self.new_code(&s),
                Some(('t', s)) => self.toggle(&s),
                Some(('r', s)) => self.confirm_remove = Some((s.id, s.name)),
                _ => {}
            }
        });

        // A kód ablaka: a kód csak itt látszik, bezárás után nem kérdezhető le újra.
        let mut close_popup = false;
        if let Some(p) = &self.popup {
            let mut code = p.code.clone();
            egui::Window::new(format!("One-time code for {}", p.name))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_max_width(520.0);
                    ui.label("Give this code to the employee over a channel you trust (in person, a call, an internal chat). They paste it in the app: Server tab → Connect with a code. It works once and expires on its own.");
                    ui.add(egui::TextEdit::multiline(&mut code).desired_rows(5).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace));
                    ui.small(format!("Valid for about {}. It cannot be shown again; create a new one if it is lost.", remaining(p.expires_unix).replace(" left", "")));
                    ui.horizontal(|ui| {
                        if ui.button("Copy code").clicked() {
                            ui.output_mut(|o| o.copied_text = p.code.clone());
                        }
                        if ui.button("Done").clicked() {
                            close_popup = true;
                        }
                    });
                });
        }
        if close_popup {
            self.popup = None;
        }

        let mut do_remove: Option<(String, String)> = None;
        let mut cancel = false;
        if let Some((id, name)) = &self.confirm_remove {
            egui::Window::new("Remove employee?")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!("{name} and all of their mailboxes (with every stored file) will be deleted. This cannot be undone."));
                    ui.small("To only block someone for now, use Disable instead.");
                    ui.horizontal(|ui| {
                        if ui.button("Remove").clicked() {
                            do_remove = Some((id.clone(), name.clone()));
                        }
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                    });
                });
        }
        if let Some((id, name)) = do_remove {
            self.confirm_remove = None;
            self.remove(&id, &name);
        } else if cancel {
            self.confirm_remove = None;
        }
    }
}

impl eframe::App for AdminApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.show(ctx);
    }
}

/// A `twobsecret-admin` belépési pontja.
pub fn run_admin(dir: PathBuf) -> anyhow::Result<()> {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("2BSecret server administration")
            .with_inner_size([860.0, 620.0])
            .with_min_inner_size([620.0, 420.0]),
        ..Default::default()
    };
    eframe::run_native(
        "2BSecret server administration",
        options,
        Box::new(move |_cc| Box::new(AdminApp::new(dir))),
    )
    .map_err(|e| anyhow::anyhow!(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(app: &mut AdminApp) {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| app.show(ctx));
    }

    #[test]
    fn admin_ui_renders_in_every_state() {
        // nem inicializált könyvtár
        let empty = tempfile::tempdir().unwrap();
        let mut app = AdminApp::new(empty.path().to_path_buf());
        frame(&mut app);

        // inicializált szerver, üres lista
        let d = tempfile::tempdir().unwrap();
        let data = d.path().join("srv");
        server::init(&data, "127.0.0.1:0", "127.0.0.1:7443", None).unwrap();
        let mut app = AdminApp::new(data.clone());
        frame(&mut app);

        // felvétel a felületről: kód-ablak, lista, törlés megerősítése
        app.new_name = "Kiss Anna".into();
        app.add();
        assert!(app.popup.is_some() && app.staff.len() == 1);
        assert!(app.popup.as_ref().unwrap().code.starts_with("2bsrv1:"));
        frame(&mut app);
        app.popup = None;
        // üres név és ismétlődés hibaüzenetet ad
        app.new_name = "  ".into();
        app.add();
        assert!(matches!(app.status, Some((false, _))));
        app.new_name = "kiss anna".into();
        app.add();
        assert!(matches!(app.status, Some((false, _))) && app.staff.len() == 1);
        let s = app.staff[0].clone();
        app.toggle(&s);
        assert!(app.staff[0].disabled);
        frame(&mut app);
        app.toggle(&app.staff[0].clone());
        assert!(!app.staff[0].disabled);
        app.confirm_remove = Some((s.id.clone(), s.name.clone()));
        frame(&mut app);
        app.remove(&s.id, &s.name);
        assert!(app.staff.is_empty());
        frame(&mut app);
    }
}
