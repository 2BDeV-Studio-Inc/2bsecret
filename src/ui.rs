//! A felület váza: fülek, mindig látható jelszómező és állapotsor, útmutató.
//!
//! A műveletek logikája változatlanul a `sharing_ui`, `server_ui` és a `lib.rs`
//! függvényeiben van; ez a modul csak elrendezi őket, és gondoskodik róla, hogy
//! minden hiba és minden siker azonnal, jól láthatóan megjelenjen.

use super::*;

const WARN: egui::Color32 = egui::Color32::from_rgb(220, 140, 0);
const GOOD: egui::Color32 = egui::Color32::from_rgb(60, 170, 90);
const BAD: egui::Color32 = egui::Color32::from_rgb(220, 70, 70);
const INFO: egui::Color32 = egui::Color32::from_rgb(110, 150, 220);

/// Állandó idejű bájtösszehasonlítás (a hossz eltérése azonnal különbség).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Tab {
    Guide,
    Identity,
    Contacts,
    Files,
    Server,
    Settings,
}

/// A felület saját állapota (nem érzékeny adat, kivéve a jelszó-ellenőrző hash-t,
/// amit zárolás törol).
pub(crate) struct UiState {
    pub tab: Tab,
    guide_hu: bool,
    style_applied: bool,
    /// A legutóbb sikeresen ellenőrzött mesterjelszó hash-e (csak memóriában).
    pub pw_check: Option<Zeroizing<Vec<u8>>>,
    history: Vec<String>,
    last_seen: String,
    show_log: bool,
    pub(crate) upd: crate::update_ui::UpdateUi,
    /// 3b: PIN-es feloldás.
    pub(crate) pin: PinUi,
}

/// A PIN-es feloldás felületi állapota. A beírt PIN-ek csak memóriában, zároláskor nullázódnak.
#[derive(Default)]
pub(crate) struct PinUi {
    pub input: Zeroizing<String>,
    pub new: Zeroizing<String>,
    pub new2: Zeroizing<String>,
    /// PIN-nel feloldott identitás (kifejezett objektum; zároláskor és kilépéskor eldobva,
    /// a `Zeroizing` nullázza). A feladatok ennek a klónját kapják `OwnedCredential`-ként.
    pub session: Option<crate::UnlockedIdentity>,
    /// Gyorsítótár: a PIN állapota és a vállalati mód (`None`: újra kell olvasni).
    pub status: Option<(crate::pin::PinStatus, bool)>,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            tab: Tab::Guide,
            guide_hu: false,
            style_applied: false,
            pw_check: None,
            history: Vec::new(),
            last_seen: String::new(),
            show_log: false,
            upd: crate::update_ui::UpdateUi::default(),
            pin: PinUi::default(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Info,
    Ok,
    Warn,
    Err,
}

/// Az állapotüzenet egy sorának súlyossága (a szövegből; az `App::status` sima
/// `String` marad, hogy a meglévő kód és tesztek ne változzanak).
fn classify(line: &str) -> Kind {
    let l = line.to_lowercase();
    const ERR: [&str; 13] = [
        "error", "failed", "could not", "cannot", "can't", "wrong password", "weak",
        "do not match", "does not match", "invalid", "refused", "unexpected", "unlock failed",
    ];
    if ERR.iter().any(|k| l.contains(k)) {
        return Kind::Err;
    }
    const WARN_START: [&str; 10] = [
        "enter ", "select ", "tick ", "import a", "fix ", "cancelled", "type ", "no identity",
        "go to", "warning",
    ];
    if WARN_START.iter().any(|k| l.starts_with(k))
        || l.contains("not verified yet")
        || l.contains("warning:")
        || l.contains("no mailbox")
        || l.contains("no forward secrecy")
    {
        return Kind::Warn;
    }
    if l.trim() == "ready." {
        return Kind::Info;
    }
    Kind::Ok
}

fn kind_color(k: Kind) -> egui::Color32 {
    match k {
        Kind::Err => BAD,
        Kind::Warn => WARN,
        Kind::Ok => GOOD,
        Kind::Info => INFO,
    }
}

fn kind_tag(k: Kind) -> &'static str {
    match k {
        Kind::Err => "PROBLEM",
        Kind::Warn => "NOTE",
        Kind::Ok => "OK",
        Kind::Info => "INFO",
    }
}

fn human_bytes(n: u64) -> String {
    const U: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

/// „Mi hiányzik még" sor egy művelet fölé: csak a hiányzó feltételeket mutatja.
fn needs(ui: &mut egui::Ui, items: &[(&str, bool)]) {
    let missing: Vec<&str> = items.iter().filter(|(_, ok)| !ok).map(|(n, _)| *n).collect();
    if !missing.is_empty() {
        ui.colored_label(WARN, format!("Still needed: {}", missing.join(", ")));
    }
}

fn card<R>(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.add_space(8.0);
    let r = egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::same(10.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(egui::RichText::new(title).strong().size(16.0));
            ui.add_space(4.0);
            add(ui)
        })
        .inner;
    r
}

impl App {
    fn identity_exists(&self) -> bool {
        device_identity_path(&self.device_dir).exists()
    }

    /// Zárolt állapot: van identitás, de a jelszót még nem ellenőriztük. Ilyenkor
    /// csak a felső jelszósáv használható; minden más tiltott és elhalványított.
    /// (Identitás nélkül nincs mit védeni, ott az Identity és a Settings fül kell.)
    pub(crate) fn is_locked(&self) -> bool {
        self.identity_exists() && !self.pw_verified()
    }

    /// A most beírt jelszó másolata az „ellenőrzött" jelzéshez. Nem hash-elünk: a jelszó
    /// ellenőrzését a valódi Argon2-es feloldás végzi, ez csak azt jegyzi meg, hogy az
    /// éppen beírt szöveg az, amelyik már átment rajta. Memóriában marad, zárolásnál
    /// vagy eldobáskor nullázódik.
    fn pw_copy(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.master_password.as_bytes().to_vec())
    }

    /// Feloldva (mesterjelszóval vagy PIN-nel)?
    pub(crate) fn pw_verified(&self) -> bool {
        self.ui_state.pin.session.is_some() || self.master_verified()
    }

    /// Van-e mivel műveletet végezni: PIN-munkamenet, vagy beírt mesterjelszó.
    pub(crate) fn has_credential(&self) -> bool {
        self.ui_state.pin.session.is_some() || !self.master_password.is_empty()
    }

    /// A műveleteknek átadott hitelesítő: PIN-nel feloldva (és nem ellenőrzött mesterjelszó
    /// mellett) a feloldott identitás, különben a beírt mesterjelszó.
    pub(crate) fn op_credential(&self) -> OwnedCredential {
        match &self.ui_state.pin.session {
            Some(u) if !self.master_verified() => OwnedCredential::Unlocked(u.clone()),
            _ => OwnedCredential::Password(self.pw_copy()),
        }
    }

    /// A PIN állapota és a vállalati mód (gyorsítótárból; a kulcstárat nem olvassuk minden képkockán).
    pub(crate) fn pin_state(&mut self) -> (crate::pin::PinStatus, bool) {
        if self.ui_state.pin.status.is_none() {
            let st = if self.identity_exists() { crate::pin::pin_status(&self.device_dir) } else { Default::default() };
            self.ui_state.pin.status = Some((st, crate::mailbox::is_enterprise(&self.device_dir)));
        }
        self.ui_state.pin.status.clone().unwrap_or_default()
    }

    /// Feloldás PIN-nel.
    pub(crate) fn do_pin_unlock(&mut self, ctx: &egui::Context) {
        let pin = Zeroizing::new(self.ui_state.pin.input.trim().to_string());
        self.ui_state.pin.input.zeroize();
        self.ui_state.pin.input.clear();
        let r = crate::pin::unlock_with_pin(&self.device_dir, &pin);
        self.ui_state.pin.status = None;
        match r {
            Ok(unlocked) => {
                self.ui_state.pin.session = Some(unlocked);
                self.refresh_sharing_state();
                self.status = "Unlocked with your PIN.".to_string();
                if self.srv_connected() && !self.srv_busy() {
                    self.start_refresh(ctx);
                }
            }
            Err(e) => {
                self.ui_state.pin.session = None;
                self.status = format!("PIN unlock failed: {e:#}");
            }
        }
    }

    /// PIN beállítása (a fejlécben beírt mesterjelszóval).
    fn do_set_pin(&mut self) {
        if self.ui_state.pin.new.as_str() != self.ui_state.pin.new2.as_str() {
            self.status = "The two PINs do not match.".to_string();
            return;
        }
        if self.master_password.is_empty() {
            self.status = "Type your master password at the top first: setting a PIN needs it.".to_string();
            return;
        }
        let r = crate::pin::set_pin(&self.device_dir, self.master_password.as_bytes(), self.ui_state.pin.new.trim());
        for f in [&mut self.ui_state.pin.new, &mut self.ui_state.pin.new2] {
            f.zeroize();
            f.clear();
        }
        self.ui_state.pin.status = None;
        match r {
            Ok(()) => self.status = "PIN set. Next time you can unlock with it; the master password keeps working too.".to_string(),
            Err(e) => self.status = format!("Could not set the PIN: {e:#}"),
        }
    }

    /// A beírt mesterjelszót ebben a munkamenetben már sikeresen ellenőriztük?
    fn master_verified(&self) -> bool {
        !self.master_password.is_empty()
            && self
                .ui_state
                .pw_check
                .as_ref()
                .is_some_and(|c| ct_eq(c, self.master_password.as_bytes()))
    }

    /// Feloldás: ellenőrzi a jelszót (és hozzáadja az aláíró kulcsokat, ha még
    /// hiányoznak), így az ujjlenyomat és a küldés azonnal használható.
    pub(crate) fn do_unlock(&mut self, ctx: &egui::Context) {
        if !self.identity_exists() {
            self.status = "No identity on this profile yet — create one on the Identity tab first.".to_string();
            return;
        }
        if self.master_password.is_empty() {
            self.status = "Type your master password first (field at the top of the window).".to_string();
            return;
        }
        let res = ensure_signing_keys(&self.device_dir, self.master_password.as_bytes());
        match res {
            Ok(_) => {
                self.ui_state.pw_check = Some(self.pw_copy());
                self.refresh_sharing_state();
                self.status = "Unlocked: the master password is correct.".to_string();
                // 3b: vállalati módban a napi feloldás PIN-nel az alapértelmezett.
                let (pin, company) = self.pin_state();
                if company && !pin.configured && self.srv.policy.pin_allowed() {
                    self.status.push_str(" | Your company uses PIN unlock: set a PIN on the Settings tab for daily use.");
                }
                if self.srv_connected() && !self.srv_busy() {
                    // Csatlakozva a jelszó megvan: töltsük fel az egyszer használatos kulcsokat.
                    self.start_refresh(ctx);
                }
            }
            Err(e) => {
                self.ui_state.pw_check = None;
                self.status = format!("Unlock failed — wrong master password, or the identity is damaged: {e:#}");
            }
        }
    }

    pub(crate) fn draw(&mut self, ctx: &egui::Context) {
        if !self.ui_state.style_applied {
            let mut style = (*ctx.style()).clone();
            style.spacing.button_padding = egui::vec2(10.0, 5.0);
            style.spacing.item_spacing = egui::vec2(8.0, 7.0);
            ctx.set_style(style);
            self.ui_state.style_applied = true;
            // Egy korábbi frissítés maradékai (régi exe, félbemaradt letöltés).
            crate::update::cleanup_leftovers();
        }
        self.server_background(ctx);
        self.update_background(ctx);
        if !self.is_locked() {
            self.take_dropped_files(ctx);
        }
        self.record_status();

        let mut lock_requested = false;
        self.header_panel(ctx, &mut lock_requested);
        self.status_panel(ctx);
        // Az útmutató és az Identity fül zároltan is használható (csak tájékoztat, és
        // ott van az Unlock); a többi fület takarja a zár.
        let locked = self.is_locked() && !matches!(self.ui_state.tab, Tab::Guide | Tab::Identity);
        egui::CentralPanel::default().show(ctx, |ui| {
            let rect = ui.max_rect();
            ui.add_enabled_ui(!locked, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.unknown_sender_ui(ui);
                        match self.ui_state.tab {
                            Tab::Guide => self.guide_tab(ui),
                            Tab::Identity => self.identity_tab(ui, ctx),
                            Tab::Contacts => self.contacts_tab(ui),
                            Tab::Files => self.files_tab(ui),
                            Tab::Server => self.server_tab(ui),
                            Tab::Settings => self.settings_tab(ui),
                        }
                        ui.add_space(20.0);
                    });
            });
            if locked {
                // Szinte átlátszatlan takaró: a tartalom nem olvasható és nem kattintható.
                let veil = ui.visuals().panel_fill.gamma_multiply(0.94);
                ui.painter().rect_filled(rect, 0.0, veil);
                let text_color = ui.visuals().strong_text_color();
                ui.painter().text(
                    rect.center() - egui::vec2(0.0, 14.0),
                    egui::Align2::CENTER_CENTER,
                    "Locked",
                    egui::FontId::proportional(30.0),
                    text_color,
                );
                ui.painter().text(
                    rect.center() + egui::vec2(0.0, 22.0),
                    egui::Align2::CENTER_CENTER,
                    "Type your master password at the top and press Unlock.",
                    egui::FontId::proportional(16.0),
                    text_color,
                );
            }
        });
        // A zárolás a panel felépítése UTÁN fut le, hogy az egui belső
        // állapotának törlése ne érje a még épülő képkockát.
        if lock_requested {
            self.lock(ctx, "Locked: passwords were cleared from memory.");
        }
    }

    fn take_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(path) = dropped.into_iter().find_map(|f| f.path) {
            self.status = format!("Selected (dropped on the window): {}", path.display());
            self.selected_file = Some(path);
            self.metadata_preview.clear();
            self.ui_state.tab = Tab::Files;
        }
    }

    fn record_status(&mut self) {
        if self.status != self.ui_state.last_seen {
            self.ui_state.last_seen = self.status.clone();
            if !self.status.trim().is_empty() {
                self.ui_state.history.push(self.status.clone());
                if self.ui_state.history.len() > 40 {
                    self.ui_state.history.remove(0);
                }
            }
        }
    }

    // ───────────────────────── Fejléc ─────────────────────────

    fn header_panel(&mut self, ctx: &egui::Context, lock_requested: &mut bool) {
        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.heading("2BSecret");
                ui.weak(format!("v{}", env!("CARGO_PKG_VERSION")));
                ui.separator();
                // 3b: ha van PIN, az a napi feloldás; a mesterjelszó mellette marad.
                let (pin, company) = if self.identity_exists() { self.pin_state() } else { Default::default() };
                // 3c: `unlock_min = master_password` mellett a PIN-mező nem jelenik meg.
                let company = company && self.srv.policy.pin_allowed();
                if pin.configured && !self.pw_verified() && self.srv.policy.pin_allowed() {
                    ui.label("PIN:");
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut *self.ui_state.pin.input)
                            .password(true)
                            .hint_text("PIN")
                            .desired_width(90.0),
                    );
                    let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if (ui.button("Unlock with PIN").clicked() || enter) && !self.ui_state.pin.input.is_empty() {
                        self.do_pin_unlock(ctx);
                    }
                    match (pin.remaining, &pin.problem) {
                        (_, Some(p)) => {
                            ui.colored_label(WARN, "PIN not available").on_hover_text(p.as_str());
                        }
                        (Some(n), None) if n < crate::pin::MAX_PIN_FAILS => {
                            ui.colored_label(WARN, format!("{n} attempts left"));
                        }
                        _ => {}
                    }
                    ui.separator();
                    ui.label("or master password:");
                } else {
                    if company
                        && !pin.configured
                        && self.master_verified()
                        && ui.small_button("Set up PIN…").on_hover_text("Your company uses PIN unlock for daily use").clicked()
                    {
                        self.ui_state.tab = Tab::Settings;
                    }
                    ui.label("Master password:");
                }
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut *self.master_password)
                        .password(true)
                        .hint_text("type it here, then Unlock")
                        .desired_width(210.0),
                );
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let clicked = ui
                    .button("Unlock")
                    .on_hover_text("Checks the password and unlocks sending, receiving and invites for this session.")
                    .clicked();
                if enter || clicked {
                    self.do_unlock(ctx);
                }
                if self.ui_state.pin.session.is_some() && !self.master_verified() {
                    ui.colored_label(GOOD, "Unlocked (PIN)");
                } else if self.pw_verified() {
                    ui.colored_label(GOOD, "Unlocked");
                } else if !self.master_password.is_empty() {
                    ui.colored_label(WARN, "typed, not checked yet");
                } else {
                    ui.weak("locked");
                }
                if ui
                    .button("Lock now")
                    .on_hover_text("Clears every password from memory. It also happens automatically after 5 minutes without activity.")
                    .clicked()
                {
                    *lock_requested = true;
                }
            });
            ui.horizontal_wrapped(|ui| {
                let idl = if self.identity_exists() {
                    "Identity".to_string()
                } else {
                    "Identity  (start here)".to_string()
                };
                let tabs = [
                    (Tab::Guide, "Guide".to_string()),
                    (Tab::Identity, idl),
                    (Tab::Contacts, "Contacts".to_string()),
                    (Tab::Files, "Files".to_string()),
                    (Tab::Server, "Server".to_string()),
                    (Tab::Settings, "Settings".to_string()),
                ];
                for (t, label) in tabs {
                    ui.selectable_value(&mut self.ui_state.tab, t, label);
                }
                ui.weak(format!("profile: {}", self.device_dir.display()));
            });
            ui.add_space(2.0);
        });
    }

    // ───────────────────────── Állapotsor ─────────────────────────

    fn status_panel(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.add_space(4.0);
            self.busy_ui(ui);
            let lines: Vec<(Kind, String)> = self
                .status
                .split(" | ")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| (classify(s), s.to_string()))
                .collect();
            let worst = lines.iter().map(|(k, _)| *k).max().unwrap_or(Kind::Info);
            egui::Frame::none()
                .stroke(egui::Stroke::new(1.5_f32, kind_color(worst)))
                .rounding(4.0)
                .inner_margin(egui::Margin::same(6.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::ScrollArea::vertical()
                        .id_source("status_scroll")
                        .max_height(110.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            if lines.is_empty() {
                                ui.weak("Messages about what the program did (successes and problems) appear here.");
                            }
                            for (k, text) in &lines {
                                ui.horizontal_wrapped(|ui| {
                                    ui.colored_label(kind_color(*k), egui::RichText::new(kind_tag(*k)).strong());
                                    ui.label(text);
                                });
                            }
                        });
                });
            ui.horizontal(|ui| {
                if ui.small_button("Copy message").clicked() {
                    let t = self.status.clone();
                    ui.output_mut(|o| o.copied_text = t);
                }
                if ui.small_button("Clear").clicked() {
                    self.status.clear();
                }
                let label = if self.ui_state.show_log { "Hide log" } else { "Show log" };
                if ui.small_button(label).clicked() {
                    self.ui_state.show_log = !self.ui_state.show_log;
                }
            });
            if self.ui_state.show_log {
                egui::ScrollArea::vertical()
                    .id_source("log_scroll")
                    .max_height(120.0)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for m in &self.ui_state.history {
                            ui.horizontal_wrapped(|ui| {
                                for part in m.split(" | ") {
                                    let k = classify(part);
                                    ui.colored_label(kind_color(k), part);
                                }
                            });
                        }
                    });
            }
            ui.add_space(2.0);
        });
    }

    // ───────────────────────── Identitás ─────────────────────────

    fn identity_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Your identity");
        ui.label(
            "Your identity is a set of keys that lives only on this computer. The public half \
             (shared through invites) lets others encrypt for you; the private half never leaves \
             this device and is protected by your master password plus the operating system's \
             credential store.",
        );

        if self.identity_exists() {
            card(ui, "Identity found on this profile", |ui| {
                match self.own_fingerprint.clone() {
                    Some(fp) => {
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Fingerprint:");
                            ui.monospace(format_fingerprint(&fp));
                            if ui.small_button("Copy").clicked() {
                                ui.output_mut(|o| o.copied_text = fp.clone());
                            }
                        });
                    }
                    None => {
                        ui.colored_label(
                            WARN,
                            "The fingerprint is shown after you unlock: type the master password at the top and press Unlock.",
                        );
                    }
                }
                ui.label(format!("Stored in: {}", self.device_dir.display()));
                ui.add_space(4.0);
                if self.pw_verified() {
                    ui.colored_label(GOOD, "You are unlocked. Next: go to the Contacts tab and create your invite.");
                    if ui.button("Go to Contacts").clicked() {
                        self.ui_state.tab = Tab::Contacts;
                    }
                } else {
                    ui.label("Type the master password in the field at the top of the window and press Unlock.");
                    if ui.button("Unlock").clicked() {
                        self.do_unlock(ctx);
                    }
                }
            });
            ui.weak(
                "Lost the master password? It cannot be recovered. Keep an identity backup (Settings tab) \
                 in a safe place.",
            );
            return;
        }

        card(ui, "Create your identity", |ui| {
            ui.label("1. Type a master password in the field at the top of the window.");
            ui.label("2. Repeat it here:");
            ui.horizontal(|ui| {
                ui.label("Confirm password:");
                ui.add(
                    egui::TextEdit::singleline(&mut *self.master_password_confirm)
                        .password(true)
                        .desired_width(220.0),
                );
            });
            // Élő visszajelzés a jelszóról.
            if self.master_password.is_empty() {
                ui.weak("Choose a long passphrase (several random words work well). It is never stored and cannot be recovered.");
            } else if let Err(e) = check_password_strength(self.master_password.as_bytes()) {
                ui.colored_label(WARN, format!("Not strong enough yet: {e}"));
            } else if self.master_password.as_str() != self.master_password_confirm.as_str() {
                ui.colored_label(WARN, "The two passwords do not match yet.");
            } else {
                ui.colored_label(GOOD, "Looks good — you can create the identity.");
            }
            ui.add_space(4.0);
            ui.label("3. Create it:");
            if ui.button("Create my identity").clicked() {
                if self.master_password.is_empty() {
                    self.status = "Enter a master password first (field at the top of the window).".to_string();
                } else if self.master_password.as_str() != self.master_password_confirm.as_str() {
                    self.status = "Passwords do not match — check both fields.".to_string();
                } else if let Err(e) = check_password_strength(self.master_password.as_bytes()) {
                    self.status = format!("Weak password: {e}");
                } else {
                    match generate_device_identity_confirmed(
                        &self.device_dir,
                        self.master_password.as_bytes(),
                        self.master_password_confirm.as_bytes(),
                    ) {
                        Ok(id) => {
                            // Az aláíró kulcsok azonnal kellenek (meghívó, ujjlenyomat).
                            let r = ensure_signing_keys(&self.device_dir, self.master_password.as_bytes());
                            self.master_password_confirm.zeroize();
                            self.master_password_confirm.clear();
                            match r {
                                Ok(_) => {
                                    self.ui_state.pw_check = Some(self.pw_copy());
                                    self.status = format!(
                                        "Identity created [{}] and unlocked. Next: enter your name and create an invite on the Contacts tab.",
                                        id.fingerprint
                                    );
                                    self.ui_state.tab = Tab::Contacts;
                                }
                                Err(e) => {
                                    self.status = format!(
                                        "Identity created [{}], but adding the signing keys failed: {e:#}",
                                        id.fingerprint
                                    );
                                }
                            }
                        }
                        Err(e) => self.status = format!("Generate error: {e:#}"),
                    }
                    self.refresh_sharing_state();
                }
            }
        });
        ui.weak("Already have a backup from another computer? Use Settings → Restore identity from backup.");
    }

    // ───────────────────────── Névjegyek ─────────────────────────

    fn contacts_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Contacts and invites");
        ui.label(
            "An invite is a small file that holds your public keys (and, if you use a server, your \
             mailbox address). Exchange invites once, in any channel. Then compare the safety number \
             on a different channel (a call, in person) so nobody can have swapped an invite on the way.",
        );
        card(ui, "1. My invite", |ui| {
            needs(
                ui,
                &[
                    ("your identity (Identity tab)", self.identity_exists()),
                    ("unlock (PIN or master password, top)", self.pw_verified() || self.has_credential()),
                    ("your name", !self.display_name.trim().is_empty()),
                ],
            );
            self.invite_ui(ui);
            if self.srv_connected() {
                ui.weak("You are connected to a server, so the invite also carries your mailbox (people can send files to you).");
            } else {
                ui.weak("Not connected to a server: the invite holds only your keys. Connect on the Server tab first if you want to receive files through a server.");
            }
        });
        card(ui, "2. My contacts", |ui| {
            self.contacts_ui(ui);
        });
    }

    // ───────────────────────── Fájlok ─────────────────────────

    fn files_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Files");
        card(ui, "1. Choose a file", |ui| {
            ui.horizontal(|ui| {
                if ui.button("Select file…").clicked() {
                    if let Some(p) = FileDialog::new().pick_file() {
                        self.status = format!("Selected: {}", p.display());
                        self.selected_file = Some(p);
                        self.metadata_preview.clear();
                    }
                }
                if ui.button("Select folder…").clicked() {
                    if let Some(p) = FileDialog::new().pick_folder() {
                        self.status = format!("Selected folder: {} (it is packed into one archive, then encrypted for the contacts you tick)", p.display());
                        self.selected_file = Some(p);
                        self.metadata_preview.clear();
                    }
                }
                ui.weak("…or drag a file or folder onto this window.");
            });
            match &self.selected_file {
                Some(p) => {
                    let size = fs::metadata(p).map(|m| human_bytes(m.len())).unwrap_or_else(|_| "unreadable".into());
                    ui.label(format!("Selected: {}  ({size})", p.display()));
                }
                None => {
                    ui.colored_label(WARN, "No file selected yet.");
                }
            }
        });

        card(ui, "2. Send or encrypt for contacts", |ui| {
            ui.label("Tick who should be able to open the file:");
            self.contact_picker_ui(ui);
            self.v8_recipient_warning_ui(ui);
            ui.add_space(4.0);
            let connected = self.srv_connected();
            let any = !self.selected_contacts.is_empty();
            needs(
                ui,
                &[
                    ("a selected file", self.selected_file.is_some()),
                    ("at least one ticked contact", any),
                    ("unlocked (PIN or master password, top)", self.has_credential()),
                ],
            );
            ui.checkbox(
                &mut self.securely_delete_original,
                "Securely delete the original file afterwards (irreversible — overwrites and removes it)",
            );
            ui.add_space(4.0);
            ui.label(egui::RichText::new("Send through your server").strong());
            if !connected {
                ui.colored_label(WARN, "Not connected to a server (Server tab). You can still encrypt to a file below and send that file any way you like.");
            }
            self.server_send_ui(ui);
            self.org_group_send_ui(ui);
            ui.add_space(6.0);
            ui.label(egui::RichText::new("Or: encrypt to a file").strong());
            ui.weak("Creates a .2brecip file next to the original that you can send any way you like. It is not forward-secret.");
            self.encrypt_contacts_ui(ui);
        });

        card(ui, "3. Open a file you received", |ui| {
            ui.label("Select the .2brecip file above, then:");
            needs(
                ui,
                &[
                    ("a selected file", self.selected_file.is_some()),
                    ("unlocked (PIN or master password, top)", self.has_credential()),
                ],
            );
            ui.horizontal(|ui| {
                if ui.button("Decrypt selected file").clicked() {
                    self.decrypt_selected_file(SenderPolicy::ContactsOnly);
                }
                if ui.button("Show metadata").clicked() {
                    match &self.selected_file {
                        Some(path) => match inspect_file(path) {
                            Ok(meta) => self.metadata_preview = meta,
                            Err(e) => {
                                self.metadata_preview = String::new();
                                self.status = format!("Inspect error: {e:#}");
                            }
                        },
                        None => self.status = "Select a file first.".to_string(),
                    }
                }
            });
            ui.weak("Files that arrive through the server are received on the Server tab (Receive button).");
            if !self.metadata_preview.is_empty() {
                ui.add_space(4.0);
                ui.label("Metadata (readable without the password):");
                ui.monospace(&self.metadata_preview);
            }
        });

        egui::CollapsingHeader::new("Advanced: one recipient with a plain public-key file (older method)")
            .default_open(false)
            .show(ui, |ui| {
                ui.label(
                    "No contacts, no signatures: you exchange raw public-key files and encrypt for exactly one \
                     recipient. The newer contacts method above is recommended.",
                );
                ui.horizontal(|ui| {
                    if ui.button("Export my public key").clicked() {
                        match export_public_key(&self.device_dir) {
                            Ok(path) => self.status = format!("Exported public key: {}", path.display()),
                            Err(e) => self.status = format!("Export error: {e:#}"),
                        }
                    }
                    if ui.button("Import recipient public key").clicked() {
                        match import_recipient_public_key(&self.device_dir) {
                            Ok(rec) => {
                                self.loaded_recipient = Some(rec.clone());
                                self.status = format!("Imported recipient fingerprint: {}", rec.fingerprint);
                            }
                            // A mégse gomb nem hiba.
                            Err(e) if e.to_string() == "No file selected" => {}
                            Err(e) => self.status = format!("Import error: {e:#}"),
                        }
                    }
                });
                match &self.loaded_recipient {
                    Some(rec) => ui.label(format!("Current recipient fingerprint: {}", rec.fingerprint)),
                    None => ui.label("Current recipient: none"),
                };
                if ui.button("Encrypt for this recipient").clicked() {
                    match (&self.selected_file, &self.loaded_recipient) {
                        (Some(path), Some(rec)) => {
                            let (path, rec, delete) = (path.clone(), rec.clone(), self.securely_delete_original);
                            self.start_job("Encrypting…", move || JobResult::Encrypted {
                                result: encrypt_for_recipient(&path, &rec, delete),
                                unverified: 0,
                                contacts: false,
                            });
                        }
                        (None, _) => self.status = "Select a file first.".to_string(),
                        (_, None) => self.status = "Import a recipient public key first.".to_string(),
                    }
                }
            });
    }

    // ───────────────────────── Szerver ─────────────────────────

    fn server_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Server (mailbox)");
        ui.label(
            "A server is optional. It only stores encrypted files for a few days, cannot read them and \
             knows no names. With it, a friend can drop a file in your mailbox even when you are offline.",
        );
        if !self.srv_connected() {
            card(ui, "Connect", |ui| {
                ui.label("Whoever runs the server gives you a one-time code that starts with 2bsrv1:. Paste it and press Connect.");
            });
        }
        card(ui, if self.srv_connected() { "Your mailbox" } else { "Code" }, |ui| {
            self.server_connect_ui(ui);
        });
        if self.srv_connected() {
            card(ui, "One-time keys (forward secrecy)", |ui| {
                let n = local_prekey_count(&self.device_dir);
                ui.label(format!("One-time keys held on this computer: {n}"));
                ui.weak(
                    "Senders take one one-time key per file. It is deleted after you open the file, so a later \
                     leak of your keys cannot open that file. New keys are published automatically while you \
                     are unlocked and press Check mailbox now (or leave automatic checking on).",
                );
                if !self.has_credential() {
                    ui.colored_label(WARN, "Unlock (PIN or master password, top) so that keys can be published.");
                } else if n == 0 {
                    ui.colored_label(WARN, "None yet: press Check mailbox now above to publish a batch.");
                }
            });
        }
    }

    // ───────────────────────── Beállítások ─────────────────────────

    /// 3b: PIN beállítása, cseréje, kikapcsolása.
    fn pin_card(&mut self, ui: &mut egui::Ui) {
        if !self.identity_exists() {
            ui.weak("Create your identity first (Identity tab).");
            return;
        }
        let (pin, company) = self.pin_state();
        if !self.srv.policy.pin_allowed() {
            ui.colored_label(
                WARN,
                "Your company's policy allows only the master password for unlocking: PIN unlock is disabled. \
                 An existing PIN is kept and works again if the policy changes.",
            );
            if pin.configured && ui.button("Turn off PIN").clicked() {
                match crate::pin::remove_pin(&self.device_dir) {
                    Ok(()) => self.status = "PIN turned off.".to_string(),
                    Err(e) => self.status = format!("Could not turn off the PIN: {e:#}"),
                }
                self.ui_state.pin.status = None;
            }
            return;
        }
        if company {
            ui.label("Your company uses PIN unlock for daily use. The master password keeps working, and you need it to set or change the PIN.");
        } else {
            ui.label("Optional: unlock with a short PIN instead of the master password. The master password keeps working.");
        }
        ui.weak(format!(
            "At least {} digits; easy patterns (123456, 000000, 121212) are refused. After {} wrong PINs the PIN is erased and \
             you unlock with the master password. The PIN only works on this computer and user account: part of its key \
             is kept in the operating system's key store.",
            crate::pin::MIN_PIN_DIGITS,
            crate::pin::MAX_PIN_FAILS
        ));
        match (&pin.problem, pin.configured, pin.remaining) {
            (Some(p), _, _) => {
                ui.colored_label(WARN, format!("PIN unlock is not available: {p}"));
            }
            (None, true, Some(n)) => {
                ui.colored_label(GOOD, format!("PIN is set ({n} of {} attempts left).", crate::pin::MAX_PIN_FAILS));
            }
            (None, false, _) => {
                ui.label("No PIN is set on this device.");
            }
            _ => {}
        }
        ui.horizontal(|ui| {
            ui.label(if pin.configured { "New PIN:" } else { "PIN:" });
            ui.add(egui::TextEdit::singleline(&mut *self.ui_state.pin.new).password(true).desired_width(110.0));
            ui.label("Again:");
            ui.add(egui::TextEdit::singleline(&mut *self.ui_state.pin.new2).password(true).desired_width(110.0));
        });
        if let Err(e) = crate::pin::check_pin_rules(self.ui_state.pin.new.trim()) {
            if !self.ui_state.pin.new.is_empty() {
                ui.colored_label(WARN, format!("{e}"));
            }
        }
        ui.horizontal(|ui| {
            let label = if pin.configured { "Change PIN" } else { "Set PIN" };
            if ui
                .add_enabled(!self.ui_state.pin.new.is_empty(), egui::Button::new(label))
                .on_hover_text("Uses the master password typed at the top of the window")
                .clicked()
            {
                self.do_set_pin();
            }
            if pin.configured && ui.button("Turn off PIN").clicked() {
                match crate::pin::remove_pin(&self.device_dir) {
                    Ok(()) => self.status = "PIN turned off: unlock with the master password.".to_string(),
                    Err(e) => self.status = format!("Could not turn off the PIN: {e:#}"),
                }
                self.ui_state.pin.status = None;
            }
        });
    }

    fn settings_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Settings");
        card(ui, "Updates", |ui| {
            self.updates_card(ui);
        });
        card(ui, "PIN unlock", |ui| {
            self.pin_card(ui);
        });
        card(ui, "Change master password", |ui| {
            ui.label("Uses the password typed at the top of the window as your current one. Your keys and fingerprint stay the same.");
            ui.horizontal(|ui| {
                ui.label("New password:");
                ui.add(
                    egui::TextEdit::singleline(&mut *self.rotate_new_password)
                        .password(true)
                        .desired_width(220.0),
                );
            });
            ui.horizontal(|ui| {
                ui.label("Confirm new password:");
                ui.add(
                    egui::TextEdit::singleline(&mut *self.rotate_new_password_confirm)
                        .password(true)
                        .desired_width(220.0),
                );
            });
            if ui.button("Change master password").clicked() {
                if self.master_password.is_empty() {
                    self.status = "Enter your current master password first (field at the top).".to_string();
                } else if self.rotate_new_password.as_str() != self.rotate_new_password_confirm.as_str() {
                    self.status = "The new passwords do not match — check both fields.".to_string();
                } else if let Err(e) = check_password_strength(self.rotate_new_password.as_bytes()) {
                    self.status = format!("Weak new password: {e}");
                } else {
                    match change_master_password(
                        &self.device_dir,
                        self.master_password.as_bytes(),
                        self.rotate_new_password.as_bytes(),
                        self.rotate_new_password_confirm.as_bytes(),
                    ) {
                        Ok(()) => {
                            self.status = "Master password changed. Type the new password at the top and press Unlock.".to_string();
                            self.master_password.zeroize();
                            self.master_password.clear();
                            self.rotate_new_password.zeroize();
                            self.rotate_new_password.clear();
                            self.rotate_new_password_confirm.zeroize();
                            self.rotate_new_password_confirm.clear();
                            self.ui_state.pw_check = None;
                        }
                        Err(e) => self.status = format!("Password change error: {e:#}"),
                    }
                }
            }
        });

        card(ui, "Identity backup", |ui| {
            ui.label(
                "Your private key is bound to this computer's credential store, so identity.json alone cannot \
                 be restored after a reinstall. Make a password-protected backup and keep it somewhere safe. \
                 Use a backup password that differs from your master password.",
            );
            ui.horizontal(|ui| {
                ui.label("Backup password:");
                ui.add(
                    egui::TextEdit::singleline(&mut *self.backup_password)
                        .password(true)
                        .desired_width(220.0),
                );
            });
            ui.horizontal(|ui| {
                ui.label("Confirm backup password:");
                ui.add(
                    egui::TextEdit::singleline(&mut *self.backup_password_confirm)
                        .password(true)
                        .desired_width(220.0),
                );
            });
            ui.horizontal(|ui| {
                if ui.button("Export identity backup…").clicked() {
                    if self.master_password.is_empty() {
                        self.status = "Enter your current master password first (field at the top).".to_string();
                    } else if self.backup_password.as_str() != self.backup_password_confirm.as_str() {
                        self.status = "Backup passwords do not match — check both fields.".to_string();
                    } else if let Err(e) = check_password_strength(self.backup_password.as_bytes()) {
                        self.status = format!("Weak backup password: {e}");
                    } else if let Some(path) = FileDialog::new()
                        .add_filter("2BSecret identity backup", &["2bbackup"])
                        .set_file_name("2bsecret-identity.2bbackup")
                        .save_file()
                    {
                        let path = ensure_ext(path, "2bbackup");
                        match export_identity_backup(
                            &self.device_dir,
                            self.master_password.as_bytes(),
                            self.backup_password.as_bytes(),
                            &path,
                        ) {
                            Ok(()) => self.status = format!("Backup written and verified: {}", path.display()),
                            Err(e) => self.status = format!("Backup error: {e:#}"),
                        }
                    }
                }
                if ui.button("Restore identity from backup…").clicked() {
                    if self.backup_password.is_empty() {
                        self.status = "Enter the backup password first.".to_string();
                    } else if self.master_password.is_empty() {
                        self.status = "Enter the NEW master password at the top (and confirm it on the Identity tab): it will protect the restored identity on this device.".to_string();
                    } else if self.master_password.as_str() != self.master_password_confirm.as_str() {
                        self.status = "Passwords do not match — type the new master password at the top and repeat it in the Confirm field on the Identity tab.".to_string();
                    } else if let Err(e) = check_password_strength(self.master_password.as_bytes()) {
                        self.status = format!("Weak password: {e}");
                    } else if let Some(path) = FileDialog::new().pick_file() {
                        match restore_identity_from_backup(
                            &self.device_dir,
                            &path,
                            self.backup_password.as_bytes(),
                            self.master_password.as_bytes(),
                        ) {
                            Ok(id) => self.status = format!("Identity restored [{}]", id.fingerprint),
                            Err(e) => self.status = format!("Restore error: {e:#}"),
                        }
                        self.refresh_sharing_state();
                    }
                }
            });
            ui.weak("To restore on a computer without an identity: type the NEW master password at the top, repeat it in the Confirm field on the Identity tab, fill in the backup password above, then press Restore.");
        });

        card(ui, "About this installation", |ui| {
            ui.label(format!("Version: {}", env!("CARGO_PKG_VERSION")));
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("Profile folder: {}", self.device_dir.display()));
                if ui.small_button("Copy").clicked() {
                    let p = self.device_dir.display().to_string();
                    ui.output_mut(|o| o.copied_text = p);
                }
            });
            ui.label(format!("One-time keys on this computer: {}", local_prekey_count(&self.device_dir)));
            ui.weak(
                "Passwords live only in memory and are cleared by Lock now or after 5 minutes of inactivity. \
                 To run a second, separate profile on the same computer (e.g. to test), start the program \
                 with a different XDG_DATA_HOME (Linux) or user account.",
            );
        });
    }

    // ───────────────────────── Útmutató ─────────────────────────

    fn guide_tab(&mut self, ui: &mut egui::Ui) {
        let hu = self.ui_state.guide_hu;
        let t = move |en: &'static str, hu_text: &'static str| -> &'static str {
            if hu {
                hu_text
            } else {
                en
            }
        };
        ui.horizontal(|ui| {
            ui.heading(t("Welcome to 2BSecret", "Üdv a 2BSecretben"));
            ui.selectable_value(&mut self.ui_state.guide_hu, false, "English");
            ui.selectable_value(&mut self.ui_state.guide_hu, true, "Magyar");
        });
        ui.label(t(
            "2BSecret encrypts files so that only the people you choose can open them. Everything is \
             encrypted on your computer; nothing about your files or contacts is ever sent anywhere \
             unencrypted. This page explains the steps. You can come back to it any time.",
            "A 2BSecret úgy titkosítja a fájlokat, hogy csak az általad kiválasztott emberek nyithassák meg. \
             Minden a te gépeden titkosítódik; a fájljaidról és az ismerőseidről semmi nem megy ki \
             titkosítatlanul. Ez az oldal végigvezet a lépéseken, bármikor visszatérhetsz ide.",
        ));

        // ── Haladás ──
        let has_identity = self.identity_exists();
        let steps: Vec<(bool, &'static str, Tab)> = vec![
            (has_identity, t("Create your identity", "Hozd létre az identitásod"), Tab::Identity),
            (self.pw_verified(), t("Unlock with your master password (top of the window, then press Unlock)", "Told fel a mesterjelszóval (az ablak tetején, majd nyomd meg az Unlock gombot)"), Tab::Guide),
            (!self.display_name.trim().is_empty(), t("Enter your name", "Írd be a neved"), Tab::Contacts),
            (self.srv_connected(), t("Connect to a server (optional, for sending/receiving without passing files around)", "Csatlakozz egy szerverhez (opcionális, a fájlok kézi átadása nélküli küldéshez/fogadáshoz)"), Tab::Server),
            (!self.contacts.is_empty(), t("Add a contact: swap invites", "Adj hozzá egy ismerőst: cseréljetek meghívót"), Tab::Contacts),
            (self.contacts.iter().any(|c| c.verified), t("Verify a contact's safety number", "Ellenőrizd egy ismerős biztonsági számát"), Tab::Contacts),
            (local_prekey_count(&self.device_dir) > 0, t("Have one-time keys ready (needed to receive forward-secret files)", "Legyenek egyszer használatos kulcsaid (az előre-titkos fájlok fogadásához)"), Tab::Server),
        ];
        card(ui, t("Your progress", "Haladásod"), |ui| {
            let mut goto: Option<Tab> = None;
            for (done, label, tab) in &steps {
                ui.horizontal(|ui| {
                    if *done {
                        ui.colored_label(GOOD, "[x]");
                    } else {
                        ui.colored_label(WARN, "[ ]");
                    }
                    ui.label(*label);
                    if !*done && *tab != Tab::Guide && ui.small_button(t("Go", "Ugrás")).clicked() {
                        goto = Some(*tab);
                    }
                });
            }
            if let Some(tb) = goto {
                self.ui_state.tab = tb;
            }
        });

        // ── Gyorstalpaló ──
        egui::CollapsingHeader::new(t("Quick start: send a file to a friend", "Gyorstalpaló: fájl küldése egy ismerősnek"))
            .default_open(true)
            .show(ui, |ui| {
                for s in [
                    t(
                        "1. Identity tab: type a master password in the field at the top, repeat it, press Create my identity. Choose a long passphrase; it cannot be recovered.",
                        "1. Identity fül: írj be egy mesterjelszót a felül lévő mezőbe, ismételd meg, nyomd meg a Create my identity gombot. Hosszú jelmondatot válassz; nem állítható vissza.",
                    ),
                    t(
                        "2. Contacts tab: enter your name and press Create my invite. Save the file and send it to your friend (any channel).",
                        "2. Contacts fül: írd be a neved és nyomd meg a Create my invite gombot. Mentsd el a fájlt, és küldd el az ismerősödnek (bármilyen csatornán).",
                    ),
                    t(
                        "3. Your friend does the same and sends you theirs. Press Import an invite and pick their file.",
                        "3. Az ismerősöd ugyanezt csinálja, és elküldi a sajátját. Nyomd meg az Import an invite gombot, és válaszd ki a fájlját.",
                    ),
                    t(
                        "4. Press Safety number next to the contact. Compare the digits with your friend over a call or in person. If they are identical, press They match.",
                        "4. Nyomd meg a névjegy melletti Safety number gombot. Hasonlítsátok össze a számjegyeket telefonon vagy személyesen. Ha azonosak, nyomd meg a They match gombot.",
                    ),
                    t(
                        "5. Files tab: choose a file, tick your friend, press Encrypt for selected contacts. Send the resulting .2brecip file.",
                        "5. Files fül: válassz egy fájlt, pipáld be az ismerősödet, nyomd meg az Encrypt for selected contacts gombot. A kapott .2brecip fájlt küldd el.",
                    ),
                    t(
                        "6. The friend opens it on the Files tab: select the .2brecip file, press Decrypt selected file.",
                        "6. Az ismerősöd a Files fülön nyitja meg: kiválasztja a .2brecip fájlt, megnyomja a Decrypt selected file gombot.",
                    ),
                ] {
                    ui.label(s);
                }
            });

        egui::CollapsingHeader::new(t("Using a server (no files passed by hand)", "Szerver használata (kézi fájlátadás nélkül)"))
            .default_open(false)
            .show(ui, |ui| {
                for s in [
                    t(
                        "A. The server operator creates one-time codes (the server runs separately: twobsecret-server init / enroll / run) and gives each person one code.",
                        "A. A szerver üzemeltetője egyszer használatos kódokat készít (a szerver külön fut: twobsecret-server init / enroll / run), és mindenkinek ad egyet.",
                    ),
                    t(
                        "B. Server tab: paste the code and press Connect. You now have a mailbox. Invites you create from now on contain it.",
                        "B. Server fül: illeszd be a kódot és nyomd meg a Connect gombot. Ettől van postaládád. A mostantól készített meghívók tartalmazzák.",
                    ),
                    t(
                        "C. Unlock (top), then press Check mailbox now. This publishes one-time keys, so others can send you forward-secret files.",
                        "C. Told fel (felül), majd nyomd meg a Check mailbox now gombot. Ez feltölti az egyszer használatos kulcsokat, hogy mások előre-titkos fájlokat küldhessenek neked.",
                    ),
                    t(
                        "D. Swap invites as above. Contacts whose invite has a mailbox show [can receive via server].",
                        "D. Cseréljetek meghívót a fentiek szerint. Azok a névjegyek, akiknek a meghívója postaládát tartalmaz, [can receive via server] jelzést kapnak.",
                    ),
                    t(
                        "E. Files tab: choose a file, tick the contact, press Send selected file to selected contacts.",
                        "E. Files fül: válassz fájlt, pipáld be az ismerőst, nyomd meg a Send selected file to selected contacts gombot.",
                    ),
                    t(
                        "F. The receiver: Server tab → Check mailbox now → Receive next to the file. It is decrypted and saved into the Downloads folder (changeable).",
                        "F. A fogadó: Server fül → Check mailbox now → Receive a fájl mellett. Visszafejtve a Letöltések mappába kerül (módosítható).",
                    ),
                ] {
                    ui.label(s);
                }
            });

        egui::CollapsingHeader::new(t("What does each tab do?", "Melyik fül mire való?"))
            .default_open(false)
            .show(ui, |ui| {
                for (name, en, hu_text) in [
                    ("Identity", "Create your keys once; shows your fingerprint.", "A kulcsaid egyszeri létrehozása; itt látod az ujjlenyomatod."),
                    ("Contacts", "Your name, your invite, imported contacts, safety numbers.", "A neved, a meghívód, az importált névjegyek, biztonsági számok."),
                    ("Files", "Choose a file; send, encrypt, decrypt, inspect.", "Fájlválasztás; küldés, titkosítás, visszafejtés, vizsgálat."),
                    ("Server", "Connect to a mailbox server, receive files, manage invites you issued, one-time keys.", "Csatlakozás postaláda-szerverhez, fájlfogadás, kiadott meghívók kezelése, egyszer használatos kulcsok."),
                    ("Settings", "Change the master password, identity backup and restore, info about this installation.", "Mesterjelszó-csere, identitás mentése és visszaállítása, információ a telepítésről."),
                ] {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(name);
                        ui.label(t(en, hu_text));
                    });
                }
                ui.label(t(
                    "The bar at the top always shows the master password field; the bar at the bottom always shows what the program just did (green = done, amber = needs your attention, red = problem).",
                    "A felső sáv mindig mutatja a mesterjelszó mezőt; az alsó sáv mindig megmutatja, mit csinált épp a program (zöld = kész, borostyán = figyelmet kér, piros = hiba).",
                ));
            });

        egui::CollapsingHeader::new(t("Safety number and forward secrecy in two minutes", "Biztonsági szám és előre-titkosság két percben"))
            .default_open(false)
            .show(ui, |ui| {
                ui.label(t(
                    "Safety number: both of you see the same 60 digits if (and only if) you really hold each other's invite. Compare them on a different channel than the one you used for the invite. If they differ, someone tampered with it: do not trust that contact.",
                    "Biztonsági szám: mindketten ugyanazt a 60 számjegyet látjátok, ha (és csak akkor) valóban egymás meghívója van nálatok. Hasonlítsátok össze egy másik csatornán, mint amin a meghívót kaptátok. Ha eltér, valaki módosította: ne bízz abban a névjegyben.",
                ));
                ui.label(t(
                    "Forward secrecy (Required, the default): each file is locked to a one-time key that the receiver deletes right after opening it. Even if your keys leak later, that file stays closed. The price: the file can be opened only once, you get no copy for yourself, and the receiver must have published one-time keys (Server tab).",
                    "Előre-titkosság (Required, az alapértelmezés): minden fájl egy egyszer használatos kulcsra van zárva, amit a fogadó a megnyitás után azonnal töröl. Ha később a kulcsaid kiszivárognak is, az a fájl zárva marad. Az ára: a fájl csak egyszer nyitható meg, magadnak nem marad másolat, és a fogadónak közzé kell tennie egyszer használatos kulcsokat (Server fül).",
                ));
            });

        egui::CollapsingHeader::new(t("Messages and what to do", "Üzenetek és teendők"))
            .default_open(false)
            .show(ui, |ui| {
                for (msg, en, hu_text) in [
                    ("…has no one-time key / skipped", "The receiver has not published one-time keys yet. They must unlock, connect and press Check mailbox now. Or set Forward secrecy to Preferred/Off.", "A fogadó még nem tett közzé egyszer használatos kulcsot. Oldja fel, csatlakozzon, és nyomja meg a Check mailbox now gombot. Vagy állítsd az Forward secrecy-t Preferred/Off-ra."),
                    ("Unlock failed / wrong password", "The master password is wrong (it is case sensitive), or you are on a different profile.", "Rossz a mesterjelszó (kis- és nagybetű számít), vagy másik profilon vagy."),
                    ("The sender is not in your contacts", "You received a file from someone whose invite you have not imported. Add them (after comparing the fingerprint) or decrypt once.", "Olyantól kaptál fájlt, akinek nem importáltad a meghívóját. Add hozzá (az ujjlenyomat összevetése után), vagy fejtsd vissza egyszer."),
                    ("Invite error", "Read the message in the bar below: usually the password, the name or a file name that already exists.", "Olvasd el az alsó sáv üzenetét: általában a jelszó, a név vagy egy már létező fájlnév a ludas."),
                    ("Connect error", "The code is used up, expired, or the server is not running / reachable. Ask for a new code.", "A kód elhasznált vagy lejárt, esetleg a szerver nem fut / nem érhető el. Kérj új kódot."),
                    ("this file can NOT be opened again", "Normal for forward-secret files: the one-time key was erased on purpose. Keep the decrypted copy.", "Előre-titkos fájlnál ez a normális: az egyszer használatos kulcs szándékosan törlődött. Őrizd meg a visszafejtett másolatot."),
                ] {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(WARN, msg);
                        ui.label(t(en, hu_text));
                    });
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phase0_tests::{keystore_available, KEYSTORE_LOCK};

    fn frame(app: &mut App) {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| app.draw(ctx));
    }

    #[test]
    fn classification_of_messages() {
        assert!(classify("Weak password: too short") == Kind::Err);
        assert!(classify("Invite error: boom") == Kind::Err);
        assert!(classify("FAILED for Bob: no one-time key") == Kind::Err);
        assert!(classify("Unlocked: the master password is correct.") == Kind::Ok);
        assert!(classify("Enter the master password first") == Kind::Warn);
        assert!(classify("Select a file first.") == Kind::Warn);
        assert!(classify("delivered to Bob (forward secret)") == Kind::Ok);
        assert!(classify("Ready.") == Kind::Info);
    }

    #[test]
    fn ensure_extension_is_added_only_when_missing() {
        assert_eq!(ensure_ext(PathBuf::from("/x/alice"), "2binvite"), PathBuf::from("/x/alice.2binvite"));
        assert_eq!(ensure_ext(PathBuf::from("/x/a.2binvite"), "2binvite"), PathBuf::from("/x/a.2binvite"));
    }

    #[test]
    fn constant_time_compare_behaves_like_equality() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }

    /// Személyes módban 64-nél több címzettnél a Fájlok fülön, a küldés gombjai előtt megjelenik, hogy
    /// minden címzettnek 0.9.0 vagy újabb kell; 64-ig, és ha minden címzett a cégkönyvtárból jön, nem.
    /// Kulcstár nem kell.
    #[test]
    fn files_tab_warns_about_v8_above_64_recipients_in_personal_mode() {
        use crate::sharing_ui::tests::{drawn_text, plain_contact};
        let root = tempfile::tempdir().unwrap();
        let mut app = App::default();
        app.device_dir = root.path().join("dev");
        app.contacts = (0..70).map(plain_contact).collect();
        let select = |app: &mut App, n: usize| {
            app.selected_contacts = app.contacts.iter().take(n).map(|c| c.fingerprint.clone()).collect();
        };
        let warned = |app: &mut App| {
            let text = drawn_text(app, |app, ui| app.files_tab(ui));
            assert!(text.contains("Send selected file to selected contacts"), "the Files tab was drawn");
            let pos = text.find("needs 2BSecret 0.9.0 or newer");
            if let Some(p) = pos {
                // a figyelmeztetés a küldés gombja előtt áll
                assert!(p < text.find("Send selected file to selected contacts").unwrap());
            }
            pos.is_some()
        };
        app.include_self = false;
        select(&mut app, 64);
        assert!(!warned(&mut app), "64 recipients: v6, no warning");
        select(&mut app, 65);
        assert!(warned(&mut app), "65 recipients: v8 warning");
        let text = drawn_text(&mut app, |app, ui| app.files_tab(ui));
        assert!(text.contains("65 recipients (more than 64)"), "{text}");
        // 64 kijelölt + saját példány = 65
        select(&mut app, 64);
        app.include_self = true;
        assert!(warned(&mut app));
        // a saját ujjlenyomat kijelölve nem számít külön címzettnek
        app.include_self = false;
        select(&mut app, 65);
        app.own_fingerprint = Some(app.contacts[0].fingerprint.clone());
        assert!(!warned(&mut app));
        app.own_fingerprint = None;
        // csak cégkönyvtárbeli címzettek: nincs figyelmeztetés (a könyvtárban csak 0.9.0+ eszköz van);
        // egy könyvtáron kívüli névjegy is elég a figyelmeztetéshez
        assert!(App::v8_warning_text(200, false).is_none());
        assert!(App::v8_warning_text(65, true).is_some() && App::v8_warning_text(64, true).is_none());
    }

    #[test]
    fn every_tab_renders_in_every_state() {
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let mut app = App::default();
        app.device_dir = root.path().join("dev");
        app.refresh_sharing_state();
        app.refresh_server_state();
        let tabs = [Tab::Guide, Tab::Identity, Tab::Contacts, Tab::Files, Tab::Server, Tab::Settings];
        // nincs identitás
        for t in tabs {
            app.ui_state.tab = t;
            app.status = "PROBLEM | Something failed | Enter x".into();
            frame(&mut app);
        }
        // identitással, feloldva
        let pw = b"correct horse battery staple 42";
        generate_device_identity(&app.device_dir, pw).unwrap();
        app.master_password = Zeroizing::new("correct horse battery staple 42".to_string());
        let ctx = egui::Context::default();
        app.do_unlock(&ctx);
        assert!(app.pw_verified(), "{}", app.status);
        assert!(app.own_fingerprint.is_some());
        for t in tabs {
            app.ui_state.tab = t;
            app.ui_state.guide_hu = t == Tab::Guide;
            frame(&mut app);
        }
        // rossz jelszó
        app.master_password = Zeroizing::new("wrong password wrong password 1".to_string());
        app.do_unlock(&ctx);
        assert!(!app.pw_verified());
        assert!(app.status.contains("Unlock failed"), "{}", app.status);
        // zárolás törli az ellenőrzést
        app.master_password = Zeroizing::new("correct horse battery staple 42".to_string());
        app.do_unlock(&ctx);
        assert!(app.pw_verified());
        assert!(!app.is_locked());
        app.lock(&ctx, "test");
        assert!(!app.pw_verified());
        assert!(app.is_locked());
        frame(&mut app);
        app.ui_state.show_log = true;
        frame(&mut app);

        // 3b: PIN beállítása a Settings fülön (mesterjelszóval), feloldás PIN-nel, zárolás.
        app.ui_state.tab = Tab::Settings;
        frame(&mut app);
        *app.ui_state.pin.new = "135790".into();
        *app.ui_state.pin.new2 = "135790".into();
        app.do_set_pin();
        assert!(app.status.contains("Type your master password"), "{}", app.status);
        app.master_password = Zeroizing::new("correct horse battery staple 42".to_string());
        *app.ui_state.pin.new = "123456".into();
        *app.ui_state.pin.new2 = "123456".into();
        frame(&mut app);
        app.do_set_pin();
        assert!(app.status.contains("Could not set the PIN"), "{}", app.status);
        *app.ui_state.pin.new = "135790".into();
        *app.ui_state.pin.new2 = "135790".into();
        app.do_set_pin();
        assert!(app.status.starts_with("PIN set"), "{}", app.status);
        assert!(app.ui_state.pin.new.is_empty());
        app.lock(&ctx, "test");
        for t in tabs {
            app.ui_state.tab = t;
            frame(&mut app); // fejléc PIN-mezővel
        }
        *app.ui_state.pin.input = "246813".into();
        app.do_pin_unlock(&ctx);
        assert!(app.status.contains("attempts left") && !app.pw_verified(), "{}", app.status);
        frame(&mut app); // „N attempts left”
        *app.ui_state.pin.input = "135790".into();
        app.do_pin_unlock(&ctx);
        assert!(app.pw_verified() && app.has_credential(), "{}", app.status);
        assert!(matches!(app.op_credential(), OwnedCredential::Unlocked(_)), "PIN session passes the unlocked identity");
        // Rejtett globális állapot nincs: a nyilvános, jelszót váró API üres jelszóval továbbra is hibát ad.
        assert!(crate::ensure_signing_keys(&app.device_dir, b"").is_err());
        // Tétlenség: 5 perc után a beírt jelszavak mennek, a feloldott kulcs marad; 15 perc után az is.
        app.master_password = Zeroizing::new("typed but not used".to_string());
        app.last_activity = std::time::Instant::now() - AUTO_LOCK_AFTER - std::time::Duration::from_secs(1);
        app.idle_check(&ctx, false);
        assert!(app.master_password.is_empty() && app.ui_state.pin.session.is_some());
        app.last_activity = std::time::Instant::now() - crate::PIN_SESSION_IDLE - std::time::Duration::from_secs(1);
        app.idle_check(&ctx, false);
        assert!(app.ui_state.pin.session.is_none() && app.status.contains("15 minutes"), "{}", app.status);
        *app.ui_state.pin.input = "135790".into();
        app.do_pin_unlock(&ctx);
        assert!(app.ui_state.pin.session.is_some(), "{}", app.status);
        assert!(app.ui_state.pin.input.is_empty());
        for t in tabs {
            app.ui_state.tab = t;
            frame(&mut app);
        }
        app.lock(&ctx, "test");
        assert!(!app.pw_verified() && !app.has_credential());
        assert!(app.ui_state.pin.session.is_none());
        crate::pin::remove_pin(&app.device_dir).unwrap();
        app.ui_state.pin.status = None;
        frame(&mut app);
    }
}
