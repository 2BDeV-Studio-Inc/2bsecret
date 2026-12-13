//! A szerver-adminisztrációs felület (vállalati mód): dolgozók felvétele, egyszer használatos
//! kód kiadása, letiltás, törlés (1. fázis), valamint a cégkulcs, az eszközök jóváhagyása és a
//! cégkönyvtár aláírása (2. fázis), és az aláírt házirend (3c). A `twobsecret-admin` program használja.
//!
//! A felület a szerver adatkönyvtárával dolgozik (ugyanazon a gépen, vagy egy oda mutató
//! mappán). Aki az adatkönyvtárhoz írási joggal fér hozzá, az a rendszergazda: ennek védelme
//! az operációs rendszer fájljogosultságaira van bízva (a könyvtár legyen csak a szerver
//! üzemeltetőjéé).

use crate::server::{self, org, staff, twofa};
use eframe::egui;
use crate::org::RevokedCert;
use crate::org::policy::{FsPolicy, PolicySettings, UnknownSender, UnlockMin};
use org::{DeviceState, DeviceView, DirectoryInfo, PolicyInfo};
use staff::StaffView;
use zeroize::Zeroizing;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const REFRESH: Duration = Duration::from_secs(4);
/// Az admin (cég) jelszó ennyi tétlenség után törlődik a memóriából.
const ORG_PW_IDLE: Duration = Duration::from_secs(5 * 60);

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
    // ── 2. fázis: cégkulcs és cégkönyvtár ──
    org_fp: Result<Option<String>, String>,
    devices: Vec<DeviceView>,
    dir_info: Result<Option<DirectoryInfo>, String>,
    org_pw: Zeroizing<String>,
    org_pw2: Zeroizing<String>,
    org_pw_used: Option<Instant>,
    confirm_approve: Option<DeviceView>,
    confirm_revoke: Option<DeviceView>,
    revocations: Vec<RevokedCert>,
    // ── 3a: TOTP ──
    totp_required: bool,
    /// Dolgozónként a kétlépcsős belépés állapota.
    twofa: std::collections::HashMap<String, twofa::TwoFaState>,
    confirm_reset_2fa: Option<(String, String)>,
    // ── 3c: aláírt házirend ──
    policy_info: Result<Option<PolicyInfo>, String>,
    /// Szerkesztés alatt álló házirend (`None`: nem szerkesztünk).
    policy_draft: Option<PolicySettings>,
    /// Aláírás előtti összefoglaló (a változások listája).
    confirm_policy: Option<Vec<String>>,
    /// A rövidebb megőrzés miatt törlődő üzenetek (darab, bájt) az összefoglalóhoz.
    policy_expiring: (usize, u64),
    /// Az admin kifejezetten tudomásul vette a törlést (enélkül nem írható alá).
    policy_delete_ack: bool,
    // ── 3d: a cégkulcs helye, távoli mód ──
    /// A titkos cégkulcs a szerver adatkönyvtárában van-e.
    key_on_server: bool,
    /// A kiexportált kulcsfájl útvonala (ha a kulcs már nincs a szerveren).
    org_key_file: String,
    remote: Option<server::admin::RemoteStatus>,
    confirm_role: Option<StaffView>,
}

/// A kulcsforrás: a kiexportált fájl, vagy (ha `None`) a szerver adatkönyvtára.
fn key_src(p: &Option<PathBuf>) -> org::OrgKeySource<'_> {
    match p {
        Some(p) => org::OrgKeySource::File(p),
        None => org::OrgKeySource::Server,
    }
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
            org_fp: Ok(None),
            devices: Vec::new(),
            dir_info: Ok(None),
            org_pw: Zeroizing::new(String::new()),
            org_pw2: Zeroizing::new(String::new()),
            org_pw_used: None,
            confirm_approve: None,
            confirm_revoke: None,
            revocations: Vec::new(),
            totp_required: false,
            twofa: std::collections::HashMap::new(),
            confirm_reset_2fa: None,
            policy_info: Ok(None),
            policy_draft: None,
            confirm_policy: None,
            policy_expiring: (0, 0),
            policy_delete_ack: false,
            key_on_server: false,
            org_key_file: String::new(),
            remote: None,
            confirm_role: None,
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
        self.org_fp = org::org_fingerprint(&self.dir).map_err(|e| format!("{e:#}"));
        self.devices = org::list_devices(&self.dir).unwrap_or_default();
        self.dir_info = org::directory_info(&self.dir).map_err(|e| format!("{e:#}"));
        self.revocations = org::list_revocations(&self.dir).unwrap_or_default();
        self.totp_required = twofa::is_required(&self.dir);
        self.policy_info = org::policy_info(&self.dir).map_err(|e| format!("{e:#}"));
        self.twofa = self.staff.iter().map(|s| (s.id.clone(), twofa::state_of(&self.dir, &s.id))).collect();
        self.key_on_server = org::key_on_server(&self.dir);
        self.remote = server::admin::remote_status(&self.dir).ok();
        if self.org_pw_used.map(|t| t.elapsed() > ORG_PW_IDLE).unwrap_or(false) {
            self.forget_org_password();
        }
    }

    fn forget_org_password(&mut self) {
        self.org_pw = Zeroizing::new(String::new());
        self.org_pw2 = Zeroizing::new(String::new());
        self.org_pw_used = None;
    }

    /// 3d: a kiexportált kulcsfájl, ha a kulcs már nincs a szerveren (különben `None`: a szerveré).
    fn key_path(&self) -> Option<PathBuf> {
        (!self.key_on_server).then(|| PathBuf::from(self.org_key_file.trim()))
    }

    /// Van-e mivel aláírni: jelszó, és (ha a kulcs nincs a szerveren) a kulcsfájl útvonala.
    fn can_sign(&self) -> bool {
        !self.org_pw.is_empty() && (self.key_on_server || !self.org_key_file.trim().is_empty())
    }

    fn create_org(&mut self) {
        if *self.org_pw != *self.org_pw2 {
            self.err(anyhow::anyhow!("The two passwords do not match"));
            return;
        }
        // 3d: erős admin jelszó (legalább 16 karakter, 80 bit), mint a parancssorban.
        let r = crate::check_admin_password_strength(self.org_pw.as_bytes())
            .and_then(|_| org::init_org(&self.dir, self.org_pw.as_bytes()));
        match r {
            Ok(fp) => {
                self.ok(format!(
                    "Organisation key created ({}). New employee codes carry it from now on.",
                    &fp[..16]
                ));
                self.org_pw2 = Zeroizing::new(String::new());
                self.org_pw_used = Some(Instant::now());
            }
            Err(e) => self.err(e),
        }
        self.refresh();
    }

    fn approve(&mut self, d: &DeviceView) {
        let Some(fp) = d.fingerprint.clone() else { return };
        let kp = self.key_path();
        match org::approve_device_with(&self.dir, key_src(&kp), self.org_pw.as_bytes(), &d.mailbox_id, &fp) {
            Ok(info) => {
                self.org_pw_used = Some(Instant::now());
                self.ok(format!(
                    "{} approved. Directory re-signed: {} device(s).",
                    d.name, info.entries
                ));
            }
            Err(e) => self.err(e),
        }
        self.refresh();
    }

    fn revoke(&mut self, d: &DeviceView) {
        let kp = self.key_path();
        match org::revoke_device_with(&self.dir, key_src(&kp), self.org_pw.as_bytes(), &d.mailbox_id) {
            Ok(info) => {
                self.org_pw_used = Some(Instant::now());
                self.ok(format!(
                    "Device {} of {} revoked. Directory re-signed: {} device(s).",
                    &d.mailbox_id[..6],
                    d.name,
                    info.entries
                ));
            }
            Err(e) => self.err(e),
        }
        self.refresh();
    }

    fn publish(&mut self) {
        let kp = self.key_path();
        match org::publish_directory_with(&self.dir, key_src(&kp), self.org_pw.as_bytes()) {
            Ok(info) => {
                self.org_pw_used = Some(Instant::now());
                self.ok(format!("Directory re-signed: {} device(s).", info.entries));
            }
            Err(e) => self.err(e),
        }
        self.refresh();
    }

    /// A szerkesztett házirend változásai a kiadotthoz képest (aláírás előtti összefoglaló).
    fn policy_changes(&self) -> Option<Vec<String>> {
        let draft = self.policy_draft.as_ref()?;
        let current = self.policy_info.as_ref().ok().cloned().flatten();
        Some(draft.changes_from(current.as_ref().map(|p| &p.settings)))
    }

    /// Az aláírás előtti összefoglaló elkészítése (változások, törlődő üzenetek).
    fn review_policy(&mut self) {
        self.confirm_policy = self.policy_changes();
        self.policy_delete_ack = false;
        self.policy_expiring = self
            .policy_draft
            .as_ref()
            .and_then(|d| server::files_expiring_with_retention(&self.dir, d.retention_days).ok())
            .unwrap_or((0, 0));
    }

    fn sign_policy(&mut self) {
        let Some(draft) = self.policy_draft.clone() else { return };
        if self.policy_expiring.0 > 0 && !self.policy_delete_ack {
            self.err(anyhow::anyhow!("Confirm the deletion of the stored messages first"));
            return;
        }
        let kp = self.key_path();
        match org::publish_policy_with(&self.dir, key_src(&kp), self.org_pw.as_bytes(), draft) {
            Ok(info) => {
                self.org_pw_used = Some(Instant::now());
                self.policy_draft = None;
                self.confirm_policy = None;
                self.ok(format!(
                    "Policy version {} signed. Employees' apps pick it up at their next sync (every 15 minutes).",
                    info.version
                ));
            }
            Err(e) => self.err(e),
        }
        self.refresh();
    }

    /// 3c: a házirend része (a cégkönyvtár alatt). Minden állapotban kirajzolható.
    fn policy_ui(&mut self, ui: &mut egui::Ui) {
        let red = egui::Color32::from_rgb(200, 60, 60);
        let amber = egui::Color32::from_rgb(190, 130, 20);
        ui.strong("Company policy");
        ui.small(
            "Signed with the organisation key. Rules marked \"server\" are enforced by this server for every \
             app; the others bind honest apps only (this is not data-loss prevention).",
        );
        let current = match &self.policy_info {
            Err(e) => {
                ui.colored_label(
                    red,
                    format!("policy.json is INVALID: {e}. The server keeps the last valid policy (or strict defaults); sign a new one."),
                );
                None
            }
            Ok(None) => {
                ui.label("No policy: apps use their built-in behaviour.");
                None
            }
            Ok(Some(p)) => {
                let age_days = now_unix().saturating_sub(p.issued_unix) / 86_400;
                if p.stale {
                    ui.colored_label(red, format!("Policy version {} is {age_days} day(s) old: apps warn. Re-sign the directory.", p.version));
                } else {
                    ui.label(format!("Policy version {}, signed {age_days} day(s) ago.", p.version));
                }
                Some(p.settings.clone())
            }
        };
        if self.policy_draft.is_none() {
            if let Some(st) = &current {
                egui::Grid::new("policy_view").striped(true).show(ui, |ui| {
                    for (k, v) in st.describe() {
                        ui.label(k);
                        ui.monospace(v);
                        ui.end_row();
                    }
                });
            }
            let label = if current.is_some() { "Edit policy…" } else { "Create policy…" };
            if ui.button(label).clicked() {
                self.policy_draft = Some(current.unwrap_or_else(PolicySettings::initial));
            }
            return;
        }
        let Some(d) = self.policy_draft.as_mut() else { return };
        egui::Grid::new("policy_edit").striped(true).num_columns(3).show(ui, |ui| {
            ui.label("Minimum app version");
            ui.add(egui::TextEdit::singleline(&mut d.min_client_version).desired_width(80.0));
            ui.small("older apps warn and can only receive (0.0.0 = none) · app");
            ui.end_row();
            ui.label("Unknown sender");
            egui::ComboBox::from_id_source("pol_unknown")
                .selected_text(format!("{:?}", d.unknown_sender))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut d.unknown_sender, UnknownSender::Refuse, "Refuse");
                    ui.selectable_value(&mut d.unknown_sender, UnknownSender::Warn, "Warn");
                });
            ui.small("app");
            ui.end_row();
            ui.label("Forward secrecy");
            egui::ComboBox::from_id_source("pol_fs")
                .selected_text(format!("{:?}", d.fs_policy))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut d.fs_policy, FsPolicy::Required, "Required");
                    ui.selectable_value(&mut d.fs_policy, FsPolicy::Preferred, "Preferred");
                });
            ui.small("app");
            ui.end_row();
            ui.label("Unlock");
            egui::ComboBox::from_id_source("pol_unlock")
                .selected_text(format!("{:?}", d.unlock_min))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut d.unlock_min, UnlockMin::Pin, "Pin (PIN or master password)");
                    ui.selectable_value(&mut d.unlock_min, UnlockMin::KeystoreOnly, "KeystoreOnly (not offered by apps yet)");
                    ui.selectable_value(&mut d.unlock_min, UnlockMin::MasterPassword, "MasterPassword (no PIN)");
                });
            ui.small("app");
            ui.end_row();
            ui.label("Auto-lock (minutes)");
            ui.add(egui::DragValue::new(&mut d.autolock_minutes).clamp_range(1..=240));
            ui.small("app");
            ui.end_row();
            ui.label("2FA session (hours)");
            ui.add(egui::DragValue::new(&mut d.totp_every_hours).clamp_range(1..=72));
            ui.small("server");
            ui.end_row();
            ui.label("Max file size (MiB)");
            ui.add(egui::DragValue::new(&mut d.max_file_mb).clamp_range(1..=16_384));
            ui.small("server (never above config.json)");
            ui.end_row();
            ui.label("Retention (days)");
            ui.add(egui::DragValue::new(&mut d.retention_days).clamp_range(1..=365));
            ui.small("server (never above config.json)");
            ui.end_row();
            ui.label("Guest uploads");
            ui.checkbox(&mut d.allow_guests, "allowed (upload tokens / invites)");
            ui.small("server");
            ui.end_row();
            ui.label("Max directory age (days)");
            ui.add(egui::DragValue::new(&mut d.max_directory_age_days).clamp_range(1..=30));
            ui.small("app (re-sign the directory more often than this)");
            ui.end_row();
            ui.label("Secure delete of originals");
            ui.checkbox(&mut d.secure_delete_original, "on by default");
            ui.small("app");
            ui.end_row();
        });
        if let Err(e) = d.validate() {
            ui.colored_label(red, format!("{e:#}"));
        }
        let valid = d.validate().is_ok();
        ui.horizontal(|ui| {
            if ui.add_enabled(valid, egui::Button::new("Review changes…")).clicked() {
                self.review_policy();
            }
            if ui.button("Cancel").clicked() {
                self.policy_draft = None;
                self.confirm_policy = None;
            }
        });
        if let Some(changes) = self.confirm_policy.clone() {
            ui.group(|ui| {
                if changes.is_empty() {
                    ui.label("No change: nothing to sign.");
                    return;
                }
                ui.strong("This changes the rules for every employee:");
                for c in &changes {
                    ui.monospace(format!("• {c}"));
                }
                if let Some(d) = &self.policy_draft {
                    if d.fs_policy == FsPolicy::Required {
                        ui.colored_label(amber, "Forward secrecy Required: colleagues without published one-time keys cannot receive files.");
                    }
                    let guests_were_on = current.as_ref().map(|p| p.allow_guests).unwrap_or(true);
                    if !d.allow_guests && guests_were_on {
                        ui.colored_label(
                            amber,
                            "Guest uploads off: every token upload stops at once, also from older apps (0.8.x). Guests, \
                             invites and contacts who send with an upload token can no longer deliver files.",
                        );
                    }
                    if d.min_client_version != "0.0.0" {
                        ui.colored_label(amber, format!("Apps older than {} can only receive files.", d.min_client_version));
                    }
                }
                let (n, bytes) = self.policy_expiring;
                if n > 0 {
                    ui.colored_label(
                        red,
                        format!(
                            "The shorter retention DELETES {n} stored message(s) ({bytes} bytes) older than {} day(s), \
                             within 5 minutes of signing. This cannot be undone.",
                            self.policy_draft.as_ref().map(|d| d.retention_days).unwrap_or(0)
                        ),
                    );
                    ui.checkbox(&mut self.policy_delete_ack, format!("Yes, delete these {n} message(s)"));
                }
                let directory_too = matches!(self.dir_info, Ok(Some(_)));
                ui.small(if directory_too {
                    "Signing uses the organisation key for the company policy AND the directory (so that its maximum age follows the policy)."
                } else {
                    "Signing uses the organisation key for the company policy."
                });
                ui.horizontal(|ui| {
                    ui.label("Admin password:");
                    ui.add(egui::TextEdit::singleline(&mut *self.org_pw).password(true).desired_width(180.0));
                    let can = self.can_sign() && (n == 0 || self.policy_delete_ack);
                    if ui.add_enabled(can, egui::Button::new("Sign policy")).clicked() {
                        self.sign_policy();
                    }
                });
            });
        }
    }

    /// A cégkönyvtár része (a dolgozólista alatt).
    fn org_ui(&mut self, ui: &mut egui::Ui) {
        let red = egui::Color32::from_rgb(200, 60, 60);
        let green = egui::Color32::from_rgb(40, 150, 70);
        let amber = egui::Color32::from_rgb(190, 130, 20);
        ui.strong("Organisation directory");
        let fp = match &self.org_fp {
            Err(e) => {
                ui.colored_label(red, format!("Organisation key problem: {e}"));
                return;
            }
            Ok(fp) => fp.clone(),
        };
        let Some(fp) = fp else {
            ui.label(
                "Optional. With an organisation key, the app can show employees each other \
                 automatically: you approve each device once, and the signed directory tells \
                 everyone whose key is whose. The key is protected by a separate admin password; \
                 the running server cannot use it.",
            );
            ui.horizontal(|ui| {
                ui.label("Admin password:");
                ui.add(egui::TextEdit::singleline(&mut *self.org_pw).password(true).desired_width(180.0));
                ui.label("again:");
                ui.add(egui::TextEdit::singleline(&mut *self.org_pw2).password(true).desired_width(180.0));
                let enabled = !self.org_pw.is_empty() && !self.org_pw2.is_empty();
                if ui.add_enabled(enabled, egui::Button::new("Create organisation key")).clicked() {
                    self.create_org();
                }
            });
            ui.small("Create it before giving out codes: devices enrolled earlier need a new code to join the directory.");
            return;
        };
        ui.horizontal(|ui| {
            ui.label("Organisation key:");
            ui.monospace(crate::format_fingerprint(&fp));
            if ui.small_button("Copy").on_hover_text("Employees compare this with their app").clicked() {
                ui.ctx().copy_text(fp.clone());
            }
        });
        let now = now_unix();
        match &self.dir_info {
            Err(e) => {
                ui.colored_label(red, e);
            }
            Ok(None) => {
                ui.colored_label(amber, "Not published yet: approve a device below.");
            }
            Ok(Some(i)) => {
                let age_days = now.saturating_sub(i.issued_unix) / 86_400;
                if i.stale() {
                    ui.colored_label(
                        red,
                        format!(
                            "Directory version {} is {age_days} day(s) old: employees' apps warn that it is out of date. Re-sign it.",
                            i.version
                        ),
                    );
                } else {
                    ui.colored_label(
                        green,
                        format!(
                            "Directory version {}: {} device(s), {} revoked certificate(s), signed {age_days} day(s) ago (re-sign at least every {} days).",
                            i.version,
                            i.entries,
                            i.revocations,
                            i.max_age_secs / 86_400
                        ),
                    );
                }
                if let Some(exp) = i.earliest_cert_expiry {
                    let left = exp.saturating_sub(now) / 86_400;
                    if left < 30 {
                        ui.colored_label(amber, format!("A certificate expires in {left} day(s): re-signing renews it."));
                    }
                }
                if !i.up_to_date() {
                    ui.colored_label(amber, format!("Awaiting signature ({} change(s)): re-sign the directory.", i.pending.len()));
                    for c in &i.pending {
                        ui.small(format!("• {} · {}: {}", c.name, c.device, c.kind));
                    }
                }
            }
        }
        // 3d: hol a kulcs, és a távoli mód állapota (a kapcsoló: `twobsecret-server admin remote on|off`).
        if self.key_on_server {
            ui.small("The organisation key is stored (encrypted) on this server.");
        } else {
            ui.horizontal(|ui| {
                ui.label("Organisation key file:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.org_key_file)
                        .hint_text("path of the exported key (org key export)")
                        .desired_width(320.0),
                );
            });
            ui.small("The key is not on this server (remote admin): signing needs the exported key file from the admin's computer.");
        }
        if let Some(r) = &self.remote {
            let (color, text) = if r.effective() {
                (green, format!("Remote admin: ON ({} admin(s)).", r.admins))
            } else if r.switched_on {
                (red, "Remote admin is switched on but NOT serving: the organisation key is on this server.".to_string())
            } else {
                (egui::Color32::GRAY, "Remote admin: off (switch: twobsecret-server admin remote on|off).".to_string())
            };
            ui.colored_label(color, text);
        }
        ui.horizontal(|ui| {
            ui.label("Admin password:");
            ui.add(egui::TextEdit::singleline(&mut *self.org_pw).password(true).desired_width(180.0));
            if ui.add_enabled(self.can_sign(), egui::Button::new("Re-sign directory")).clicked() {
                self.publish();
            }
            if !self.org_pw.is_empty() && ui.small_button("Forget password").clicked() {
                self.forget_org_password();
            }
        });
        ui.small(match &self.policy_info {
            Ok(Some(_)) => "Re-signing, approving and revoking sign the directory AND the company policy (unchanged, so that apps do not see it as out of date).",
            Ok(None) => "Re-signing, approving and revoking sign the directory.",
            Err(_) => "Re-signing, approving and revoking sign the directory; the company policy is invalid and is not re-signed.",
        });
        ui.small("The password is kept only in memory, and cleared after 5 minutes of inactivity.");

        let mut approve: Option<DeviceView> = None;
        let mut revoke: Option<DeviceView> = None;
        egui::Grid::new("device_grid").striped(true).num_columns(5).spacing([14.0, 6.0]).show(ui, |ui| {
            ui.strong("Name");
            ui.strong("State");
            ui.strong("Identity fingerprint");
            ui.strong("Certificate");
            ui.strong("");
            ui.end_row();
            for d in &self.devices {
                ui.label(format!("{} · {}", d.name, &d.mailbox_id[..6]));
                let color = match d.state {
                    DeviceState::Approved => green,
                    DeviceState::KeyChanged | DeviceState::Disabled => red,
                    _ => amber,
                };
                ui.colored_label(color, d.state.label());
                ui.monospace(d.fingerprint.as_deref().map(|f| crate::format_fingerprint(&f[..16])).unwrap_or_default());
                match d.cert {
                    Some((serial, not_after)) => {
                        let left = not_after.saturating_sub(now) / 86_400;
                        let text = format!("#{} · {left} day(s) left", serial % 1_000_000);
                        if left < 30 {
                            ui.colored_label(amber, text);
                        } else {
                            ui.label(text);
                        }
                    }
                    None => {
                        ui.weak("none");
                    }
                }
                ui.horizontal(|ui| {
                    let can = matches!(d.state, DeviceState::Pending | DeviceState::KeyChanged);
                    if can
                        && ui
                            .add_enabled(self.can_sign(), egui::Button::new("Approve…"))
                            .on_disabled_hover_text("Enter the admin password first")
                            .clicked()
                    {
                        approve = Some(d.clone());
                    }
                    if d.approved_unix.is_some()
                        && ui
                            .add_enabled(self.can_sign(), egui::Button::new("Revoke device…"))
                            .on_hover_text("For a lost or replaced device: only this device leaves the directory")
                            .on_disabled_hover_text("Enter the admin password first")
                            .clicked()
                    {
                        revoke = Some(d.clone());
                    }
                });
                ui.end_row();
            }
        });
        if let Some(d) = approve {
            self.confirm_approve = Some(d);
        }
        if let Some(d) = revoke {
            self.confirm_revoke = Some(d);
        }
        if !self.revocations.is_empty() {
            egui::CollapsingHeader::new(format!("Revoked certificates ({})", self.revocations.len()))
                .id_source("revocations")
                .show(ui, |ui| {
                    egui::Grid::new("revocation_grid").striped(true).num_columns(4).show(ui, |ui| {
                        ui.strong("Device");
                        ui.strong("Reason");
                        ui.strong("When");
                        ui.strong("Fingerprint");
                        ui.end_row();
                        for r in &self.revocations {
                            let name = self
                                .devices
                                .iter()
                                .find(|d| d.mailbox_id == r.device_id)
                                .map(|d| d.name.clone())
                                .unwrap_or_else(|| "(removed)".into());
                            ui.label(format!("{name} · {}", &r.device_id[..6]));
                            ui.label(&r.reason);
                            ui.label(format!("{} day(s) ago", now.saturating_sub(r.revoked_unix) / 86_400));
                            ui.monospace(crate::format_fingerprint(&r.fingerprint[..16]));
                            ui.end_row();
                        }
                    });
                });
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
            let mut req = self.totp_required;
            if ui
                .checkbox(&mut req, "Require two-factor login (authenticator app code) for employees")
                .on_hover_text("Employees then need a code from an authenticator app to use the server. The session lasts 12 hours and ends when they close the app.")
                .changed()
            {
                match twofa::set_required(&self.dir, req) {
                    Ok(()) => {
                        self.ok(if req { "Two-factor login is now required." } else { "Two-factor login is no longer required." });
                        self.refresh();
                    }
                    Err(e) => self.err(e),
                }
            }
            if self.staff.is_empty() {
                ui.label("Nobody yet. Add the first employee above: they get a one-time code, enter it in the app (Server tab) and are ready.");
            }
            let mut action: Option<(char, StaffView)> = None;
            egui::ScrollArea::vertical().auto_shrink([false, true]).show(ui, |ui| {
                egui::Grid::new("staff_grid").striped(true).num_columns(5).spacing([14.0, 6.0]).show(ui, |ui| {
                    ui.strong("Name");
                    ui.strong("Status");
                    ui.strong("Devices");
                    ui.strong("2FA");
                    ui.strong("");
                    ui.end_row();
                    for s in &self.staff {
                        if s.admin {
                            ui.horizontal(|ui| {
                                ui.label(&s.name);
                                ui.small("ADMIN").on_hover_text("Company admin (staff.json). Remote admin also needs an admin certificate: re-sign the directory after promoting.");
                            });
                        } else {
                            ui.label(&s.name);
                        }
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
                        let tf = self.twofa.get(&s.id).copied().unwrap_or(twofa::TwoFaState::Off);
                        let tf_color = match tf {
                            twofa::TwoFaState::Active => egui::Color32::from_rgb(40, 150, 70),
                            twofa::TwoFaState::Locked | twofa::TwoFaState::Broken => egui::Color32::from_rgb(200, 60, 60),
                            _ => egui::Color32::GRAY,
                        };
                        ui.colored_label(tf_color, tf.label());
                        ui.horizontal(|ui| {
                            if ui.add_enabled(!s.disabled, egui::Button::new("New code")).on_hover_text("A one-time code for another device or a replacement").clicked() {
                                action = Some(('c', s.clone()));
                            }
                            let label = if s.disabled { "Enable" } else { "Disable" };
                            if ui.button(label).on_hover_text("Blocks (or unblocks) all of this person's devices").clicked() {
                                action = Some(('t', s.clone()));
                            }
                            if ui.add_enabled(tf != twofa::TwoFaState::Off, egui::Button::new("Reset 2FA…"))
                                .on_hover_text("For a lost phone: the employee sets up two-factor login again at the next login")
                                .clicked()
                            {
                                action = Some(('f', s.clone()));
                            }
                            let role = if s.admin { "Make member…" } else { "Make admin…" };
                            if ui.add_enabled(!s.disabled, egui::Button::new(role))
                                .on_hover_text("Company admin role (remote admin, phase 3d). Demotion is immediate; promotion needs a directory signature.")
                                .clicked()
                            {
                                action = Some(('a', s.clone()));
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
                Some(('f', s)) => self.confirm_reset_2fa = Some((s.id, s.name)),
                Some(('a', s)) => self.confirm_role = Some(s),
                _ => {}
            }
            ui.separator();
            self.org_ui(ui);
            if matches!(self.org_fp, Ok(Some(_))) {
                ui.separator();
                self.policy_ui(ui);
            }
        });

        // Jóváhagyás: a teljes ujjlenyomatot a dolgozóval kell összevetni.
        let mut do_approve: Option<DeviceView> = None;
        let mut cancel_approve = false;
        if let Some(d) = &self.confirm_approve {
            let fp = d.fingerprint.clone().unwrap_or_default();
            egui::Window::new(format!("Approve {}?", d.name))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_max_width(560.0);
                    ui.label(format!(
                        "Ask {} to read the fingerprint shown in their app (Server tab → Company directory), \
                         in person or on a call. Approve ONLY if every group matches:",
                        d.name
                    ));
                    ui.add_space(4.0);
                    ui.monospace(crate::format_fingerprint(&fp));
                    ui.add_space(4.0);
                    if d.state == DeviceState::KeyChanged {
                        ui.colored_label(
                            egui::Color32::from_rgb(200, 60, 60),
                            "This device was approved before with a DIFFERENT key. Approve only if the employee confirms they reset or reinstalled the app.",
                        );
                    }
                    ui.horizontal(|ui| {
                        if ui.button("It matches: approve").clicked() {
                            do_approve = Some(d.clone());
                        }
                        if ui.button("Cancel").clicked() {
                            cancel_approve = true;
                        }
                    });
                });
        }
        if let Some(d) = do_approve {
            self.confirm_approve = None;
            self.approve(&d);
        } else if cancel_approve {
            self.confirm_approve = None;
        }

        // Egy eszköz visszavonása (elveszett, lecserélt gép).
        let mut do_revoke: Option<DeviceView> = None;
        let mut cancel_revoke = false;
        if let Some(d) = &self.confirm_revoke {
            egui::Window::new(format!("Revoke a device of {}?", d.name))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_max_width(520.0);
                    ui.label(format!(
                        "Device {} leaves the company directory: colleagues' apps stop sending to it after their next \
                         update. {}'s other devices are not affected. To block the person completely, use Disable.",
                        &d.mailbox_id[..6],
                        d.name
                    ));
                    ui.horizontal(|ui| {
                        if ui.button("Revoke and re-sign").clicked() {
                            do_revoke = Some(d.clone());
                        }
                        if ui.button("Cancel").clicked() {
                            cancel_revoke = true;
                        }
                    });
                });
        }
        if let Some(d) = do_revoke {
            self.confirm_revoke = None;
            self.revoke(&d);
        } else if cancel_revoke {
            self.confirm_revoke = None;
        }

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

        // 3d: szerepkör (helyben). Előléptetés: aláírás kell hozzá; lefokozás: azonnal hat.
        let mut do_role: Option<StaffView> = None;
        let mut cancel_role = false;
        if let Some(s) = &self.confirm_role {
            let title = if s.admin { format!("Make {} a member?", s.name) } else { format!("Make {} an admin?", s.name) };
            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_max_width(520.0);
                    if s.admin {
                        ui.label(format!("{}'s remote admin access ends at once. Re-sign the directory later to issue member certificates.", s.name));
                    } else {
                        ui.label(format!(
                            "{} can manage this server remotely once (1) the directory is re-signed (their device \
                             certificates then say admin), (2) they log in with two-factor, and (3) remote admin is on.",
                            s.name
                        ));
                        ui.small("An admin can see the employee list, devices and the policy, and (later) issue codes and block people. Signing always needs the organisation key and its password.");
                    }
                    ui.horizontal(|ui| {
                        if ui.button(if s.admin { "Make member" } else { "Make admin" }).clicked() {
                            do_role = Some(s.clone());
                        }
                        if ui.button("Cancel").clicked() {
                            cancel_role = true;
                        }
                    });
                });
        }
        if let Some(s) = do_role {
            self.confirm_role = None;
            match staff::set_role(&self.dir, &s.id, !s.admin) {
                Ok(()) if s.admin => self.ok(format!("{} is a member again.", s.name)),
                Ok(()) => self.ok(format!("{} is an admin; re-sign the directory to issue the admin certificate.", s.name)),
                Err(e) => self.err(e),
            }
            self.refresh();
        } else if cancel_role {
            self.confirm_role = None;
        }

        // 3a: Reset 2FA (elveszett telefon). Csak a személyazonosság ellenőrzése után.
        let mut do_reset: Option<(String, String)> = None;
        let mut cancel_reset = false;
        if let Some((id, name)) = &self.confirm_reset_2fa {
            egui::Window::new("Reset two-factor login?")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!(
                        "{name}'s authenticator key is deleted, and their current sessions end. At the next login \
                         they set up two-factor login again."
                    ));
                    ui.small("Do this only after you have confirmed that the request really comes from them (in person or by phone): whoever sets it up first after the reset owns it.");
                    ui.horizontal(|ui| {
                        if ui.button("Reset 2FA").clicked() {
                            do_reset = Some((id.clone(), name.clone()));
                        }
                        if ui.button("Cancel").clicked() {
                            cancel_reset = true;
                        }
                    });
                });
        }
        if let Some((id, name)) = do_reset {
            self.confirm_reset_2fa = None;
            match twofa::reset(&self.dir, &id) {
                Ok(_) => self.ok(format!("Two-factor login of {name} was reset.")),
                Err(e) => self.err(e),
            }
            self.refresh();
        } else if cancel_reset {
            self.confirm_reset_2fa = None;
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

        // 3a: kötelező TOTP, a 2FA oszlop állapotai és a Reset 2FA ablak.
        app.new_name = "Tóth Ede".into();
        app.add();
        app.popup = None;
        let ede = app.staff[0].clone();
        twofa::set_required(&data, true).unwrap();
        app.refresh();
        assert!(app.totp_required);
        assert_eq!(app.twofa.get(&ede.id), Some(&twofa::TwoFaState::Off));
        let key = crate::totp::RecordKey::derive(b"test server key").unwrap();
        let (rec, _) = crate::totp::TotpRecord::new(&key, &ede.id, 1).unwrap();
        std::fs::write(data.join("totp").join(format!("{}.json", ede.id)), serde_json::to_vec(&rec).unwrap()).unwrap();
        app.refresh();
        assert_eq!(app.twofa.get(&ede.id), Some(&twofa::TwoFaState::Pending));
        frame(&mut app);
        app.confirm_reset_2fa = Some((ede.id.clone(), ede.name.clone()));
        frame(&mut app);
        assert!(twofa::reset(&data, &ede.id).unwrap());
        app.refresh();
        assert_eq!(app.twofa.get(&ede.id), Some(&twofa::TwoFaState::Off));
        // A dolgozó törlése a TOTP-rekordot is viszi.
        std::fs::write(data.join("totp").join(format!("{}.json", ede.id)), serde_json::to_vec(&rec).unwrap()).unwrap();
        app.remove(&ede.id, &ede.name);
        assert!(!data.join("totp").join(format!("{}.json", ede.id)).exists());
        twofa::set_required(&data, false).unwrap();
        app.confirm_reset_2fa = None;
        app.refresh();
        frame(&mut app);

        // 2. fázis: cégkulcs a felületről (nem egyező, gyenge, majd jó jelszó)
        *app.org_pw = "Correct-Horse-Battery-Staple-91".into();
        *app.org_pw2 = "something else".into();
        app.create_org();
        assert!(matches!(app.org_fp, Ok(None)));
        *app.org_pw = "short".into();
        *app.org_pw2 = "short".into();
        app.create_org();
        assert!(matches!(app.org_fp, Ok(None)));
        // jó mesterjelszó, de admin jelszónak rövid (15 karakter)
        *app.org_pw = "Tq7#vLm2@Rx9$Kp".into();
        *app.org_pw2 = "Tq7#vLm2@Rx9$Kp".into();
        assert!(crate::check_password_strength(app.org_pw.as_bytes()).is_ok());
        app.create_org();
        assert!(matches!(app.org_fp, Ok(None)));
        *app.org_pw = "Correct-Horse-Battery-Staple-91".into();
        *app.org_pw2 = "Correct-Horse-Battery-Staple-91".into();
        app.create_org();
        assert!(matches!(app.org_fp, Ok(Some(_))), "{:?}", app.status);
        frame(&mut app);
        // újraaláírás üres könyvtárral, majd jóváhagyó ablak kirajzolása
        app.publish();
        assert!(matches!(app.dir_info, Ok(Some(ref i)) if i.entries == 0 && i.up_to_date()));
        app.new_name = "Kiss Anna".into();
        app.add();
        frame(&mut app);
        // 3c: házirend a felületről: szerkesztés, összefoglaló, aláírás; érvénytelen fájl kirajzolása.
        frame(&mut app);
        app.policy_draft = Some(PolicySettings::initial());
        frame(&mut app);
        app.policy_draft.as_mut().unwrap().allow_guests = false;
        app.policy_draft.as_mut().unwrap().max_directory_age_days = 99;
        frame(&mut app);
        app.policy_draft.as_mut().unwrap().max_directory_age_days = 2;
        app.review_policy();
        assert_eq!(app.policy_expiring, (0, 0));
        assert_eq!(app.confirm_policy.as_ref().unwrap().len(), 11, "first policy lists every field");
        frame(&mut app);
        app.sign_policy();
        assert!(matches!(app.policy_info, Ok(Some(ref p)) if !p.settings.allow_guests), "{:?}", app.status);
        assert!(app.policy_draft.is_none());
        // a könyvtár is újra lett aláírva, a házirend elavulási idejével
        assert!(matches!(app.dir_info, Ok(Some(ref i)) if i.max_age_secs == 2 * 86_400));
        frame(&mut app);
        app.policy_draft = app.policy_info.as_ref().unwrap().as_ref().map(|p| p.settings.clone());
        app.review_policy();
        assert!(app.confirm_policy.as_ref().unwrap().is_empty());
        frame(&mut app);
        app.policy_draft = None;
        app.confirm_policy = None;
        std::fs::write(data.join("policy.json"), b"{broken").unwrap();
        app.refresh();
        assert!(app.policy_info.is_err());
        frame(&mut app);
        // 3d: szerepkör (megerősítő ablak, ADMIN jelölés), aláírás a kiexportált kulcsfájllal
        let anna = app.staff.iter().find(|s| s.name == "Kiss Anna").unwrap().clone();
        app.confirm_role = Some(anna.clone());
        frame(&mut app);
        app.confirm_role = None;
        staff::set_role(&data, &anna.id, true).unwrap();
        app.refresh();
        assert!(app.staff.iter().any(|s| s.id == anna.id && s.admin));
        assert!(app.key_on_server && app.can_sign());
        frame(&mut app);
        let keys = tempfile::tempdir().unwrap();
        let exported = keys.path().join("org.key.json");
        org::export_key(&data, app.org_pw.as_bytes(), &exported).unwrap();
        org::remove_key_from_server(&data, &exported, app.org_pw.as_bytes()).unwrap();
        app.refresh();
        assert!(!app.key_on_server && !app.can_sign(), "no key file given yet");
        frame(&mut app);
        app.org_key_file = exported.display().to_string();
        assert!(app.can_sign());
        app.publish();
        assert!(matches!(app.status, Some((true, _))), "{:?}", app.status);
        server::admin::set_remote(&data, true).unwrap();
        app.refresh();
        assert!(app.remote.as_ref().unwrap().effective());
        frame(&mut app);
        app.forget_org_password();
        assert!(app.org_pw.is_empty());
        frame(&mut app);
    }
}
