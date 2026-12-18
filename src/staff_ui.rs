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
use crate::org::groups::{self as gr, GroupEdit, OrgGroup};
use crate::org::policy::{FsPolicy, PolicySettings, UnknownSender, UnlockMin};
use org::{DeviceState, DeviceView, DirectoryInfo, GroupsInfo, PolicyInfo};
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
    /// A kötelező TOTP bekapcsolása megerősítésre vár (figyelmeztetés a régi kliensekről).
    confirm_totp_on: bool,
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
    /// Vendégek kikapcsolása: az admin tudomásul vette a régi kliensekről szóló figyelmeztetést.
    policy_guests_ack: bool,
    // ── 3d: a cégkulcs helye, távoli mód ──
    /// A titkos cégkulcs a szerver adatkönyvtárában van-e.
    key_on_server: bool,
    /// A kiexportált kulcsfájl útvonala (ha a kulcs már nincs a szerveren).
    org_key_file: String,
    remote: Option<server::admin::RemoteStatus>,
    confirm_role: Option<StaffView>,
    // ── 3e-2: csoportok ──
    groups_info: Result<Option<GroupsInfo>, String>,
    /// Szerkesztés alatt álló csoportlista (`None`: nem szerkesztünk).
    groups_draft: Option<GroupsDraft>,
    /// Aláírás előtti összefoglaló (a változások listája).
    confirm_groups: Option<Vec<String>>,
    // ── 3f-2b: CSV-import (a távoli panellel közös felület) ──
    pub(crate) import: crate::import_ui::ImportDraft,
}

/// 3e-2: egy dolgozó a csoportszerkesztőhöz (a helyi és a távoli panel közös formája).
#[derive(Clone, Debug)]
pub(crate) struct StaffRef {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) disabled: bool,
}

/// 3e-2: a szerkesztett csoportlista és a szerkesztő mezői.
#[derive(Clone, Debug, Default)]
pub(crate) struct GroupsDraft {
    pub(crate) groups: Vec<OrgGroup>,
    /// Az aláírt (kiinduló) lista: az összefoglaló ehhez képest mutatja a változást.
    pub(crate) base: Vec<OrgGroup>,
    pub(crate) new_group: String,
    pub(crate) rename_to: String,
    /// A kijelölt csoport azonosítója (tagok, átnevezés, törlés).
    pub(crate) selected: Option<String>,
    pub(crate) error: Option<String>,
}

impl GroupsDraft {
    pub(crate) fn new(groups: Vec<OrgGroup>) -> GroupsDraft {
        GroupsDraft { base: groups.clone(), groups, ..Default::default() }
    }

    fn apply(&mut self, edit: GroupEdit) {
        match gr::apply_group_edit(&mut self.groups, &edit) {
            Ok(new_id) => {
                self.error = None;
                if let Some(id) = new_id {
                    self.selected = Some(id);
                    self.new_group.clear();
                }
                if matches!(edit, GroupEdit::Remove { .. }) {
                    self.selected = None;
                }
                if matches!(edit, GroupEdit::Rename { .. }) {
                    self.rename_to.clear();
                }
            }
            Err(e) => self.error = Some(format!("{e:#}")),
        }
    }

    /// A változások a kiinduló listához képest, nevekkel.
    pub(crate) fn changes(&self, staff: &[StaffRef]) -> Vec<String> {
        let name_of = |id: &str| staff.iter().find(|s| s.id == id).map(|s| s.name.clone()).unwrap_or_else(|| format!("unknown {id}"));
        gr::describe_changes(&self.base, &self.groups, &name_of)
    }
}

/// 3e-2: a csoportszerkesztő (a helyi és a távoli panel közös része). `devices_of`: a csoport
/// tagjainak jóváhagyott eszközei a mostani adatok szerint. A tagok csak a dolgozók közül
/// választhatók; a lista minden lépés után érvényes marad (`apply_group_edit`).
pub(crate) fn groups_editor(ui: &mut egui::Ui, d: &mut GroupsDraft, staff: &[StaffRef], devices_of: &dyn Fn(&OrgGroup) -> usize) {
    let amber = egui::Color32::from_rgb(190, 130, 20);
    let red = egui::Color32::from_rgb(200, 60, 60);
    let name_of = |id: &str| staff.iter().find(|s| s.id == id).map(|s| s.name.clone()).unwrap_or_else(|| format!("unknown {id}"));
    if d.groups.is_empty() {
        ui.label("No groups yet.");
    }
    let mut pick = None;
    for g in &d.groups {
        let n = devices_of(g);
        ui.horizontal(|ui| {
            let chosen = d.selected.as_deref() == Some(g.id.as_str());
            if ui.selectable_label(chosen, format!("{}: {} member(s), {} device(s)", g.name, g.members.len(), n)).clicked() {
                pick = Some(g.id.clone());
            }
            if n > gr::GROUP_DEVICE_WARN {
                ui.colored_label(
                    amber,
                    format!("over {}: with the sender's own devices a send may exceed 256 recipients and be refused", gr::GROUP_DEVICE_WARN),
                );
            }
        });
    }
    if let Some(id) = pick {
        d.selected = if d.selected.as_deref() == Some(id.as_str()) { None } else { Some(id) };
        d.rename_to.clear();
    }
    ui.horizontal(|ui| {
        ui.label("New group:");
        ui.add(egui::TextEdit::singleline(&mut d.new_group).desired_width(180.0));
        if ui.add_enabled(!d.new_group.trim().is_empty(), egui::Button::new("Add group")).clicked() {
            let name = d.new_group.clone();
            d.apply(GroupEdit::Add { name });
        }
    });
    let mut edit = None;
    if let Some(g) = d.selected.as_ref().and_then(|id| d.groups.iter().find(|g| &g.id == id)).cloned() {
        ui.group(|ui| {
            ui.strong(format!("Group {}", g.name));
            ui.horizontal(|ui| {
                ui.label("Rename to:");
                ui.add(egui::TextEdit::singleline(&mut d.rename_to).desired_width(180.0));
                if ui.add_enabled(!d.rename_to.trim().is_empty(), egui::Button::new("Rename")).clicked() {
                    edit = Some(GroupEdit::Rename { group: g.id.clone(), name: d.rename_to.clone() });
                }
                if ui.button("Delete group").clicked() {
                    edit = Some(GroupEdit::Remove { group: g.id.clone() });
                }
            });
            ui.label(format!("Members ({}):", g.members.len()));
            for m in &g.members {
                ui.horizontal(|ui| {
                    ui.label(name_of(m));
                    if staff.iter().any(|s| &s.id == m && s.disabled) {
                        ui.weak("(disabled: gets nothing)");
                    }
                    if ui.small_button("Remove").clicked() {
                        edit = Some(GroupEdit::RemoveMembers { group: g.id.clone(), members: vec![m.clone()] });
                    }
                });
            }
            let others: Vec<&StaffRef> = staff.iter().filter(|s| !g.members.contains(&s.id)).collect();
            if !others.is_empty() {
                ui.label("Add an employee:");
                ui.horizontal_wrapped(|ui| {
                    for s in others {
                        if ui.small_button(format!("+ {}", s.name)).clicked() {
                            edit = Some(GroupEdit::AddMembers { group: g.id.clone(), members: vec![s.id.clone()] });
                        }
                    }
                });
            }
        });
    }
    if let Some(e) = edit {
        d.apply(e);
    }
    if let Some(e) = &d.error {
        ui.colored_label(red, e);
    }
}

/// 3e-2: a csoport tagjainak jóváhagyott, érvényes tanúsítványú eszközei (a letiltott dolgozó
/// eszköze `Disabled` állapotú, így kimarad).
fn approved_devices_in(devices: &[DeviceView], g: &OrgGroup) -> usize {
    devices.iter().filter(|d| d.state == DeviceState::Approved && d.cert.is_some() && g.members.contains(&d.staff_id)).count()
}

/// A kulcsforrás: a kiexportált fájl, vagy (ha `None`) a szerver adatkönyvtára.
fn key_src(p: &Option<PathBuf>) -> org::OrgKeySource<'_> {
    match p {
        Some(p) => org::OrgKeySource::File(p),
        None => org::OrgKeySource::Server,
    }
}

/// A házirend szerkesztője (a helyi és a távoli panel közös része).
pub(crate) fn policy_editor(ui: &mut egui::Ui, d: &mut PolicySettings) {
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
            confirm_totp_on: false,
            twofa: std::collections::HashMap::new(),
            confirm_reset_2fa: None,
            policy_info: Ok(None),
            policy_draft: None,
            confirm_policy: None,
            policy_expiring: (0, 0),
            policy_delete_ack: false,
            policy_guests_ack: false,
            key_on_server: false,
            org_key_file: String::new(),
            remote: None,
            confirm_role: None,
            groups_info: Ok(None),
            groups_draft: None,
            confirm_groups: None,
            import: crate::import_ui::ImportDraft::new(false),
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
        self.groups_info = org::groups_info(&self.dir).map_err(|e| format!("{e:#}"));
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
        self.policy_guests_ack = false;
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
        if self.policy_turns_guests_off() && !self.policy_guests_ack {
            self.err(anyhow::anyhow!("Confirm the warning about older apps (guest uploads off) first"));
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

    /// A szerkesztett házirend kikapcsolja-e a vendégeket (a közös szabály szerint).
    fn policy_turns_guests_off(&self) -> bool {
        let Some(d) = &self.policy_draft else { return false };
        let current = self.policy_info.as_ref().ok().cloned().flatten();
        crate::org::policy::turns_guests_off(current.as_ref().map(|p| &p.settings), d)
    }

    /// A kötelező TOTP jelölőnégyzete: a kikapcsolás azonnali, a bekapcsolás előbb megerősítést kér.
    pub(crate) fn request_totp_required(&mut self, on: bool) {
        if on && !self.totp_required {
            self.confirm_totp_on = true;
            return;
        }
        self.confirm_totp_on = false;
        self.apply_totp_required(on);
    }

    /// A megerősített bekapcsolás (ugyanaz a közös út, mint a parancssoré).
    pub(crate) fn confirm_totp_required(&mut self) {
        self.confirm_totp_on = false;
        self.apply_totp_required(true);
    }

    fn apply_totp_required(&mut self, on: bool) {
        match twofa::set_required_confirmed(&self.dir, on, |_| true) {
            Ok(_) => {
                self.ok(if on { "Two-factor login is now required." } else { "Two-factor login is no longer required." });
                self.refresh();
            }
            Err(e) => self.err(e),
        }
    }

    fn staff_refs(&self) -> Vec<StaffRef> {
        self.staff.iter().map(|s| StaffRef { id: s.id.clone(), name: s.name.clone(), disabled: s.disabled }).collect()
    }

    /// A csoport tagjainak jóváhagyott, érvényes tanúsítványú eszközei (letiltott dolgozó nélkül).
    fn group_devices(&self, g: &OrgGroup) -> usize {
        approved_devices_in(&self.devices, g)
    }

    fn sign_groups(&mut self) {
        let Some(draft) = self.groups_draft.clone() else { return };
        let kp = self.key_path();
        match org::publish_groups_with(&self.dir, key_src(&kp), self.org_pw.as_bytes(), draft.groups) {
            Ok(info) => {
                self.org_pw_used = Some(Instant::now());
                self.groups_draft = None;
                self.confirm_groups = None;
                self.ok(format!(
                    "Group list version {} signed: {} group(s). Employees' apps pick it up at their next sync (every 15 minutes).",
                    info.version,
                    info.groups.len()
                ));
            }
            Err(e) => self.err(e),
        }
        self.refresh();
    }

    /// 3e-2: a csoportok része (a házirend alatt). Minden állapotban kirajzolható.
    fn groups_ui(&mut self, ui: &mut egui::Ui) {
        let red = egui::Color32::from_rgb(200, 60, 60);
        ui.strong("Company groups");
        ui.small(
            "Signed with the organisation key. Colleagues send a file to a group in one step; the app resolves \
             the members from the signed directory. Changing a group is a high-risk action.",
        );
        let current = match &self.groups_info {
            Err(e) => {
                ui.colored_label(
                    red,
                    format!("groups.json is INVALID: {e}. Apps keep their last valid list; sign a new one."),
                );
                Vec::new()
            }
            Ok(None) => Vec::new(),
            Ok(Some(g)) => {
                let age_days = now_unix().saturating_sub(g.issued_unix) / 86_400;
                if g.stale {
                    ui.colored_label(red, format!("Group list version {} is {age_days} day(s) old: apps warn. Re-sign the directory.", g.version));
                } else {
                    ui.label(format!("Group list version {}, signed {age_days} day(s) ago.", g.version));
                }
                g.groups.clone()
            }
        };
        let staff = self.staff_refs();
        if self.groups_draft.is_none() {
            for g in &current {
                ui.label(format!("{}: {} member(s), {} device(s)", g.name, g.members.len(), self.group_devices(g)));
            }
            if current.is_empty() {
                ui.label("No groups.");
            }
            if ui.button("Edit groups…").clicked() {
                self.groups_draft = Some(GroupsDraft::new(current));
            }
            return;
        }
        let devices: Vec<DeviceView> = self.devices.clone();
        let devices_of = |g: &OrgGroup| approved_devices_in(&devices, g);
        let Some(d) = self.groups_draft.as_mut() else { return };
        groups_editor(ui, d, &staff, &devices_of);
        let changes = d.changes(&staff);
        ui.horizontal(|ui| {
            if ui.add_enabled(!changes.is_empty(), egui::Button::new("Review changes…")).clicked() {
                self.confirm_groups = Some(changes.clone());
            }
            if ui.button("Cancel").clicked() {
                self.groups_draft = None;
                self.confirm_groups = None;
            }
        });
        if let Some(changes) = self.confirm_groups.clone() {
            ui.group(|ui| {
                ui.strong("This changes who receives group sends:");
                for c in &changes {
                    ui.monospace(format!("• {c}"));
                }
                ui.small("Signing uses the organisation key for the group list only. Files already sent are not affected.");
                ui.horizontal(|ui| {
                    ui.label("Admin password:");
                    ui.add(egui::TextEdit::singleline(&mut *self.org_pw).password(true).desired_width(180.0));
                    if ui.add_enabled(self.can_sign(), egui::Button::new("Sign group list")).clicked() {
                        self.sign_groups();
                    }
                });
            });
        }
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
        policy_editor(ui, d);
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
                    if crate::org::policy::turns_guests_off(current.as_ref(), d) {
                        ui.colored_label(red, format!("Guest uploads off. {}", crate::org::policy::OLD_CLIENTS_GUESTS_WARNING));
                        ui.checkbox(&mut self.policy_guests_ack, "I understand: older apps stop sending");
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
                    let can = self.can_sign()
                        && (n == 0 || self.policy_delete_ack)
                        && (!self.policy_turns_guests_off() || self.policy_guests_ack);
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
            ui.small(crate::ADMIN_PASSWORD_RULE);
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

    /// 3f-2b: a CSV-import (közös felület; a sorokat a közös `csv_import` kód ellenőrzi és veszi fel).
    pub(crate) fn import_ui(&mut self, ui: &mut egui::Ui) {
        use crate::import_ui::{import_editor, ImportAction};
        match import_editor(ui, &mut self.import, false) {
            Some(ImportAction::Preview) => self.import_preview(),
            Some(ImportAction::Start) => self.import_start(),
            // helyben nincs napló: a félbemaradt import `.partial` fájlját a közös üzenet név szerint jelenti
            Some(ImportAction::Resume) | None => {}
        }
    }

    /// A „Check file” gomb: a fájl beolvasása és az előnézet a közös kóddal (`plan_import`).
    pub(crate) fn import_preview(&mut self) {
        let path = PathBuf::from(self.import.csv_path.trim());
        let skip = self.import.skip_existing;
        match crate::import_ui::read_csv_file(&path)
            .and_then(|data| staff::csv_import::plan_import(&self.dir, &data, skip).map(|plan| (data, plan)))
        {
            Ok((data, plan)) => self.import.set_preview(data, plan, skip),
            Err(e) => {
                self.import.preview = None;
                self.import.load_error = Some(format!("{e:#}"));
            }
        }
    }

    /// A „Confirm import” gomb.
    pub(crate) fn import_start(&mut self) {
        if self.import.can_start() {
            crate::import_ui::start_local(&mut self.import, self.dir.clone());
        }
    }

    /// Egy képkocka kirajzolása (a program és a tesztek is ezt hívják).
    pub fn show(&mut self, ctx: &egui::Context) {
        if self.import.running() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        if self.import.job.is_some() {
            self.import.poll();
            if self.import.job.is_none() {
                self.refresh();
            }
        }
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

            let mut header = egui::CollapsingHeader::new("Import employees from a CSV file").id_source("csv_import");
            if self.import.running() || self.import.preview.is_some() || self.import.result.is_some() {
                header = header.open(Some(true));
            }
            header.show(ui, |ui| self.import_ui(ui));
            ui.separator();

            ui.strong(format!("Employees ({})", self.staff.len()));
            let mut req = self.totp_required;
            if ui
                .checkbox(&mut req, "Require two-factor login (authenticator app code) for employees")
                .on_hover_text("Employees then need a code from an authenticator app to use the server. The session lasts 12 hours and ends when they close the app.")
                .changed()
            {
                self.request_totp_required(req);
            }
            if self.confirm_totp_on {
                ui.group(|ui| {
                    ui.colored_label(egui::Color32::from_rgb(200, 60, 60), twofa::OLD_CLIENTS_TOTP_WARNING);
                    ui.horizontal(|ui| {
                        if ui.button("Require two-factor login").clicked() {
                            self.confirm_totp_required();
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_totp_on = false;
                        }
                    });
                });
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
                            "disabled" | "no valid code" => egui::Color32::from_rgb(200, 60, 60),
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
                ui.separator();
                self.groups_ui(ui);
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

    /// Egy képkocka kirajzolt szövege (nagy képernyőn, hogy minden látsszon).
    fn drawn_text(app: &mut AdminApp) -> String {
        crate::import_ui::tests::drawn(|ctx| app.show(ctx))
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
        // A bekapcsolás előbb figyelmeztet és megerősítést kér: addig semmi nem változik.
        app.request_totp_required(true);
        assert!(app.confirm_totp_on && !twofa::is_required(&data) && !app.totp_required);
        assert!(drawn_text(&mut app).contains("0.8.x"), "the warning about older apps is shown");
        app.confirm_totp_on = false; // Cancel
        assert!(!twofa::is_required(&data));
        app.request_totp_required(true);
        app.confirm_totp_required();
        assert!(!app.confirm_totp_on && twofa::is_required(&data));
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
        // Vendégek ki: a régi kliensekről szóló figyelmeztetés tudomásulvétele nélkül nincs aláírás.
        assert!(drawn_text(&mut app).contains("Older apps (0.8.x) can then no longer send files"));
        app.sign_policy();
        assert!(matches!(app.policy_info, Ok(None)), "nothing is signed without the confirmation");
        assert!(matches!(&app.status, Some((false, m)) if m.contains("older apps")), "{:?}", app.status);
        app.policy_guests_ack = true;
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

    /// A kirajzolt szövegek (egy egész panel, nagy képernyőn).
    fn drawn(draw: impl FnOnce(&mut egui::Ui)) -> String {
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
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1600.0, 20000.0))),
            ..Default::default()
        };
        let mut draw = Some(draw);
        let out = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| (draw.take().unwrap())(ui));
        });
        let mut text = String::new();
        for s in &out.shapes {
            collect(&s.shape, &mut text);
        }
        text
    }

    /// 3e-2: a helyi panel csoportszerkesztője: lista eszközszámmal, szerkesztés (felvétel,
    /// átnevezés, tagok, törlés), a 252 fölötti figyelmeztetés, az aláírás előtti összefoglaló, és
    /// az aláírás a cégkulccsal (változat, a kiadott lista egyezik a szerkesztettel).
    #[test]
    fn admin_groups_editor_signs_the_reviewed_list() {
        let d = tempfile::tempdir().unwrap();
        let data = d.path().join("srv");
        server::init(&data, "127.0.0.1:0", "127.0.0.1:7443", None).unwrap();
        let pw = "Correct-Horse-Battery-Staple-91";
        org::init_org(&data, pw.as_bytes()).unwrap();
        let (anna, _) = staff::add_staff(&data, "Kiss Anna", 3600).unwrap();
        let (bela, _) = staff::add_staff(&data, "Nagy Béla", 3600).unwrap();
        let mut app = AdminApp::new(data.clone());
        frame(&mut app);
        assert!(matches!(app.groups_info, Ok(None)));
        let t = drawn(|ui| app.groups_ui(ui));
        assert!(t.contains("Company groups") && t.contains("No groups.") && t.contains("Edit groups…"), "{t}");

        app.groups_draft = Some(GroupsDraft::new(Vec::new()));
        let dr = app.groups_draft.as_mut().unwrap();
        dr.new_group = "Pénzügy".into();
        dr.apply(GroupEdit::Add { name: dr.new_group.clone() });
        let gid = dr.selected.clone().expect("the new group is selected");
        dr.apply(GroupEdit::AddMembers { group: gid.clone(), members: vec![anna.id.clone(), bela.id.clone()] });
        dr.apply(GroupEdit::Add { name: "pénzügy".into() });
        assert!(dr.error.as_deref().unwrap_or("").contains("Two groups are named"), "{:?}", dr.error);
        assert_eq!(dr.groups.len(), 1, "a rejected edit leaves the list unchanged");
        dr.rename_to = "Pénzügy és számvitel".into();
        dr.apply(GroupEdit::Rename { group: gid.clone(), name: dr.rename_to.clone() });
        assert!(dr.error.is_none());
        let t = drawn(|ui| app.groups_ui(ui));
        assert!(t.contains("Pénzügy és számvitel: 2 member(s), 0 device(s)"), "{t}");
        assert!(t.contains("Members (2):") && t.contains("Kiss Anna") && t.contains("Nagy Béla"), "{t}");
        assert!(!t.contains("over 252"), "{t}");

        // a 252 fölötti figyelmeztetés a közös szerkesztőben
        let refs: Vec<StaffRef> = app.staff_refs();
        let mut big = GroupsDraft::new(vec![OrgGroup { id: "ab".repeat(16), name: "Mind".into(), members: vec![anna.id.clone()] }]);
        let t = drawn(|ui| groups_editor(ui, &mut big, &refs, &|_| 253));
        assert!(t.contains("Mind: 1 member(s), 253 device(s)") && t.contains("over 252"), "{t}");

        // összefoglaló és aláírás
        app.confirm_groups = Some(app.groups_draft.as_ref().unwrap().changes(&refs));
        let ch = app.confirm_groups.clone().unwrap();
        assert!(ch.iter().any(|c| c.contains("Pénzügy és számvitel")), "{ch:?}");
        assert!(ch.iter().any(|c| c.contains("Kiss Anna")) && ch.iter().any(|c| c.contains("Nagy Béla")), "{ch:?}");
        let t = drawn(|ui| app.groups_ui(ui));
        assert!(t.contains("This changes who receives group sends") && t.contains("Sign group list"), "{t}");
        app.sign_groups();
        assert!(matches!(app.status, Some((false, _))), "no password yet: {:?}", app.status);
        assert!(app.groups_draft.is_some());
        *app.org_pw = pw.into();
        app.sign_groups();
        assert!(matches!(app.status, Some((true, _))), "{:?}", app.status);
        assert!(app.groups_draft.is_none() && app.confirm_groups.is_none());
        let info = app.groups_info.clone().unwrap().unwrap();
        assert_eq!(info.groups.len(), 1);
        assert_eq!((info.groups[0].name.as_str(), info.groups[0].members.len()), ("Pénzügy és számvitel", 2));
        let t = drawn(|ui| app.groups_ui(ui));
        assert!(t.contains(&format!("Group list version {}", info.version)), "{t}");

        // szerkesztés: törlés → üres lista is aláírható; sérült fájl: hibaüzenet
        let mut dr = GroupsDraft::new(info.groups.clone());
        dr.apply(GroupEdit::Remove { group: gid });
        assert!(dr.groups.is_empty() && dr.selected.is_none());
        app.groups_draft = Some(dr);
        app.sign_groups();
        assert!(matches!(app.groups_info, Ok(Some(ref g)) if g.groups.is_empty()));
        std::fs::write(data.join("groups.json"), b"{broken").unwrap();
        app.refresh();
        assert!(app.groups_info.is_err());
        assert!(drawn(|ui| app.groups_ui(ui)).contains("groups.json is INVALID"));
        frame(&mut app);
    }
}
