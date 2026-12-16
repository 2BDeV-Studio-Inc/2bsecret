//! 2. fázis: a szerveres küldés/fogadás felülete. A hálózati műveletek háttérszálon
//! futnak (a felület közben nem fagy le), egyszerre egy.

use super::*;
use crate::mailbox::{
    connect_with_server_code, create_invite_with_server_with, forget_server_profile, load_issued_tokens,
    adopt_server_org, forget_org, load_org_people, load_org_state, search_org_people, OrgPeople, load_server_profile, replenish_prekeys_with,
    revoke_issued_token, send_via_server_opts_with, submit_org_identity_with, sync_org_directory, ForwardSecrecy,
    Inbox, IssuedToken, OrgState, OrgSyncReport, SendReport, ServerProfile, PIN_FROM_SERVER,
    is_totp_required, totp_enroll_begin, totp_enroll_finish, totp_status, totp_verify, TotpState,
    load_org_groups, org_group_summaries, resolve_group, send_to_group_with, GroupResolution, GroupSummary, OrgGroupsView,
};
use crate::proto::{is_hex_id, FileInfo, TokenInfo};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

const WARN: egui::Color32 = egui::Color32::from_rgb(220, 140, 0);
const GOOD: egui::Color32 = egui::Color32::from_rgb(60, 170, 90);
const BAD: egui::Color32 = egui::Color32::from_rgb(220, 70, 70);
const POLL_EVERY: Duration = Duration::from_secs(60);

enum Msg {
    Progress(u64, u64),
    Done(TaskResult),
}

enum Received {
    Decrypted { path: PathBuf, summary: String, server_note: Option<String> },
    UnknownSender { file: PathBuf, err: UnknownSenderError },
}

/// A postaláda-ellenőrzés eredménye: fájlok, tokenek és a prekey-utántöltés kimenete.
struct Refresh {
    files: Vec<FileInfo>,
    tokens: Vec<TokenInfo>,
    /// Az újonnan feltöltött prekey-ek száma (0: nem kellett, vagy nem volt jelszó).
    prekeys_added: usize,
    prekey_error: Option<String>,
}

enum TaskResult {
    Connected(std::result::Result<ServerProfile, String>),
    Refreshed(std::result::Result<Refresh, String>),
    Received(std::result::Result<Received, String>),
    Deleted(std::result::Result<(), String>),
    Sent(std::result::Result<SendReport, String>),
    Invited(std::result::Result<PathBuf, String>),
    Revoked(std::result::Result<(), String>),
    OrgSubmitted(std::result::Result<String, String>),
    OrgSynced(std::result::Result<OrgSyncReport, String>),
    OrgAdopted(std::result::Result<Option<String>, String>),
    TotpChecked(std::result::Result<TotpState, String>),
    TotpSetup(std::result::Result<(Zeroizing<String>, Zeroizing<String>), String>),
    /// A kód elfogadva (beállítás vagy belépés): a munkamenet lejárata.
    TotpDone(std::result::Result<u64, String>),
    /// 3e-2: a csoport címzettköre a küldés előtt (szinkron után), és a szinkron hibája, ha volt.
    GroupResolved(std::result::Result<(GroupResolution, Option<String>), String>),
}

/// 3e-2: a csoportos küldés megerősítése (6.4/3): a rögzített címzettkör, és amit a felhasználó
/// kifejezetten elfogadott.
pub(crate) struct GroupConfirm {
    pub(crate) res: GroupResolution,
    /// A küldés előtti szinkron hibája (a helyi, esetleg elavult állapottal oldottuk fel).
    pub(crate) sync_error: Option<String>,
    /// A kijelölt fájl mérete a feloldáskor.
    pub(crate) file_len: u64,
    /// Elavult könyvtár vagy csoportlista mellett: „mégis küldöm”.
    pub(crate) stale_ok: bool,
    /// 1 GiB fölötti teljes feltöltésnél: „igen, feltöltöm”.
    pub(crate) big_ok: bool,
}

/// 1 GiB fölött a teljes feltöltés külön megerősítést kér (4e/3).
pub(crate) const BIG_UPLOAD_BYTES: u64 = 1 << 30;

/// Ennyi időnként frissül magától a cégkönyvtár (a „nincs változás” válasz olcsó).
const ORG_AUTO_SYNC: Duration = Duration::from_secs(15 * 60);

/// A szerveres felület állapota (az `App` egy mezőjében).
pub(crate) struct ServerUi {
    profile: Option<ServerProfile>,
    profile_error: Option<String>,
    code_input: String,
    inbox: Vec<FileInfo>,
    tokens: Vec<TokenInfo>,
    issued: Vec<IssuedToken>,
    include_mailbox: bool,
    forward_secrecy: ForwardSecrecy,
    delete_after_receive: bool,
    auto_poll: bool,
    last_poll: Option<Instant>,
    save_dir: Option<PathBuf>,
    token_label: String,
    confirm_disconnect: bool,
    busy: Option<String>,
    progress: (u64, u64),
    cancel: Arc<AtomicBool>,
    rx: Option<Receiver<Msg>>,
    org_state: Option<OrgState>,
    org_error: Option<String>,
    own_fp: Option<String>,
    last_org_sync: Option<Instant>,
    org_adopt_tried: bool,
    confirm_forget_org: bool,
    org_people: OrgPeople,
    org_search: String,
    confirm_stale_send: bool,
    /// 3a: a kétlépcsős belépés állapota (a szervertől; `None`: még nem kérdeztük).
    totp: Option<TotpState>,
    totp_checked: bool,
    /// A szerver kódot kér (egy művelet `totp_required` hibával állt meg).
    totp_needed: bool,
    totp_code: String,
    /// Folyamatban lévő beállítás: base32 titok és `otpauth://` hivatkozás (csak memóriában).
    totp_setup: Option<(Zeroizing<String>, Zeroizing<String>)>,
    /// 3c: az érvényes házirend (az állapot újratöltésekor számolva).
    pub(crate) policy: crate::mailbox::EffectivePolicy,
    /// Melyik házirend-változat alapértékeit vettük már át (változat, szigorú-e).
    policy_applied: Option<(u64, bool)>,
    /// A cégkönyvtár által visszavont identitások (ujjlenyomat → ok); a választóban nem jelölhetők ki.
    pub(crate) org_withdrawn: std::collections::HashMap<String, String>,
    /// 3e-2: a cég csoportjai (az utoljára elfogadott lista) és az összesítésük a választóhoz.
    pub(crate) org_groups: OrgGroupsView,
    pub(crate) group_summaries: Vec<GroupSummary>,
    /// 3e-2: a kiválasztott csoport azonosítója.
    pub(crate) selected_group: Option<String>,
    /// 3e-2: a küldés előtti megerősítés (feloldott címzettkör).
    pub(crate) group_confirm: Option<GroupConfirm>,
    /// 3e-2: a folyamatban lévő csoportos küldés rögzített címzettjei (csoport, ujjlenyomatok): a
    /// jelentés ehhez képest nevezi meg az időközben felvett tagokat (6.4/3).
    pub(crate) group_sent: Option<(String, std::collections::HashSet<String>)>,
}

/// 6.4/3: akik a küldés feloldása óta kerültek a csoportba (új eszköz a friss feloldásban), név
/// szerint, ismétlés nélkül. Ők nem kapták meg a fájlt.
pub(crate) fn added_since(fixed: &std::collections::HashSet<String>, fresh: &GroupResolution) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in &fresh.recipients {
        if !fixed.contains(&c.fingerprint) && !out.contains(&c.label) {
            out.push(c.label.clone());
        }
    }
    out
}

impl ServerUi {
    /// Vállalati mód: van elfogadott cég-horgony (`org.json`).
    pub(crate) fn company_mode(&self) -> bool {
        self.org_state.is_some()
    }

    pub(crate) fn forward_secrecy_is_required(&self) -> bool {
        self.forward_secrecy == ForwardSecrecy::Required
    }
}

impl Default for ServerUi {
    fn default() -> Self {
        Self {
            profile: None,
            profile_error: None,
            code_input: String::new(),
            inbox: Vec::new(),
            tokens: Vec::new(),
            issued: Vec::new(),
            include_mailbox: true,
            forward_secrecy: ForwardSecrecy::Required,
            delete_after_receive: true,
            auto_poll: false,
            last_poll: None,
            save_dir: None,
            token_label: String::new(),
            confirm_disconnect: false,
            busy: None,
            progress: (0, 0),
            cancel: Arc::new(AtomicBool::new(false)),
            rx: None,
            org_state: None,
            org_error: None,
            own_fp: None,
            last_org_sync: None,
            org_adopt_tried: false,
            confirm_forget_org: false,
            org_people: OrgPeople::default(),
            org_search: String::new(),
            confirm_stale_send: false,
            totp: None,
            totp_checked: false,
            totp_needed: false,
            totp_code: String::new(),
            policy: Default::default(),
            policy_applied: None,
            org_withdrawn: Default::default(),
            org_groups: Default::default(),
            group_summaries: Vec::new(),
            selected_group: None,
            group_confirm: None,
            group_sent: None,
            totp_setup: None,
        }
    }
}

fn human_size(n: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// „még X óra Y perc” egy jövőbeli időpontig.
fn until(unix: u64) -> String {
    let left = unix.saturating_sub(now_unix_ui());
    format!("{} h {} min left", left / 3600, (left % 3600) / 60)
}

fn ago(unix: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let d = now.saturating_sub(unix);
    match d {
        0..=89 => "just now".to_string(),
        90..=5399 => format!("{} min ago", d / 60),
        5400..=129_599 => format!("{} h ago", d / 3600),
        _ => format!("{} days ago", d / 86_400),
    }
}

fn sender_summary(s: &SenderInfo) -> String {
    match (&s.contact_label, s.verified) {
        (Some(label), true) => format!("Sender: {label} (verified)"),
        (Some(label), false) => format!(
            "Sender: {label} (signature valid, but not yet verified — compare the safety number)"
        ),
        (None, _) => format!(
            "Sender: UNKNOWN \"{}\" (signature valid, identity not confirmed)",
            s.claimed_name
        ),
    }
}

impl App {
    /// A szerver-profil és a kiadott tokenek újratöltése lemezről.
    pub(crate) fn refresh_server_state(&mut self) {
        match load_server_profile(&self.device_dir) {
            Ok(p) => {
                self.srv.profile = p;
                self.srv.profile_error = None;
            }
            Err(e) => {
                self.srv.profile = None;
                self.srv.profile_error = Some(format!("{e:#}"));
            }
        }
        self.srv.issued = load_issued_tokens(&self.device_dir);
        match load_org_state(&self.device_dir) {
            Ok(s) => {
                self.srv.org_state = s;
                self.srv.org_error = None;
            }
            Err(e) => {
                self.srv.org_state = None;
                self.srv.org_error = Some(format!("{e:#}"));
            }
        }
        self.srv.own_fp = own_identity_fingerprint(&self.device_dir).ok();
        self.apply_policy();
        self.srv.org_people = if self.srv.org_state.is_some() {
            load_org_people(&self.device_dir).unwrap_or_default()
        } else {
            OrgPeople::default()
        };
        self.srv.org_withdrawn = crate::mailbox::org_withdrawn_fingerprints(&self.device_dir);
        self.srv.org_groups = load_org_groups(&self.device_dir);
        self.srv.group_summaries = if self.srv.org_groups.available {
            org_group_summaries(&self.device_dir)
        } else {
            Vec::new()
        };
        if let Some(g) = &self.srv.selected_group {
            if !self.srv.org_groups.groups.iter().any(|x| &x.id == g) {
                self.srv.selected_group = None;
            }
        }
    }

    /// 3c: az érvényes házirend újraszámolása. Új házirend-változatnál az alapértékek átvétele
    /// (az eredeti biztonságos törlése); az FS-választás mindig a házirendhez szigorodik.
    pub(crate) fn apply_policy(&mut self) {
        self.srv.policy = crate::mailbox::effective_policy(&self.device_dir);
        let key = (self.srv.policy.version, self.srv.policy.strict);
        if self.srv.policy.settings.is_some() && self.srv.policy_applied != Some(key) {
            if let Some(d) = self.srv.policy.secure_delete_default() {
                self.securely_delete_original = d;
            }
            self.srv.policy_applied = Some(key);
        }
        self.srv.forward_secrecy = self.srv.policy.clamp_fs(self.srv.forward_secrecy);
    }

    /// Vállalati mód: kolléga keresése név szerint. Egy személy kijelölése az összes eszközét
    /// kijelöli, és a saját többi eszközünket is (hogy ott is olvasható legyen a fájl).
    pub(crate) fn org_people_picker_ui(&mut self, ui: &mut egui::Ui) {
        if self.srv.org_people.people.is_empty() {
            return;
        }
        ui.horizontal(|ui| {
            ui.label("Find a colleague:");
            ui.add(egui::TextEdit::singleline(&mut self.srv.org_search).hint_text("name").desired_width(200.0));
        });
        if self.srv.org_people.stale {
            ui.colored_label(WARN, "The company directory is out of date (ask the administrator to re-sign it).");
        }
        let known: std::collections::HashSet<String> = self.contacts.iter().map(|c| c.fingerprint.clone()).collect();
        let mut pick: Option<Vec<String>> = None;
        let people = self.srv.org_people.clone();
        let hits = search_org_people(&people, &self.srv.org_search);
        let total = hits.len();
        for p in hits.into_iter().take(8) {
            ui.horizontal(|ui| {
                let all_selected = p.fingerprints.iter().all(|f| self.selected_contacts.contains(f));
                ui.label(&p.name);
                ui.weak(format!("{} device(s)", p.fingerprints.len()));
                if !all_selected && ui.small_button("Select").clicked() {
                    pick = Some(p.fingerprints.clone());
                }
                if all_selected {
                    ui.colored_label(GOOD, "selected");
                }
            });
        }
        if total > 8 {
            ui.weak(format!("… and {} more: type more of the name.", total - 8));
        }
        if let Some(fps) = pick {
            for f in fps.into_iter().chain(people.own_other_devices.iter().cloned()) {
                if known.contains(&f) {
                    self.selected_contacts.insert(f);
                }
            }
        }
        if !people.own_other_devices.is_empty() {
            ui.weak(format!(
                "Selecting a colleague also selects your {} other device(s), so you can open the file there too.",
                people.own_other_devices.len()
            ));
        }
        ui.separator();
    }

    pub(crate) fn srv_connected(&self) -> bool {
        self.srv.profile.is_some()
    }

    pub(crate) fn srv_include_mailbox(&self) -> bool {
        self.srv.include_mailbox
    }

    fn default_save_dir(&self) -> PathBuf {
        self.srv
            .save_dir
            .clone()
            .or_else(dirs::download_dir)
            .unwrap_or_else(|| self.device_dir.join("received"))
    }

    /// Háttérfeladat indítása. Egyszerre csak egy fut.
    fn spawn_task<F>(&mut self, ctx: &egui::Context, label: &str, f: F)
    where
        F: FnOnce(&mut dyn FnMut(u64, u64), &AtomicBool) -> TaskResult + Send + 'static,
    {
        if self.srv.busy.is_some() {
            return;
        }
        let (tx, rx) = channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let (cancel2, ctx2, tx2) = (cancel.clone(), ctx.clone(), tx.clone());
        std::thread::spawn(move || {
            let mut prog = |a: u64, b: u64| {
                let _ = tx2.send(Msg::Progress(a, b));
                ctx2.request_repaint();
            };
            let result = f(&mut prog, &cancel2);
            let _ = tx.send(Msg::Done(result));
            ctx2.request_repaint();
        });
        self.srv.busy = Some(label.to_string());
        self.srv.progress = (0, 0);
        self.srv.cancel = cancel;
        self.srv.rx = Some(rx);
    }

    pub(crate) fn start_refresh(&mut self, ctx: &egui::Context) {
        let dir = self.device_dir.clone();
        // A mesterjelszó csak a memóriában lévő másolatból jön; ha nincs megadva,
        // az utántöltés kimarad (a prekey-ek aláírásához kell).
        let cred = self.op_credential();
        // PIN-nel feloldva a jelszó üres, a titok a munkamenetben van (3b).
        let can_sign = self.has_credential();
        self.srv.last_poll = Some(Instant::now());
        self.spawn_task(ctx, "Checking the server…", move |_, _| {
            TaskResult::Refreshed((|| {
                let mut inbox = Inbox::open(&dir)?;
                let files = inbox.list()?;
                let tokens = inbox.list_tokens()?;
                let (mut prekeys_added, mut prekey_error) = (0, None);
                if can_sign {
                    match replenish_prekeys_with(&dir, cred.as_cred()) {
                        Ok(n) => prekeys_added = n,
                        Err(e) => prekey_error = Some(format!("{e:#}")),
                    }
                }
                Ok::<_, anyhow::Error>(Refresh { files, tokens, prekeys_added, prekey_error })
            })()
            .map_err(|e| format!("{e:#}")))
        });
    }

    /// Meghívó készítése a saját postaládával (háttérben, mert hálózatot használ).
    pub(crate) fn start_invite_with_server(&mut self, ctx: &egui::Context, out: PathBuf) {
        let dir = self.device_dir.clone();
        let cred = self.op_credential();
        let name = self.display_name.clone();
        let label = if self.srv.token_label.trim().is_empty() {
            "(unnamed invite)".to_string()
        } else {
            self.srv.token_label.clone()
        };
        self.spawn_task(ctx, "Creating the invite…", move |_, _| {
            TaskResult::Invited(
                create_invite_with_server_with(&dir, cred.as_cred(), &name, &out, &label)
                    .map(|_| out)
                    .map_err(|e| format!("{e:#}")),
            )
        });
    }

    /// Az identitás beküldése a cég admin általi jóváhagyásra.
    fn start_org_submit(&mut self, ctx: &egui::Context) {
        if !self.has_credential() {
            self.status = "Unlock first: PIN or master password (it signs your identity for the company).".to_string();
            return;
        }
        let dir = self.device_dir.clone();
        let cred = self.op_credential();
        self.spawn_task(ctx, "Sending your identity to the administrator…", move |_, _| {
            TaskResult::OrgSubmitted(submit_org_identity_with(&dir, cred.as_cred()).map_err(|e| format!("{e:#}")))
        });
    }

    fn start_org_sync(&mut self, ctx: &egui::Context) {
        self.srv.last_org_sync = Some(Instant::now());
        let dir = self.device_dir.clone();
        self.spawn_task(ctx, "Updating the company directory…", move |_, _| {
            TaskResult::OrgSynced(sync_org_directory(&dir).map_err(|e| format!("{e:#}")))
        });
    }

    /// 1. fázisú eszköz: a szerver gyökérkulcsának átvétele (ujjlenyomat-egyeztetéssel).
    fn start_org_adopt(&mut self, ctx: &egui::Context) {
        self.srv.org_adopt_tried = true;
        let dir = self.device_dir.clone();
        self.spawn_task(ctx, "Checking for a company directory…", move |_, _| {
            TaskResult::OrgAdopted(adopt_server_org(&dir).map_err(|e| format!("{e:#}")))
        });
    }

    /// A frissítés után: céges eszközön a könyvtár időnként magától frissül; 1. fázisú
    /// eszközön egyszer megnézzük, van-e már cégkulcs a szerveren.
    fn org_after_refresh(&mut self, ctx: &egui::Context) {
        let Some(p) = &self.srv.profile else { return };
        if self.srv.org_error.is_some() {
            return;
        }
        if p.org_fp.is_some() || self.srv.org_state.is_some() {
            let due = self.srv.last_org_sync.map(|t| t.elapsed() >= ORG_AUTO_SYNC).unwrap_or(true);
            if due {
                self.start_org_sync(ctx);
            }
        } else if !self.srv.org_adopt_tried {
            self.start_org_adopt(ctx);
        }
    }

    /// 3e-2: csoportnak küldés (vállalati mód). A választó minden csoport mellett mutatja a mostani
    /// tag- és eszközszámot; a küldés előtt a kliens szinkronizál, feloldja a címzettkört, és a
    /// megerősítés a pontos számokat mutatja (4d, 4e, 6.4).
    pub(crate) fn org_group_send_ui(&mut self, ui: &mut egui::Ui) {
        if self.srv.company_mode() {
            self.group_picker_ui(ui);
        }
    }

    /// A csoportválasztó és a megerősítés (a vállalati mód ellenőrzése nélkül; a tesztek ezt rajzolják).
    pub(crate) fn group_picker_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        ui.add_space(6.0);
        ui.label(egui::RichText::new("Send to a company group").strong());
        let view = self.srv.org_groups.clone();
        if !view.available {
            ui.colored_label(
                WARN,
                "No valid company group list on this device yet, so you cannot send to a group. Sending to \
                 individual colleagues works.",
            );
            if let Some(f) = &view.fault {
                ui.colored_label(BAD, format!("Last group list problem: {f}"));
            }
            return;
        }
        if let Some(f) = &view.fault {
            ui.colored_label(WARN, format!("The last group list from the server was rejected ({f}); the last valid list (version {}) is used.", view.version));
        }
        if view.stale {
            ui.colored_label(WARN, "The company group list is out of date (ask the administrator to re-sign it). You will be asked to confirm.");
        }
        if self.srv.group_summaries.is_empty() {
            ui.weak("Your company has no groups yet.");
            return;
        }
        let mut pick = None;
        for g in self.srv.group_summaries.clone() {
            ui.horizontal(|ui| {
                let chosen = self.srv.selected_group.as_deref() == Some(g.id.as_str());
                if ui.radio(chosen, "").clicked() {
                    pick = Some(g.id.clone());
                }
                ui.label(format!("{}: {} member(s), {} device(s)", g.name, g.members, g.devices));
            });
        }
        if let Some(id) = pick {
            self.srv.selected_group = Some(id);
            self.srv.group_confirm = None;
        }
        let Some(gid) = self.srv.selected_group.clone() else { return };
        let name = self.srv.group_summaries.iter().find(|g| g.id == gid).map(|g| g.name.clone()).unwrap_or_default();
        ui.horizontal(|ui| {
            let enabled = self.srv.busy.is_none() && self.srv.group_confirm.is_none();
            if ui.add_enabled(enabled, egui::Button::new(format!("Send selected file to the {name} group…"))).clicked() {
                self.start_group_prepare(&ctx, &gid);
            }
            if ui.small_button("Clear group").clicked() {
                self.srv.selected_group = None;
                self.srv.group_confirm = None;
            }
        });
        self.group_confirm_ui(ui);
    }

    /// 3e-2: a megerősítés: darabszám, kihagyott tagok, a csoportlista és a könyvtár változata, a
    /// teljes feltöltési mennyiség; 256 fölött hiba (küldés nincs), 1 GiB fölött és elavult állapotnál
    /// külön jelölő.
    pub(crate) fn group_confirm_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let include_self = self.include_self;
        let fs_label = self.srv.forward_secrecy;
        let max_mb = self.srv.policy.settings.as_ref().map(|s| s.max_file_mb);
        let Some(c) = self.srv.group_confirm.as_mut() else { return };
        let mut cancel = false;
        let mut send = false;
        ui.group(|ui| {
            let r = &c.res;
            ui.label(egui::RichText::new(format!("Send to the {} group", r.group.name)).strong());
            let total = r.total(include_self);
            ui.label(format!(
                "{} member(s) with {} device(s){}{}: {total} recipient(s).",
                r.members.len(),
                r.member_devices(),
                if r.own_other_devices > 0 { format!(" + your {} other device(s)", r.own_other_devices) } else { String::new() },
                if include_self { " + your own copy" } else { "" },
            ));
            if !r.skipped.is_empty() {
                ui.colored_label(WARN, format!("Skipped (they get nothing): {}", r.skipped.join(", ")));
            }
            ui.weak(format!(
                "Group list version {}, company directory version {}. Changes after this moment do not change this send.",
                r.group.groups_version, r.directory_version
            ));
            if let Some(e) = &c.sync_error {
                ui.colored_label(WARN, format!("Could not refresh from the server before resolving ({e}); the local lists were used."));
            }
            if let Some(why) = r.too_many(include_self) {
                ui.colored_label(BAD, why);
                if ui.button("Close").clicked() {
                    cancel = true;
                }
                return;
            }
            let per_file = crate::encrypted_size_estimate(c.file_len, total);
            let mailboxes = r.recipients.len() as u64;
            let upload = per_file.saturating_mul(mailboxes);
            ui.label(format!(
                "Upload: about {} in total ({} × {}). The server stores a copy per mailbox.",
                human_size(upload),
                mailboxes,
                human_size(per_file)
            ));
            if let Some(mb) = max_mb {
                if per_file > mb.saturating_mul(1024 * 1024) {
                    ui.colored_label(BAD, format!("The encrypted file would be larger than your company's limit of {mb} MB per file: it cannot be sent."));
                    if ui.button("Close").clicked() {
                        cancel = true;
                    }
                    return;
                }
            }
            if total > crate::MAX_RECIPIENTS {
                ui.weak("More than 64 recipients: the file uses the v8 format (every recipient needs 2BSecret 0.9.0 or newer) and carries the group name.");
            }
            if fs_label == ForwardSecrecy::Preferred {
                ui.weak("Forward secrecy: Preferred. Colleagues without a one-time key get a separate, non-forward-secret file.");
            }
            if r.stale {
                ui.colored_label(WARN, "The company directory or group list is older than your company allows: a recent change may be missing.");
                ui.checkbox(&mut c.stale_ok, "I understand, send anyway");
            }
            let big = upload > BIG_UPLOAD_BYTES;
            if big {
                ui.colored_label(WARN, format!("This uploads {} in total.", human_size(upload)));
                ui.checkbox(&mut c.big_ok, format!("Yes, upload {}", human_size(upload)));
            }
            let ready = (!r.stale || c.stale_ok) && (!big || c.big_ok);
            ui.horizontal(|ui| {
                if ui.add_enabled(ready, egui::Button::new(format!("Send to {total} recipient(s)"))).clicked() {
                    send = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if cancel {
            self.srv.group_confirm = None;
        }
        if send {
            self.start_group_send(&ctx);
        }
    }

    /// 6.4/1–2: szinkron (könyvtár, házirend, csoportlista), aztán a címzettkör feloldása, egyszer.
    fn start_group_prepare(&mut self, ctx: &egui::Context, group_id: &str) {
        if self.selected_file.is_none() {
            self.status = "Select a file first.".to_string();
            return;
        }
        if !self.has_credential() {
            self.status = "Unlock first: PIN or master password (it signs the file).".to_string();
            return;
        }
        let dir = self.device_dir.clone();
        let gid = group_id.to_string();
        self.spawn_task(ctx, "Checking the group…", move |_, _| {
            let sync_error = sync_org_directory(&dir).err().map(|e| format!("{e:#}"));
            TaskResult::GroupResolved(resolve_group(&dir, &gid).map(|r| (r, sync_error)).map_err(|e| format!("{e:#}")))
        });
    }

    /// 6.4/4: titkosítás egyszer, a rögzített címzettkörnek.
    fn start_group_send(&mut self, ctx: &egui::Context) {
        let Some(c) = self.srv.group_confirm.take() else { return };
        let Some(path) = self.selected_file.clone() else {
            self.status = "Select a file first.".to_string();
            return;
        };
        let _ = save_display_name(&self.device_dir, &self.display_name);
        let dir = self.device_dir.clone();
        let cred = self.op_credential();
        let (name, include_self, delete, fs_policy) =
            (self.display_name.clone(), self.include_self, self.securely_delete_original, self.srv.forward_secrecy);
        let res = c.res;
        self.srv.group_sent =
            Some((res.group.id.clone(), res.recipients.iter().map(|c| c.fingerprint.clone()).collect()));
        self.spawn_task(ctx, "Sending to the group…", move |prog, cancel| {
            TaskResult::Sent(
                send_to_group_with(&path, &dir, cred.as_cred(), &res, include_self, &name, delete, fs_policy, &mut |_, a, b| prog(a, b), cancel)
                    .map_err(|e| format!("{e:#}")),
            )
        });
    }

    fn start_receive(&mut self, ctx: &egui::Context, info: FileInfo) {
        if !self.has_credential() {
            self.status = "Unlock first: PIN or master password (it opens the received file).".to_string();
            return;
        }
        let dir = self.device_dir.clone();
        let save_dir = self.default_save_dir();
        let cred = self.op_credential();
        let delete_after = self.srv.delete_after_receive;
        self.spawn_task(ctx, "Receiving…", move |prog, cancel| {
            TaskResult::Received(
                receive_one(&dir, &save_dir, cred.as_cred(), &info, delete_after, prog, cancel)
                    .map_err(|e| format!("{e:#}")),
            )
        });
    }

    fn start_send(&mut self, ctx: &egui::Context, stale_ok: bool) {
        let chosen: Vec<Contact> = self
            .contacts
            .iter()
            .filter(|c| self.selected_contacts.contains(&c.fingerprint))
            .cloned()
            .collect();
        let Some(path) = self.selected_file.clone() else {
            self.status = "Select a file first.".to_string();
            return;
        };
        if self.contacts_error.is_some() {
            self.status = "Fix the contact list problem shown above first.".to_string();
            return;
        }
        if !self.has_credential() {
            self.status = "Unlock first: PIN or master password (it signs the file).".to_string();
            return;
        }
        if chosen.is_empty() {
            self.status = "Tick at least one contact above.".to_string();
            return;
        }
        // Elavult cégkönyvtár: a kollégáknak küldés csak kifejezett megerősítéssel.
        let stale = self.srv.org_state.as_ref().map(|s| s.stale(now_unix_ui())).unwrap_or(false);
        if stale && !stale_ok && chosen.iter().any(|c| c.org.is_some()) {
            self.srv.confirm_stale_send = true;
            self.status = "The company directory is out of date: confirm below to send anyway.".to_string();
            return;
        }
        self.srv.confirm_stale_send = false;
        let _ = save_display_name(&self.device_dir, &self.display_name);
        let dir = self.device_dir.clone();
        let cred = self.op_credential();
        let (name, include_self, delete, fs_policy) = (
            self.display_name.clone(),
            self.include_self,
            self.securely_delete_original,
            self.srv.forward_secrecy,
        );
        self.spawn_task(ctx, "Sending…", move |prog, cancel| {
            TaskResult::Sent(
                send_via_server_opts_with(
                    &path,
                    &dir,
                    cred.as_cred(),
                    &chosen,
                    include_self,
                    &name,
                    delete,
                    fs_policy,
                    &mut |_, a, b| prog(a, b),
                    cancel,
                )
                .map_err(|e| format!("{e:#}")),
            )
        });
    }

    /// A háttérszál üzeneteinek feldolgozása (minden képkockán).
    pub(crate) fn poll_server_task(&mut self, ctx: &egui::Context) {
        let mut finished: Option<TaskResult> = None;
        let mut disconnected = false;
        if let Some(rx) = &self.srv.rx {
            loop {
                match rx.try_recv() {
                    Ok(Msg::Progress(a, b)) => self.srv.progress = (a, b),
                    Ok(Msg::Done(r)) => {
                        finished = Some(r);
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        if disconnected {
            self.srv.busy = None;
            self.srv.rx = None;
            self.status = "The background task stopped unexpectedly.".to_string();
        }
        let Some(result) = finished else { return };
        self.srv.busy = None;
        self.srv.rx = None;
        self.handle_task_result(ctx, result);
        // 3a: bármelyik művelet állt meg azzal, hogy a szerver kódot kér, a felület bekéri.
        if is_totp_required(&self.status) {
            self.srv.totp_needed = true;
            self.srv.totp_checked = false; // az állapotot újra lekérjük (beállítva van-e már)
            self.status = "This server requires your two-factor code: enter it on the Server tab.".to_string();
        }
    }

    fn handle_task_result(&mut self, ctx: &egui::Context, result: TaskResult) {
        match result {
            TaskResult::Connected(Ok(p)) => {
                self.status = format!("Connected to {} — your mailbox is ready.", p.addr);
                self.srv.code_input.clear();
                self.refresh_server_state();
                // Céges kód: az identitás rögtön megy jóváhagyásra (ha a jelszó megvan).
                if p.org_fp.is_some() && self.has_credential() {
                    self.start_org_submit(ctx);
                } else {
                    self.start_refresh(ctx);
                }
            }
            TaskResult::Connected(Err(e)) => self.status = format!("Connect error: {e}"),
            TaskResult::Refreshed(Ok(r)) => {
                let n = r.files.len();
                self.srv.inbox = r.files;
                self.srv.tokens = r.tokens;
                self.srv.issued = load_issued_tokens(&self.device_dir);
                if n == 0 {
                    self.status = "Mailbox checked: nothing new.".to_string();
                } else {
                    self.status = format!("Mailbox checked: {n} file(s) waiting.");
                }
                if r.prekeys_added > 0 {
                    self.status.push_str(&format!(
                        " | {} new one-time key(s) published for forward secrecy.",
                        r.prekeys_added
                    ));
                }
                if let Some(e) = r.prekey_error {
                    self.status
                        .push_str(&format!(" | Could not refresh one-time keys: {e}"));
                }
                self.org_after_refresh(ctx);
            }
            TaskResult::Refreshed(Err(e)) => self.status = format!("Server error: {e}"),
            TaskResult::Received(Ok(Received::Decrypted { path, summary, server_note })) => {
                self.status = format!("Received and decrypted: {} | {}", path.display(), summary);
                if let Some(n) = server_note {
                    self.status.push_str(&format!(" | {n}"));
                }
                self.start_refresh(ctx);
            }
            TaskResult::Received(Ok(Received::UnknownSender { file, err })) => {
                // A meglévő „ismeretlen feladó" párbeszéd veszi át (a letöltött fájl
                // a kijelölt fájl lesz).
                self.selected_file = Some(file);
                self.pending_unknown = Some(err);
                self.status = "The sender is not in your contacts — choose how to continue above. The file was downloaded and stays on the server until you delete it.".to_string();
            }
            TaskResult::Received(Err(e)) => self.status = format!("Receive error: {e}"),
            TaskResult::Deleted(Ok(())) => {
                self.status = "Deleted from the server.".to_string();
                self.start_refresh(ctx);
            }
            TaskResult::Deleted(Err(e)) => self.status = format!("Delete error: {e}"),
            TaskResult::Sent(Ok(rep)) => {
                self.status = summarize_send(&rep);
                if let (Some((g, _)), Some((gid, fixed))) = (&rep.group, self.srv.group_sent.take()) {
                    // helyi feloldás (hálózat nélkül), a közben érkezett lista és könyvtár szerint
                    if g.id == gid {
                        if let Ok(fresh) = resolve_group(&self.device_dir, &gid) {
                            let added = added_since(&fixed, &fresh);
                            if !added.is_empty() {
                                self.status.push_str(&format!(
                                    " | Added to the {} group meanwhile, did NOT get this file: {}. Send again to reach them.",
                                    g.name,
                                    added.join(", ")
                                ));
                            }
                        }
                    }
                }
                self.refresh_sharing_state();
            }
            TaskResult::GroupResolved(Ok((res, sync_error))) => {
                let file_len = self.selected_file.as_ref().and_then(|p| fs::metadata(p).ok()).map(|m| m.len()).unwrap_or(0);
                self.status = format!("Check the recipients of the {} group below, then confirm.", res.group.name);
                self.srv.group_confirm = Some(GroupConfirm { res, sync_error, file_len, stale_ok: false, big_ok: false });
                self.refresh_server_state();
            }
            TaskResult::GroupResolved(Err(e)) => {
                self.srv.group_confirm = None;
                self.status = format!("Group send: {e}");
                self.refresh_server_state();
            }
            TaskResult::Sent(Err(e)) => self.status = format!("Send error: {e}"),
            TaskResult::Invited(Ok(path)) => {
                self.status = format!(
                    "Invite saved: {} — it contains a private upload key for your mailbox: give it only to the person it is for, then compare the safety number.",
                    path.display()
                );
                self.refresh_server_state();
                self.refresh_sharing_state();
            }
            TaskResult::Invited(Err(e)) => self.status = format!("Invite error: {e}"),
            TaskResult::Revoked(Ok(())) => {
                self.status = "Upload key revoked: that contact can no longer send to your mailbox.".to_string();
                self.refresh_server_state();
                self.start_refresh(ctx);
            }
            TaskResult::Revoked(Err(e)) => self.status = format!("Revoke error: {e}"),
            TaskResult::OrgSubmitted(Ok(fp)) => {
                self.status = format!(
                    "Identity sent for approval. Read this fingerprint to your administrator: {}",
                    format_fingerprint(&fp)
                );
                self.start_refresh(ctx);
            }
            TaskResult::OrgSubmitted(Err(e)) => self.status = format!("Company identity error: {e}"),
            TaskResult::OrgSynced(Ok(r)) => {
                let m = &r.merge;
                if r.changed {
                    self.status = format!(
                        "Company directory updated (version {}): {} device(s); {} added, {} updated, {} no longer listed.",
                        r.version, r.entries, m.added, m.updated, m.removed
                    );
                    if m.skipped_revoked > 0 {
                        self.status.push_str(&format!(" {} revoked identity(ies) skipped.", m.skipped_revoked));
                    }
                } else {
                    self.status = "Company directory checked: no changes.".to_string();
                }
                if r.stale {
                    self.status.push_str(" WARNING: the directory is older than the company allows; ask the administrator to re-sign it.");
                }
                if !r.own_cert {
                    self.status.push_str(" Your device is not approved yet.");
                }
                match &r.policy {
                    Ok(p) if p.changed => self.status.push_str(&format!(" Company policy updated (version {}).", p.version)),
                    Ok(_) => {}
                    Err(e) => self.status.push_str(&format!(" COMPANY POLICY PROBLEM: {e}")),
                }
                match &r.groups {
                    Ok(g) if g.changed => self.status.push_str(&format!(" Company groups updated (version {}).", g.version)),
                    Ok(_) => {}
                    Err(e) => self.status.push_str(&format!(" COMPANY GROUP LIST PROBLEM: {e}")),
                }
                self.refresh_server_state();
                self.refresh_sharing_state();
            }
            TaskResult::OrgSynced(Err(e)) => {
                self.status = format!("Company directory error: {e}");
                self.refresh_server_state();
            }
            TaskResult::OrgAdopted(Ok(Some(fp))) => {
                self.status = format!(
                    "This server now has a company directory. Compare the organisation fingerprint with your administrator: {}",
                    format_fingerprint(&fp)
                );
                self.refresh_server_state();
                if self.has_credential() {
                    self.start_org_submit(ctx);
                }
            }
            TaskResult::OrgAdopted(Ok(None)) => {}
            TaskResult::OrgAdopted(Err(e)) => self.status = format!("Company directory check failed: {e}"),
            TaskResult::TotpChecked(Ok(s)) => self.srv.totp = Some(s),
            TaskResult::TotpChecked(Err(e)) => self.status = format!("Two-factor status: {e}"),
            TaskResult::TotpSetup(Ok(setup)) => {
                self.srv.totp_setup = Some(setup);
                self.status = "Add the key to your authenticator app, then type the first code to confirm.".to_string();
            }
            TaskResult::TotpSetup(Err(e)) => self.status = format!("Two-factor setup error: {e}"),
            TaskResult::TotpDone(Ok(exp)) => {
                self.srv.totp_setup = None;
                self.srv.totp_needed = false;
                self.srv.totp_code.clear();
                if let Some(t) = self.srv.totp.as_mut() {
                    t.enrolled = true;
                    t.session_expires = Some(exp);
                }
                self.status = format!("Two-factor login accepted (valid for {}).", until(exp));
                self.start_refresh(ctx);
            }
            TaskResult::TotpDone(Err(e)) => {
                self.srv.totp_code.clear();
                self.status = format!("Two-factor code not accepted: {e}");
            }
        }
    }

    fn start_totp_check(&mut self, ctx: &egui::Context) {
        self.srv.totp_checked = true;
        let dir = self.device_dir.clone();
        self.spawn_task(ctx, "Checking two-factor login…", move |_, _| {
            TaskResult::TotpChecked(totp_status(&dir).map_err(|e| format!("{e:#}")))
        });
    }

    fn start_totp_setup(&mut self, ctx: &egui::Context) {
        let dir = self.device_dir.clone();
        self.spawn_task(ctx, "Starting two-factor setup…", move |_, _| {
            TaskResult::TotpSetup(totp_enroll_begin(&dir).map_err(|e| format!("{e:#}")))
        });
    }

    fn start_totp_code(&mut self, ctx: &egui::Context) {
        let dir = self.device_dir.clone();
        let code = Zeroizing::new(self.srv.totp_code.clone());
        let enroll = self.srv.totp_setup.is_some();
        self.spawn_task(ctx, "Checking the code…", move |_, _| {
            let r = if enroll { totp_enroll_finish(&dir, &code) } else { totp_verify(&dir, &code) };
            TaskResult::TotpDone(r.map_err(|e| format!("{e:#}")))
        });
    }

    /// 3a: kétlépcsős belépés (csak ha a szerver ismeri, és a dolgozónak kötelező vagy beállította).
    fn totp_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let Some(st) = self.srv.totp.clone() else { return };
        if !st.supported || !(st.required || st.enrolled || self.srv.totp_needed) {
            return;
        }
        egui::CollapsingHeader::new("Two-factor login")
            .default_open(true)
            .show(ui, |ui| {
                let enabled = self.srv.busy.is_none();
                if let Some((secret, uri)) = self.srv.totp_setup.clone() {
                    ui.label(
                        "Add this key to your authenticator app (e.g. on your phone): type the key, or copy \
                         the link into an app that accepts otpauth:// links. Keep it secret.",
                    );
                    ui.horizontal(|ui| {
                        ui.monospace(secret.as_str());
                        if ui.small_button("Copy key").clicked() {
                            ui.output_mut(|o| o.copied_text = secret.to_string());
                        }
                        if ui.small_button("Copy link").clicked() {
                            ui.output_mut(|o| o.copied_text = uri.to_string());
                        }
                    });
                } else if !st.enrolled {
                    ui.label("Your company requires a code from an authenticator app when you use the server.");
                    if ui.add_enabled(enabled, egui::Button::new("Set up two-factor login")).clicked() {
                        self.start_totp_setup(ctx);
                    }
                    return;
                } else if let Some(exp) = st.session_expires.filter(|e| *e > now_unix_ui()) {
                    if !self.srv.totp_needed {
                        ui.colored_label(GOOD, format!("Two-factor session active ({}).", until(exp)));
                        return;
                    }
                }
                if self.srv.totp_setup.is_none() {
                    ui.colored_label(WARN, "Enter the current code from your authenticator app to use the server.");
                }
                ui.horizontal(|ui| {
                    ui.label("Code:");
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.srv.totp_code)
                            .hint_text("123456")
                            .desired_width(90.0),
                    );
                    let ready = crate::totp::normalize_code(&self.srv.totp_code).is_some();
                    let label = if self.srv.totp_setup.is_some() { "Confirm" } else { "Unlock" };
                    let go = ui.add_enabled(enabled && ready, egui::Button::new(label)).clicked()
                        || (ready && enabled && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                    if go {
                        self.start_totp_code(ctx);
                    }
                });
                ui.weak("The session lasts 12 hours and ends when you close the app.");
            });
    }

    /// A régi, egyben kirajzolt felület (a tesztek használják); a fülek külön hívják a részeit.
    #[allow(dead_code)]
    pub(crate) fn server_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        self.server_background(&ctx);

        ui.add_space(16.0);
        ui.separator();
        ui.heading("Send and receive through a server");
        ui.label(
            "The server only stores encrypted data for a few days: it cannot read your files and \
             knows no names. Contacts whose invite contains a mailbox get your files without you \
             passing a file around.",
        );
        self.server_send_ui(ui);
        self.server_connect_ui(ui);
        self.busy_ui(ui);
    }

    /// Minden képkockán lefut (bármelyik fülön): a háttérfeladat eredménye és az
    /// automatikus postaláda-ellenőrzés.
    pub(crate) fn server_background(&mut self, ctx: &egui::Context) {
        self.poll_server_task(ctx);
        // ── Automatikus lekérdezés ──
        // 3a: egyszer megnézzük, kér-e a szerver kétlépcsős belépést.
        if self.srv.profile.is_some() && !self.srv.totp_checked && self.srv.busy.is_none() {
            self.start_totp_check(ctx);
        }
        if self.srv.profile.is_some() && self.srv.auto_poll && self.srv.busy.is_none() && !self.srv.totp_needed {
            let due = self
                .srv
                .last_poll
                .map(|t| t.elapsed() >= POLL_EVERY)
                .unwrap_or(true);
            if due {
                self.start_refresh(ctx);
            }
            ctx.request_repaint_after(Duration::from_secs(5));
        }
    }

    pub(crate) fn srv_busy(&self) -> bool {
        self.srv.busy.is_some()
    }

    /// A küldés gombja és az előre-titkosság beállítása.
    pub(crate) fn server_send_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        ui.add_space(6.0);
        let with_mailbox = self
            .contacts
            .iter()
            .filter(|c| self.selected_contacts.contains(&c.fingerprint) && c.mailbox.is_some())
            .count();
        let selected = self.selected_contacts.len();
        ui.horizontal(|ui| {
            let enabled = self.srv.busy.is_none();
            if ui
                .add_enabled(enabled, egui::Button::new("Send selected file to selected contacts"))
                .clicked()
            {
                self.start_send(&ctx, false);
            }
            ui.label(format!("({with_mailbox} of {selected} selected contact(s) have a mailbox)"));
        });
        if self.srv.confirm_stale_send {
            ui.group(|ui| {
                ui.colored_label(
                    WARN,
                    "The company directory is older than your company allows. A colleague who was removed or \
                     whose device was revoked recently may still be listed. Send anyway?",
                );
                ui.horizontal(|ui| {
                    if ui.button("Send anyway").clicked() {
                        self.start_send(&ctx, true);
                    }
                    if ui.button("Cancel").clicked() {
                        self.srv.confirm_stale_send = false;
                    }
                });
            });
        }
        ui.horizontal(|ui| {
            ui.label("Forward secrecy:");
            let cur = self.srv.forward_secrecy;
            egui::ComboBox::from_id_source("fs_policy")
                .selected_text(match cur {
                    ForwardSecrecy::Required => "Required (recommended)",
                    ForwardSecrecy::Preferred => "Preferred (falls back to long-term key)",
                    ForwardSecrecy::Off => "Off (long-term key)",
                })
                .show_ui(ui, |ui| {
                    // 3c: a házirend által nem engedett (lazább) választás nem jelenik meg.
                    for (fs, label) in [
                        (ForwardSecrecy::Required, "Required (recommended)"),
                        (ForwardSecrecy::Preferred, "Preferred (falls back to long-term key)"),
                        (ForwardSecrecy::Off, "Off (long-term key)"),
                    ] {
                        if self.srv.policy.clamp_fs(fs) == fs {
                            ui.selectable_value(&mut self.srv.forward_secrecy, fs, label);
                        }
                    }
                });
            if self.srv.policy.settings.is_some() && self.srv.policy.clamp_fs(ForwardSecrecy::Off) != ForwardSecrecy::Off {
                ui.weak("(limited by your company's policy)");
            }
        });
        if let Some(why) = self.srv.policy.send_blocked() {
            ui.colored_label(BAD, why);
        }
        match self.srv.forward_secrecy {
            ForwardSecrecy::Required => {
                ui.label("Each recipient's file uses a one-time key that they delete after opening it. You get no copy for yourself, and a recipient who has no one-time key available yet is skipped.");
            }
            ForwardSecrecy::Preferred => {
                ui.colored_label(WARN, "If a one-time key is missing (the server can withhold them), the file silently uses the long-term key: no forward secrecy for that recipient.");
            }
            ForwardSecrecy::Off => {
                ui.colored_label(WARN, "A later leak of a recipient's long-term key would expose every file sent this way.");
            }
        }

    }

    /// Csatlakozás, saját postaláda, beérkezett fájlok, kiadott kulcsok.
    pub(crate) fn server_connect_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        // ── Csatlakozás / saját postaláda ──
        if let Some(e) = &self.srv.profile_error {
            ui.colored_label(BAD, format!("Server profile problem: {e}"));
        }
        match self.srv.profile.clone() {
            None => {
                ui.label("To RECEIVE files, connect to a server: paste the code its operator gave you.");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.srv.code_input)
                            .hint_text("2bsrv1:…")
                            .desired_width(260.0),
                    );
                    let enabled = self.srv.busy.is_none() && !self.srv.code_input.trim().is_empty();
                    if ui.add_enabled(enabled, egui::Button::new("Connect")).clicked() {
                        let dir = self.device_dir.clone();
                        let code = self.srv.code_input.clone();
                        self.spawn_task(&ctx, "Connecting…", move |_, _| {
                            TaskResult::Connected(
                                connect_with_server_code(&dir, &code).map_err(|e| format!("{e:#}")),
                            )
                        });
                    }
                });
                if self.srv.code_input.trim().is_empty() {
                    ui.weak("Paste the code first (it starts with 2bsrv1:).");
                } else if !self.srv.code_input.trim().starts_with("2bsrv1:") {
                    ui.colored_label(WARN, "That does not look like a server code: it must start with 2bsrv1:");
                }
            }
            Some(p) => {
                ui.horizontal(|ui| {
                    ui.colored_label(GOOD, "Connected");
                    ui.label(format!("{}  ·  mailbox {}", p.addr, &p.mailbox_id[..8]));
                });
                self.totp_ui(ui, &ctx);
                if p.org_fp.is_some() || self.srv.org_state.is_some() || self.srv.org_error.is_some() {
                    self.org_directory_ui(ui, &ctx);
                }
                ui.horizontal(|ui| {
                    let enabled = self.srv.busy.is_none();
                    if ui.add_enabled(enabled, egui::Button::new("Check mailbox now")).clicked() {
                        self.start_refresh(&ctx);
                    }
                    ui.checkbox(&mut self.srv.auto_poll, "Check automatically every minute");
                });
                ui.horizontal(|ui| {
                    ui.checkbox(
                        &mut self.srv.include_mailbox,
                        "Put my mailbox into new invites (so contacts can send to me)",
                    );
                });
                ui.horizontal(|ui| {
                    ui.label("Invite is for:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.srv.token_label)
                            .hint_text("a name, to recognise this invite later")
                            .desired_width(200.0),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label(format!("Received files are saved to: {}", self.default_save_dir().display()));
                    if ui.small_button("Change…").clicked() {
                        if let Some(d) = FileDialog::new().pick_folder() {
                            self.srv.save_dir = Some(d);
                        }
                    }
                });
                ui.checkbox(
                    &mut self.srv.delete_after_receive,
                    "Delete a file from the server after it was received and decrypted",
                );

                // ── Beérkezett fájlok ──
                ui.add_space(6.0);
                ui.label(format!("Waiting in your mailbox ({}):", self.srv.inbox.len()));
                let mut receive: Option<FileInfo> = None;
                let mut delete: Option<String> = None;
                for f in self.srv.inbox.clone() {
                    ui.horizontal(|ui| {
                        ui.label(format!("{} · {}", ago(f.received_unix), human_size(f.size)));
                        let enabled = self.srv.busy.is_none();
                        if ui.add_enabled(enabled, egui::Button::new("Receive")).clicked() {
                            receive = Some(f.clone());
                        }
                        if ui.add_enabled(enabled, egui::Button::new("Delete")).clicked() {
                            delete = Some(f.fid.clone());
                        }
                    });
                }
                if let Some(f) = receive {
                    self.start_receive(&ctx, f);
                }
                if let Some(fid) = delete {
                    let dir = self.device_dir.clone();
                    self.spawn_task(&ctx, "Deleting…", move |_, _| {
                        TaskResult::Deleted(
                            Inbox::open(&dir)
                                .and_then(|mut i| i.delete(&fid))
                                .map_err(|e| format!("{e:#}")),
                        )
                    });
                }

                // ── Kiadott feltöltő-kulcsok ──
                ui.add_space(6.0);
                egui::CollapsingHeader::new(format!("Invites I issued ({})", self.srv.issued.len()))
                    .show(ui, |ui| {
                        ui.label(
                            "Each invite carries its own upload key. If someone misuses it or an \
                             invite leaked, revoke that key: nobody else is affected.",
                        );
                        let mut revoke: Option<String> = None;
                        for t in self.srv.issued.clone() {
                            let usage = self
                                .srv
                                .tokens
                                .iter()
                                .find(|u| u.token_hash_b64 == t.token_hash_b64)
                                .map(|u| format!("today: {} file(s), {}", u.files_today, human_size(u.bytes_today)))
                                .unwrap_or_else(|| "usage unknown (check the mailbox)".to_string());
                            ui.horizontal(|ui| {
                                ui.label(format!("{} — {} — {}", t.label, ago(t.created_unix), usage));
                                let enabled = self.srv.busy.is_none();
                                if ui.add_enabled(enabled, egui::Button::new("Revoke")).clicked() {
                                    revoke = Some(t.token_hash_b64.clone());
                                }
                            });
                        }
                        if let Some(h) = revoke {
                            let dir = self.device_dir.clone();
                            self.spawn_task(&ctx, "Revoking…", move |_, _| {
                                TaskResult::Revoked(
                                    revoke_issued_token(&dir, &h).map_err(|e| format!("{e:#}")),
                                )
                            });
                        }
                    });

                // ── Lecsatlakozás ──
                ui.add_space(6.0);
                if self.srv.confirm_disconnect {
                    ui.colored_label(
                        WARN,
                        "Disconnect? The mailbox key on this device is deleted: files still waiting \
                         on the server and every invite you gave out stop working.",
                    );
                    ui.horizontal(|ui| {
                        if ui.button("Yes, disconnect").clicked() {
                            match forget_server_profile(&self.device_dir) {
                                Ok(()) => {
                                    self.srv.inbox.clear();
                                    self.srv.tokens.clear();
                                    self.srv.confirm_disconnect = false;
                                    self.srv.totp = None;
                                    self.srv.totp_checked = false;
                                    self.srv.totp_needed = false;
                                    self.srv.totp_setup = None;
                                    self.status = "Disconnected from the server.".to_string();
                                    self.refresh_server_state();
                                }
                                Err(e) => self.status = format!("Disconnect error: {e:#}"),
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            self.srv.confirm_disconnect = false;
                        }
                    });
                } else if ui.small_button("Disconnect from this server…").clicked() {
                    self.srv.confirm_disconnect = true;
                }
            }
        }

    }

    /// Céges szerver: a saját identitás jóváhagyása és a cégkönyvtár.
    fn org_directory_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        egui::CollapsingHeader::new("Company directory")
            .default_open(true)
            .show(ui, |ui| {
                ui.label(
                    "Your company's administrator approves each device once. After that the app \
                     lists your colleagues automatically, and you can send to them by name without invites. \
                     Files from senders outside the company directory are refused.",
                );
                if let Some(e) = self.srv.org_error.clone() {
                    ui.colored_label(BAD, e);
                }
                let org_fp = self
                    .srv
                    .org_state
                    .as_ref()
                    .map(|s| s.org_fp().to_string())
                    .or_else(|| self.srv.profile.as_ref().and_then(|p| p.org_fp.clone()));
                if let Some(fp) = &org_fp {
                    ui.horizontal(|ui| {
                        ui.label("Organisation key:");
                        ui.monospace(format_fingerprint(fp));
                    });
                }
                if self.srv.org_state.as_ref().map(|s| s.pin_source == PIN_FROM_SERVER).unwrap_or(false) {
                    ui.colored_label(
                        WARN,
                        "This organisation key came from the server, not from a company enrolment code. \
                         Compare it with your administrator (in person or by phone) before trusting the directory.",
                    );
                }
                if let Some(fp) = &self.srv.own_fp {
                    ui.label("Your identity fingerprint (read it to the administrator when they approve you):");
                    ui.monospace(format_fingerprint(fp));
                }
                ui.horizontal(|ui| {
                    let enabled = self.srv.busy.is_none() && self.srv.org_error.is_none();
                    if ui
                        .add_enabled(enabled, egui::Button::new("Send my identity for approval"))
                        .on_hover_text("Needed once per device (again only if you reset your identity)")
                        .clicked()
                    {
                        self.start_org_submit(ctx);
                    }
                    if ui.add_enabled(enabled, egui::Button::new("Update company directory")).clicked() {
                        self.start_org_sync(ctx);
                    }
                    if ui
                        .add_enabled(self.srv.busy.is_none(), egui::Button::new("Forget company directory…"))
                        .clicked()
                    {
                        self.srv.confirm_forget_org = true;
                    }
                });
                if self.srv.confirm_forget_org {
                    ui.horizontal(|ui| {
                        ui.colored_label(
                            WARN,
                            "Forget the organisation key and directory? Contacts stay, but lose their company mark.",
                        );
                        if ui.button("Forget").clicked() {
                            self.srv.confirm_forget_org = false;
                            self.srv.org_adopt_tried = true;
                            self.status = match forget_org(&self.device_dir) {
                                Ok(()) => "Company directory forgotten.".to_string(),
                                Err(e) => format!("Could not forget the company directory: {e:#}"),
                            };
                            self.refresh_server_state();
                            self.refresh_sharing_state();
                        }
                        if ui.button("Cancel").clicked() {
                            self.srv.confirm_forget_org = false;
                        }
                    });
                }
                let now = now_unix_ui();
                match &self.srv.org_state {
                    Some(st) if st.snapshot_version > 0 => {
                        if st.stale(now) {
                            ui.colored_label(
                                BAD,
                                format!(
                                    "The directory is out of date (signed {}): ask the administrator to re-sign it. \
                                     Sending to colleagues asks for confirmation until then.",
                                    ago(st.issued_unix)
                                ),
                            );
                        } else {
                            ui.weak(format!(
                                "Directory version {}, signed {}, checked {}: {} device(s).",
                                st.snapshot_version,
                                ago(st.issued_unix),
                                ago(st.synced_unix),
                                st.entries
                            ));
                        }
                        match &st.own_cert {
                            Some(c) if c.not_after > now => {
                                let days = (c.not_after - now) / 86_400;
                                let text = format!("Your device is approved as {} (certificate valid {} more day(s)).", c.display_name, days);
                                if days < 30 {
                                    ui.colored_label(WARN, text);
                                } else {
                                    ui.colored_label(GOOD, text);
                                }
                            }
                            _ => {
                                ui.weak("Your device is not in the directory yet (waiting for the administrator).");
                            }
                        }
                    }
                    _ => {
                        ui.weak("Not updated yet. After the administrator approved you, press Update.");
                    }
                }
                self.policy_ui(ui);
            });
    }

    /// 3c: az érvényes házirend megjelenítése (mindig kirajzolható, minden állapotban).
    pub(crate) fn policy_ui(&mut self, ui: &mut egui::Ui) {
        let p = self.srv.policy.clone();
        ui.add_space(4.0);
        egui::CollapsingHeader::new(match (&p.settings, p.strict) {
            (None, _) => "Company policy: none".to_string(),
            (Some(_), true) => "Company policy: STRICT DEFAULTS (problem)".to_string(),
            (Some(_), false) => format!("Company policy: version {}", p.version),
        })
        .id_source("company_policy")
        .default_open(p.fault.is_some() || p.stale)
        .show(ui, |ui| {
            if let Some(f) = &p.fault {
                ui.colored_label(
                    BAD,
                    if p.strict {
                        format!("The company policy could not be accepted: {f}. Strict defaults are in force until a valid one arrives.")
                    } else {
                        format!("A newer company policy was refused: {f}. The last valid policy stays in force.")
                    },
                );
            }
            if p.stale {
                ui.colored_label(
                    WARN,
                    format!(
                        "The company policy is out of date (signed {}): the server may be withholding a newer one. \
                         Ask the administrator to re-sign the directory.",
                        ago(p.issued_unix)
                    ),
                );
            }
            match &p.settings {
                None => {
                    ui.weak("Your company has not published a policy: the app's built-in behaviour applies.");
                }
                Some(st) => {
                    if !p.strict {
                        ui.weak(format!("Signed by your organisation key {}.", ago(p.issued_unix)));
                    }
                    egui::Grid::new("policy_grid").striped(true).show(ui, |ui| {
                        for (k, v) in st.describe() {
                            ui.label(k);
                            ui.monospace(v);
                            ui.weak(match k {
                                "allow_guests" | "max_file_mb" | "retention_days" | "totp_every_hours" => "server",
                                _ => "this app",
                            });
                            ui.end_row();
                        }
                    });
                    if st.unlock_min == crate::org::policy::UnlockMin::KeystoreOnly {
                        ui.weak("keystore_only: this app version does not offer keystore-only unlock; PIN rules apply.");
                    }
                    ui.weak(
                        "The policy binds this app as an honest client; it is not data-loss prevention (DLP). \
                         Rules marked \"server\" are enforced by the server for every app version.",
                    );
                }
            }
        });
    }

    /// Folyamatjelző a háttérfeladathoz.
    pub(crate) fn busy_ui(&mut self, ui: &mut egui::Ui) {
        if let Some(label) = self.srv.busy.clone() {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(label);
                let (a, b) = self.srv.progress;
                if b > 0 {
                    ui.add(
                        egui::ProgressBar::new((a as f32 / b as f32).clamp(0.0, 1.0))
                            .desired_width(180.0)
                            .text(format!("{} / {}", human_size(a), human_size(b))),
                    );
                }
                if ui.button("Cancel").clicked() {
                    self.srv.cancel.store(true, Ordering::SeqCst);
                }
            });
        }

    }
}

fn summarize_send(rep: &SendReport) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some((g, d)) = &rep.group {
        parts.push(format!("group {} (group list version {}, directory version {d})", g.name, g.groups_version));
    }
    for d in &rep.deliveries {
        match &d.result {
            Ok(_) if d.forward_secret => {
                parts.push(format!("delivered to {} (forward secret)", d.contact_label))
            }
            Ok(_) => parts.push(format!(
                "delivered to {} (long-term key: no forward secrecy)",
                d.contact_label
            )),
            Err(e) => parts.push(format!("FAILED for {}: {}", d.contact_label, e)),
        }
    }
    if !rep.without_mailbox.is_empty() {
        parts.push(format!(
            "no mailbox for {} (send them the .2brecip file another way{})",
            rep.without_mailbox.join(", "),
            if rep.skipped_no_prekey.is_empty() {
                ""
            } else {
                ", or set forward secrecy to Preferred/Off"
            }
        ));
    }
    if !rep.skipped_withdrawn.is_empty() {
        parts.push(format!(
            "NOT sent to {} (removed from the company directory; the file was not encrypted for them)",
            rep.skipped_withdrawn.join(", ")
        ));
    }
    if !rep.skipped_members.is_empty() {
        parts.push(format!(
            "skipped group member(s): {} (the file was not encrypted for them)",
            rep.skipped_members.join(", ")
        ));
    }

    if let Some(p) = &rep.local_copy {
        parts.push(format!("encrypted copy kept at {}", p.display()));
    }
    if rep.original_deleted {
        parts.push("original securely deleted".to_string());
    }
    parts.join(" | ")
}

/// Egy beérkezett fájl letöltése, visszafejtése és (kérésre) törlése a szerverről.
fn receive_one(
    device_dir: &Path,
    save_dir: &Path,
    cred: crate::Credential<'_>,
    info: &FileInfo,
    delete_after: bool,
    progress: &mut dyn FnMut(u64, u64),
    cancel: &AtomicBool,
) -> Result<Received> {
    fs::create_dir_all(save_dir)?;
    let mut inbox = Inbox::open(device_dir)?;
    // A fid a szerverről jön: soha nem szeletelünk benne ellenőrzés nélkül.
    let short = info.fid.get(..8).filter(|s| is_hex_id(&info.fid) && !s.is_empty()).ok_or_else(|| anyhow!("Invalid file description from the server"))?;
    let mut dest = save_dir.join(format!("received-{short}.2brecip"));
    let mut i = 1;
    while dest.exists() {
        dest = save_dir.join(format!("received-{short}_{i}.2brecip"));
        i += 1;
    }
    inbox.download(info, &dest, progress, cancel)?;
    match crate::decrypt_v6_with(&dest, device_dir, cred, SenderPolicy::ContactsOnly) {
        Ok(out) => {
            let _ = fs::remove_file(&dest);
            let server_note = if delete_after {
                match inbox.delete(&info.fid) {
                    Ok(()) => None,
                    Err(e) => Some(format!("could not delete it from the server: {e:#}")),
                }
            } else {
                None
            };
            let mut summary = sender_summary(&out.sender);
            if let Some(g) = crate::sharing_ui::group_line(&out) {
                summary.push_str(&format!(" | {g}"));
            }
            if out.forward_secret {
                if out.key_erased {
                    summary.push_str(
                        " | Forward secret: the single-use key was erased, so this file can NOT be opened again — keep the decrypted copy",
                    );
                } else {
                    summary.push_str(
                        " | WARNING: forward-secret file, but erasing its single-use key failed — keep the decrypted copy and restart the app",
                    );
                }
            }
            Ok(Received::Decrypted {
                summary,
                path: out.path,
                server_note,
            })
        }
        Err(e) => match e.downcast_ref::<UnknownSenderError>() {
            Some(u) => Ok(Received::UnknownSender {
                file: dest,
                err: u.clone(),
            }),
            None => {
                let _ = fs::remove_file(&dest);
                Err(e)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phase0_tests::{keystore_available, KEYSTORE_LOCK};

    fn frame(app: &mut App) {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.server_ui(ui));
        });
    }

    fn wait_idle(app: &mut App, ctx: &egui::Context) {
        for _ in 0..1500 {
            app.poll_server_task(ctx);
            if app.srv.busy.is_none() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("task did not finish");
    }

    fn fake_profile() -> ServerProfile {
        ServerProfile {
            version: 1,
            addr: "127.0.0.1:7443".into(),
            pins: vec!["00".repeat(32)],
            mailbox_id: "ab".repeat(16),
            protection_mode: String::new(),
            mak_protected_b64: String::new(),
            enrolled_unix: 0,
            org_fp: None,
        }
    }

    /// 3c: a házirend-panel minden állapotban kirajzolható (nincs, érvényes, elavult, elutasított
    /// újabb, szigorú alapérték), és az FS-választó a házirendhez szigorodik. Kulcstár nem kell.
    #[test]
    fn policy_panel_renders_in_every_state_and_clamps_fs() {
        use crate::mailbox::EffectivePolicy;
        use crate::org::policy::{FsPolicy, PolicySettings, UnlockMin};
        let mut app = App::default();
        let draw = |app: &mut App| {
            let ctx = egui::Context::default();
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    app.policy_ui(ui);
                    app.server_send_ui(ui);
                });
            });
        };
        draw(&mut app);
        let mut st = PolicySettings::initial();
        st.fs_policy = FsPolicy::Required;
        st.unlock_min = UnlockMin::KeystoreOnly;
        st.min_client_version = "99.0.0".into();
        let states = [
            EffectivePolicy { settings: Some(st.clone()), version: 7, issued_unix: 1, ..Default::default() },
            EffectivePolicy { settings: Some(st.clone()), version: 7, issued_unix: 1, stale: true, ..Default::default() },
            EffectivePolicy { settings: Some(st.clone()), version: 7, fault: Some("bad signature".into()), ..Default::default() },
            EffectivePolicy {
                settings: Some(PolicySettings::strict()),
                fault: Some("bad signature".into()),
                strict: true,
                ..Default::default()
            },
        ];
        for p in states {
            app.srv.policy = p;
            app.srv.forward_secrecy = app.srv.policy.clamp_fs(ForwardSecrecy::Off);
            // a házirend Required; a szigorú alapérték Preferred (nem zár ki az előkulcs nélküli címzettől)
            let want = if app.srv.policy.strict { ForwardSecrecy::Preferred } else { ForwardSecrecy::Required };
            assert_eq!(app.srv.forward_secrecy, want);
            draw(&mut app);
        }
    }

    #[test]
    fn server_ui_renders_in_every_state() {
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let mut app = App::default();
        app.device_dir = root.path().join("dev");
        app.refresh_server_state();
        frame(&mut app); // nincs kapcsolat

        app.srv.profile = Some(fake_profile());
        app.srv.totp_checked = true; // a teszt ne indítson hálózati feladatot
        app.srv.inbox = vec![FileInfo {
            fid: "cd".repeat(16),
            size: 5 << 20,
            parts: 2,
            received_unix: 1,
        }];
        app.srv.issued = vec![IssuedToken {
            token_hash_b64: "AAAA".into(),
            label: "Bob".into(),
            created_unix: 1,
        }];
        app.srv.tokens = vec![TokenInfo {
            token_hash_b64: "AAAA".into(),
            files_today: 1,
            bytes_today: 10,
        }];
        frame(&mut app); // csatlakozva

        app.srv.confirm_disconnect = true;
        app.srv.busy = Some("Sending…".into());
        app.srv.progress = (10, 100);
        frame(&mut app);
        app.srv.profile_error = Some("broken".into());
        frame(&mut app);

        // 3a: a kétlépcsős belépés minden állapota.
        app.srv.totp_checked = true; // ne induljon hálózati feladat
        app.srv.busy = None;
        for (required, enrolled, session, needed, setup) in [
            (true, false, None, false, false),
            (true, false, None, false, true),
            (true, true, None, false, false),
            (true, true, Some(now_unix_ui() + 3600), false, false),
            (true, true, Some(now_unix_ui() + 3600), true, false),
            (false, false, None, true, false),
        ] {
            app.srv.totp = Some(TotpState { supported: true, required, enrolled, session_expires: session });
            app.srv.totp_needed = needed;
            app.srv.totp_setup = setup.then(|| (Zeroizing::new("GEZDGNBV".into()), Zeroizing::new("otpauth://totp/x".into())));
            app.srv.totp_code = "123456".into();
            frame(&mut app);
        }
        app.srv.totp = Some(TotpState::default()); // régi szerver: nincs blokk
        frame(&mut app);
    }

    #[test]
    fn background_task_plumbing() {
        let ctx = egui::Context::default();
        let mut app = App::default();
        // eredmény + folyamatjelzés
        app.spawn_task(&ctx, "t", |prog, _| {
            prog(1, 2);
            TaskResult::Revoked(Err("nope".into()))
        });
        assert!(app.srv.busy.is_some());
        // egyszerre csak egy feladat: a második kérés eldobódik
        app.spawn_task(&ctx, "second", |_, _| TaskResult::Deleted(Ok(())));
        assert_eq!(app.srv.busy.as_deref(), Some("t"));
        wait_idle(&mut app, &ctx);
        assert!(app.status.contains("Revoke error: nope"), "{}", app.status);

        // összeomló háttérszál nem ragadhatja be a felületet
        app.spawn_task(&ctx, "boom", |_, _| panic!("worker panic"));
        wait_idle(&mut app, &ctx);
        assert!(app.status.contains("stopped unexpectedly"), "{}", app.status);
        assert!(app.srv.busy.is_none());
    }

    #[test]
    fn helpers_format_sanely() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(1536), "1.5 KiB");
        assert_eq!(human_size(5 << 20), "5.0 MiB");
        assert_eq!(ago(0).contains("days ago"), true);
    }

    /// 3e-2: a csoportválasztó („név: N tag, M eszköz”), a lista hiánya és hibája, a megerősítés
    /// számai (kihagyott tag, változatok, feltöltés), a 256 fölötti elutasítás küldőgomb nélkül, és
    /// a megerősítést kérő jelölők (elavult, 1 GiB fölött). A címzett oldali „Group: …” sor.
    #[test]
    fn group_picker_and_confirmation_are_drawn_with_the_real_numbers() {
        use crate::mailbox::{GroupMember, GroupResolution, GroupSummary, OrgGroupsView};
        use crate::sharing_ui::tests::{drawn_text, plain_contact};
        let root = tempfile::tempdir().unwrap();
        let mut app = App::default();
        app.device_dir = root.path().join("dev");
        let draw = |app: &mut App| drawn_text(app, |app, ui| app.group_picker_ui(ui));

        // nincs érvényes lista
        app.srv.org_groups = OrgGroupsView { fault: Some("signature check failed".into()), ..Default::default() };
        let t = draw(&mut app);
        assert!(t.contains("No valid company group list"), "{t}");
        assert!(t.contains("signature check failed"), "{t}");
        assert!(!t.contains("Send selected file to the"), "{t}");

        // van lista: a választó a számokkal
        let g = |id: &str, name: &str| crate::org::groups::OrgGroup { id: id.into(), name: name.into(), members: vec![] };
        app.srv.org_groups = OrgGroupsView {
            available: true,
            version: 9,
            groups: vec![g(&"a1".repeat(16), "Pénzügy"), g(&"b2".repeat(16), "Jog")],
            ..Default::default()
        };
        app.srv.group_summaries = vec![
            GroupSummary { id: "a1".repeat(16), name: "Pénzügy".into(), members: 61, devices: 271 },
            GroupSummary { id: "b2".repeat(16), name: "Jog".into(), members: 3, devices: 4 },
        ];
        let t = draw(&mut app);
        assert!(t.contains("Pénzügy: 61 member(s), 271 device(s)") && t.contains("Jog: 3 member(s), 4 device(s)"), "{t}");
        assert!(!t.contains("Send selected file to the"), "no group chosen yet");
        app.srv.selected_group = Some("b2".repeat(16));
        assert!(draw(&mut app).contains("Send selected file to the Jog group…"));
        app.srv.org_groups.stale = true;
        app.srv.org_groups.fault = Some("older than the version already accepted".into());
        let t = draw(&mut app);
        assert!(t.contains("out of date") && t.contains("(version 9) is used"), "{t}");

        // megerősítés
        let res = |devs: &[usize], stale: bool| GroupResolution {
            group: crate::sharing::GroupRefV8 { id: "b2".repeat(16), name: "Jog".into(), groups_version: 9 },
            directory_version: 31,
            members: devs.iter().enumerate().map(|(i, d)| GroupMember { name: format!("Tag {i}"), devices: *d }).collect(),
            recipients: (0..devs.iter().sum::<usize>() + 1).map(plain_contact).collect(),
            own_other_devices: 1,
            skipped: vec!["Tóth Dóra (disabled)".into()],
            sender_is_member: true,
            stale,
        };
        app.include_self = true;
        app.srv.group_confirm = Some(GroupConfirm { res: res(&[2, 1, 1], false), sync_error: None, file_len: 10 << 20, stale_ok: false, big_ok: false });
        let t = draw(&mut app);
        assert!(t.contains("3 member(s) with 4 device(s) + your 1 other device(s) + your own copy: 6 recipient(s)."), "{t}");
        assert!(t.contains("Skipped (they get nothing): Tóth Dóra (disabled)"), "{t}");
        assert!(t.contains("Group list version 9, company directory version 31"), "{t}");
        let per = crate::encrypted_size_estimate(10 << 20, 6);
        assert!(t.contains(&format!("({} × {})", 5, human_size(per))), "{t}");
        assert!(t.contains("Send to 6 recipient(s)") && !t.contains("I understand") && !t.contains("Yes, upload"), "{t}");

        // elavult + 1 GiB fölött: két jelölő
        app.srv.group_confirm = Some(GroupConfirm { res: res(&[2, 2, 1], true), sync_error: Some("connection refused".into()), file_len: 300 << 20, stale_ok: false, big_ok: false });
        let t = draw(&mut app);
        assert!(t.contains("I understand, send anyway") && t.contains("Yes, upload"), "{t}");
        assert!(t.contains("connection refused"), "{t}");

        // 256 fölött: a valódi számok, küldőgomb nincs
        app.srv.group_confirm = Some(GroupConfirm { res: res(&[128, 128], false), sync_error: None, file_len: 1, stale_ok: false, big_ok: false });
        let t = draw(&mut app);
        assert!(t.contains("make") && t.contains("258 recipients") && t.contains("at most 256"), "{t}");
        assert!(!t.contains("Send to 258"), "{t}");

        // 6.4/3: a jelentés csak az időközben felvett tagokat nevezi meg
        let fixed: std::collections::HashSet<String> = res(&[2, 1], false).recipients.iter().map(|c| c.fingerprint.clone()).collect();
        assert!(added_since(&fixed, &res(&[2, 1], false)).is_empty());
        let mut grown = res(&[2, 1], false);
        let mut e1 = plain_contact(900);
        e1.label = "Varga Erik".into();
        let mut e2 = plain_contact(901);
        e2.label = "Varga Erik".into();
        grown.recipients.extend([e1, e2]);
        grown.recipients.remove(0); // akit közben kivettek: nem számít
        assert_eq!(added_since(&fixed, &grown), vec!["Varga Erik".to_string()]);

        // címzett oldal
        let mut out = crate::sharing::V6Outcome {
            path: root.path().join("x"),
            original_name: "x".into(),
            file_len: 0,
            created_unix: 0,
            sender: crate::sharing::SenderInfo {
                fingerprint: "00".repeat(32),
                claimed_name: "S".into(),
                bundle: plain_contact(0).bundle,
                contact_label: None,
                verified: false,
            },
            forward_secret: false,
            key_erased: true,
            group: None,
            directory_version: 0,
        };
        assert!(crate::sharing_ui::group_line(&out).is_none());
        out.group = Some(crate::sharing::GroupRefV8 { id: "b2".repeat(16), name: "Jog".into(), groups_version: 9 });
        out.directory_version = 31;
        assert_eq!(
            crate::sharing_ui::group_line(&out).unwrap(),
            "Group: Jog (as stated by the sender; group list version 9, directory version 31)"
        );
    }
}

fn now_unix_ui() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
