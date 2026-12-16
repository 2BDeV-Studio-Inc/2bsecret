//! 3d-3: távoli admin panel (`twobsecret-admin --server`). Az admin a saját gépéről, a saját dolgozói
//! eszközével kezeli a cég szerverét; a jogosultságot a szerver kapuja dönti el (docs/PHASE3D-PERMISSIONS.md).
//!
//! * A kapcsolat a szerver rögzített kulcsát ellenőrzi (az eszköz profiljából), minden kérésnél újra.
//! * A cégkulcs csak az admin gépén lehet: a panel a kiexportált kulcsfájllal ír alá, és csak ha a
//!   kulcs ujjlenyomata az eszközön rögzített cégkulcsé. Hogy a kulcs nincs a szerveren, azt a szerver
//!   minden `Admin*` kérésnél ellenőrzi (`admin_disabled`); a panel ilyenkor semmit nem enged.
//! * Alacsony kockázat (S): kód 5 percen belül (a panel kijelzi az ablakot). Magas kockázat (Ú): minden
//!   művelethez új kód, külön mezőben.
//! * A beírt jelszó, a kódok és a feloldott cégkulcs legfeljebb 5 percig maradnak a memóriában.
//! * A hálózati műveletek háttérszálon futnak; egyszerre egy.

use crate::mailbox::remote_admin::{self as ra, RemoteAdmin, FRESH_WINDOW_SECS};
use crate::org::groups::OrgGroup;
use crate::org::policy::{PolicySettings, VerifiedPolicy};
use crate::staff_ui::{groups_editor, GroupsDraft, StaffRef};
use crate::org::OrgSigner;
use crate::proto::*;
use crate::server::org::Publication;
use eframe::egui;
use std::path::PathBuf;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// A beírt cégkulcs-jelszó és a feloldott cégkulcs legfeljebb ennyi ideig marad a memóriában.
pub(crate) const SECRET_TTL: Duration = Duration::from_secs(5 * 60);
/// Automatikus frissítés (a szerver `Admin*` kvótáját kímélve).
const AUTO_REFRESH: Duration = Duration::from_secs(60);

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn mmss(secs: u64) -> String {
    format!("{}:{:02}", secs / 60, secs % 60)
}

/// A panel állapota.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Phase {
    /// A cégkulcs ujjlenyomata a szervertől jött (TOFU): az admin előbb összeveti a teljes
    /// ujjlenyomatot. Addig semmi nem megy a hálózatra.
    ConfirmPin,
    /// Még nem kérdeztük le a szervert.
    Connecting,
    /// A kapcsolat vagy a szerver nem használható (rossz kulcs, régi szerver, nem admin).
    Failed(String),
    /// Kód kell a munkamenethez.
    NeedCode,
    /// A távoli mód ki van kapcsolva, vagy a cégkulcs a szerveren van: semmi nem engedett.
    Disabled(String),
    Ready,
}

/// Egy megerősítendő, magas kockázatú (Ú) művelet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Risky {
    Disable { id: String, name: String, disabled: bool },
    Remove { id: String, name: String },
    Role { id: String, name: String, admin: bool },
    Reset2fa { id: String, name: String },
}

impl Risky {
    fn title(&self) -> String {
        match self {
            Risky::Disable { name, disabled: true, .. } => format!("Disable {name}"),
            Risky::Disable { name, .. } => format!("Enable {name}"),
            Risky::Remove { name, .. } => format!("Remove {name}"),
            Risky::Role { name, admin: true, .. } => format!("Make {name} an administrator"),
            Risky::Role { name, .. } => format!("Make {name} a member"),
            Risky::Reset2fa { name, .. } => format!("Reset two-factor login of {name}"),
        }
    }

    fn explain(&self) -> &'static str {
        match self {
            Risky::Disable { disabled: true, .. } => {
                "Their devices are refused at once. At the next directory publication their certificates are revoked."
            }
            Risky::Disable { .. } => "They can log in again; publish the directory to give their devices certificates again.",
            Risky::Remove { .. } => "The employee and their mailboxes are deleted from the server. This cannot be undone.",
            Risky::Role { admin: true, .. } => {
                "Takes effect after the next directory publication (the role is in the signed certificate)."
            }
            Risky::Role { .. } => "Takes effect at once, without signing.",
            Risky::Reset2fa { .. } => {
                "Their two-factor secret is deleted and their open sessions end; they set it up again in their app."
            }
        }
    }
}

/// Aláírt, még el nem küldött közzététel (a megerősítő ablakhoz).
pub(crate) struct Planned {
    pub(crate) publication: Publication,
    /// Új házirend (különben könyvtár-közzététel).
    pub(crate) policy: Option<PolicySettings>,
    /// 3e-2: csoportlista-közzététel (csak a lista; `policy` ilyenkor `None`).
    pub(crate) groups: bool,
    pub(crate) changes: Vec<String>,
    /// A rövidebb megőrzés miatt törlődő üzenetek (darab, bájt).
    pub(crate) expiring: (u64, u64),
    /// Az új házirend kikapcsolja a vendégeket (figyelmeztetés a régi kliensekről, tudomásulvétel kell).
    pub(crate) guests_off: bool,
    pub(crate) request_id: String,
}

/// A szerver adatai egy frissítés után.
pub(crate) struct Snapshot {
    staff: Vec<AdminStaff>,
    devices: AdminDevicesBody,
    policy: AdminPolicyBody,
    policy_view: Result<Option<VerifiedPolicy>, String>,
}

/// Egy háttérművelet eredménye.
pub(crate) enum Done {
    Loaded(anyhow::Result<Snapshot>),
    Verified(anyhow::Result<u64>),
    Code(anyhow::Result<AdminCodeBody>),
    Simple(anyhow::Result<String>),
    Unlocked(anyhow::Result<OrgSigner>),
    Planned(anyhow::Result<Planned>),
    Published(anyhow::Result<AdminPublishedBody>),
    /// 3e-2: a közzététel bemenetei és a csoportlista (a saját horgonnyal ellenőrizve).
    Groups(anyhow::Result<(AdminPublishInputs, Result<Vec<OrgGroup>, String>)>),
    /// 3f-2b: az import előnézete (a fájl, a közös kód terve, a kihagyás akkori állása).
    ImportPlan(anyhow::Result<(Vec<u8>, crate::server::staff::csv_import::ImportPlan, bool)>),
}

type Job = Box<dyn FnOnce(&RemoteAdmin) -> Done + Send>;
/// Egy gombnyomás következménye, a rajzolás után végrehajtva.
type UiAction = Box<dyn FnOnce(&mut RemoteAdminApp)>;

pub struct RemoteAdminApp {
    pub(crate) ra: RemoteAdmin,
    pub(crate) phase: Phase,
    /// Futó háttérművelet neve.
    pub(crate) busy: Option<&'static str>,
    rx: Option<mpsc::Receiver<Done>>,
    /// Tesztekben: a művelet azonnal, ezen a szálon fut.
    sync: bool,
    pub(crate) status: Option<(bool, String)>,
    last_refresh: Option<Instant>,
    // ── TOTP ──
    pub(crate) session_code: Zeroizing<String>,
    pub(crate) session_until: Option<u64>,
    /// Az alacsony kockázatú műveletek ablakának (becsült) vége: a szerver `fresh_until`-ja.
    pub(crate) fresh_until: u64,
    // ── a szerver adatai ──
    pub(crate) staff: Vec<AdminStaff>,
    pub(crate) devices: Option<AdminDevicesBody>,
    pub(crate) policy: Option<AdminPolicyBody>,
    pub(crate) policy_view: Result<Option<VerifiedPolicy>, String>,
    // ── dolgozó felvétele, kód ──
    pub(crate) new_name: String,
    pub(crate) hours: u32,
    pub(crate) popup: Option<AdminCodeBody>,
    // ── cégkulcs (csak az admin gépén) ──
    pub(crate) key_path: String,
    pub(crate) key_pw: Zeroizing<String>,
    pub(crate) key_pw_since: Option<Instant>,
    pub(crate) signer: Option<(Arc<OrgSigner>, Instant)>,
    // ── megerősítések ──
    pub(crate) risky: Option<(Risky, String)>,
    pub(crate) risky_code: Zeroizing<String>,
    pub(crate) approve: Option<AdminDevice>,
    pub(crate) policy_draft: Option<PolicySettings>,
    pub(crate) planned: Option<Planned>,
    pub(crate) planned_code: Zeroizing<String>,
    pub(crate) delete_ack: bool,
    /// Vendégek kikapcsolása: az admin tudomásul vette a régi kliensekről szóló figyelmeztetést.
    pub(crate) guests_ack: bool,
    // ── 3e-2: csoportok (gombra töltődik be: a bemenet a teljes könyvtárat is hozza) ──
    pub(crate) groups_inputs: Option<AdminPublishInputs>,
    /// A szerver csoportlistája (ellenőrizve), vagy az ellenőrzés hibája.
    pub(crate) groups_view: Option<Result<Vec<OrgGroup>, String>>,
    pub(crate) groups_draft: Option<GroupsDraft>,
    // ── a rögzített cégkulcs megerősítése (szervertől rögzített esetben, minden indításkor) ──
    /// Az admin ebben a munkamenetben megerősítette a szervertől rögzített ujjlenyomatot.
    pub(crate) pin_confirmed: bool,
    /// A megerősítő jelölőnégyzet.
    pub(crate) pin_ack: bool,
    // ── 3f-2b: CSV-import (a helyi panellel közös felület) ──
    pub(crate) import: crate::import_ui::ImportDraft,
}

impl RemoteAdminApp {
    pub fn new(ra: RemoteAdmin) -> RemoteAdminApp {
        Self::build(ra, false)
    }

    pub(crate) fn build(ra: RemoteAdmin, sync: bool) -> RemoteAdminApp {
        let mut a = RemoteAdminApp {
            ra,
            phase: Phase::Connecting,
            busy: None,
            rx: None,
            sync,
            status: None,
            last_refresh: None,
            session_code: Zeroizing::new(String::new()),
            session_until: None,
            fresh_until: 0,
            staff: Vec::new(),
            devices: None,
            policy: None,
            policy_view: Ok(None),
            new_name: String::new(),
            hours: 72,
            popup: None,
            key_path: String::new(),
            key_pw: Zeroizing::new(String::new()),
            key_pw_since: None,
            signer: None,
            risky: None,
            risky_code: Zeroizing::new(String::new()),
            approve: None,
            policy_draft: None,
            planned: None,
            planned_code: Zeroizing::new(String::new()),
            delete_ack: false,
            guests_ack: false,
            groups_inputs: None,
            groups_view: None,
            groups_draft: None,
            pin_confirmed: false,
            pin_ack: false,
            import: crate::import_ui::ImportDraft::new(true),
        };
        if a.ra.needs_pin_confirmation() {
            // Szervertől rögzített cégkulcs: előbb az admin összeveti; addig semmi nem megy ki.
            a.phase = Phase::ConfirmPin;
        } else {
            a.start();
        }
        a
    }

    /// Első lépés: képességek, majd (ha van munkamenet) a lista; különben kódot kér.
    pub(crate) fn start(&mut self) {
        self.phase = Phase::Connecting;
        let has_session = self.ra.has_session();
        self.run("Connecting", move |ra| {
            if let Err(e) = ra.check_server() {
                return Done::Loaded(Err(e));
            }
            if !has_session {
                return Done::Loaded(Err(anyhow::Error::new(crate::mailbox::ServerRefused(format!("[{E_TOTP_REQUIRED}]")))));
            }
            Done::Loaded(load(ra))
        });
    }

    /// Az ujjlenyomat megerősítésre vár-e még (szervertől rögzített esetben).
    pub(crate) fn pin_unconfirmed(&self) -> bool {
        self.ra.needs_pin_confirmation() && !self.pin_confirmed
    }

    /// A szervertől rögzített ujjlenyomat megerősítése (csak erre a munkamenetre; semmi nem íródik).
    pub(crate) fn confirm_pin(&mut self) {
        if !self.pin_ack {
            self.err_text("Tick the box after comparing the fingerprint");
            return;
        }
        self.pin_confirmed = true;
        self.status = None;
        self.start();
    }

    /// Háttérművelet indítása (egyszerre egy). Megerősítetlen, szervertől rögzített ujjlenyomattal
    /// semmi nem indul (minden hálózati ellenőrzés erre az ujjlenyomatra támaszkodna).
    fn run(&mut self, what: &'static str, job: impl FnOnce(&RemoteAdmin) -> Done + Send + 'static) {
        // egyszerre egy művelet; egy futó import alatt sem indul más (a frissítés is megvárja)
        if self.busy.is_some() || self.import.running() {
            return;
        }
        if self.pin_unconfirmed() {
            self.phase = Phase::ConfirmPin;
            self.err_text("Confirm the organisation key fingerprint first.");
            return;
        }
        let job: Job = Box::new(job);
        if self.sync {
            let d = job(&self.ra);
            self.apply(d);
            return;
        }
        let (tx, rx) = mpsc::channel();
        let ra = self.ra.clone();
        self.busy = Some(what);
        self.rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(job(&ra));
        });
    }

    fn poll(&mut self) {
        let Some(rx) = &self.rx else { return };
        match rx.try_recv() {
            Ok(d) => {
                self.busy = None;
                self.rx = None;
                self.apply(d);
            }
            Err(mpsc::TryRecvError::Empty) => {}
            Err(mpsc::TryRecvError::Disconnected) => {
                self.busy = None;
                self.rx = None;
                self.err_text("The background task stopped unexpectedly");
            }
        }
    }

    pub(crate) fn refresh(&mut self) {
        if self.phase == Phase::Ready || self.phase == Phase::Connecting {
            self.run("Refreshing", |ra| Done::Loaded(load(ra)));
        }
    }

    fn ok(&mut self, m: impl Into<String>) {
        self.status = Some((true, m.into()));
    }

    fn err_text(&mut self, m: impl Into<String>) {
        self.status = Some((false, m.into()));
    }

    /// Egy hiba megjelenítése; a kapu hibái az állapotot is váltják.
    fn fail(&mut self, e: anyhow::Error) {
        match ra::refusal_code(&e).as_deref() {
            Some(E_ADMIN_DISABLED) => {
                self.forget_secrets();
                self.phase = Phase::Disabled(format!("{e:#}"));
                return;
            }
            Some(E_TOTP_REQUIRED) if self.phase == Phase::Ready => {
                // S művelet: lejárt az 5 perces ablak (vagy a munkamenet).
                self.fresh_until = 0;
                self.err_text("Enter a code from your authenticator app to open the 5-minute window, then repeat.");
                return;
            }
            Some(E_TOTP_REQUIRED) | Some(E_UNAUTHORIZED) if self.phase != Phase::Ready => {
                if self.phase == Phase::NeedCode && self.session_until.is_some() {
                    self.phase = Phase::Failed(
                        "The server refused remote administration for this device. You need to be an active \
                         administrator (in the staff list AND in your signed certificate: publish the directory after \
                         the role change) with two-factor login set up in the 2BSecret app."
                            .into(),
                    );
                    self.ra.forget_session();
                } else {
                    if self.phase == Phase::NeedCode {
                        // rossz vagy már felhasznált kód
                        self.err_text(format!("{e:#}"));
                    }
                    self.phase = Phase::NeedCode;
                }
                return;
            }
            Some(E_UNAUTHORIZED) => {
                // A munkamenet lejárt, vagy közben elvették a jogot: új kód kell.
                self.ra.forget_session();
                self.session_until = None;
                self.fresh_until = 0;
                self.phase = Phase::NeedCode;
                self.err_text(format!("{e:#}"));
                return;
            }
            _ => {}
        }
        if self.phase == Phase::Connecting {
            self.phase = Phase::Failed(format!("{e:#}"));
        } else {
            self.err_text(format!("{e:#}"));
        }
    }

    fn apply(&mut self, d: Done) {
        match d {
            Done::Loaded(Ok(s)) => {
                self.phase = Phase::Ready;
                self.staff = s.staff;
                self.devices = Some(s.devices);
                self.policy = Some(s.policy);
                self.policy_view = s.policy_view;
                self.last_refresh = Some(Instant::now());
            }
            Done::Verified(Ok(until)) => {
                self.session_until = Some(until);
                self.fresh_until = now_unix() + FRESH_WINDOW_SECS;
                self.ok("Code accepted. Low-risk actions are open for 5 minutes.");
                if self.phase != Phase::Ready {
                    // `NeedCode` marad, amíg a lista meg nem jön (a `fail` így tudja, hogy már volt kód).
                    self.run("Loading", |ra| Done::Loaded(load(ra)));
                }
            }
            Done::Code(Ok(c)) => {
                self.ok(format!("Code issued for {}.", c.name));
                self.popup = Some(c);
                self.new_name.clear();
                self.refresh();
            }
            Done::Simple(Ok(m)) => {
                self.ok(m);
                self.refresh();
            }
            Done::Unlocked(Ok(s)) => {
                self.ok(format!("Organisation key unlocked ({}…). It is forgotten in 5 minutes.", &s.fingerprint[..16]));
                self.signer = Some((Arc::new(s), Instant::now()));
            }
            Done::Planned(Ok(p)) => {
                self.planned_code = Zeroizing::new(String::new());
                self.delete_ack = false;
                self.guests_ack = false;
                self.planned = Some(p);
            }
            Done::Groups(Ok((inputs, view))) => {
                self.groups_inputs = Some(inputs);
                self.groups_view = Some(view);
            }
            Done::ImportPlan(Ok((data, plan, skip))) => self.import.set_preview(data, plan, skip),
            Done::ImportPlan(Err(e)) => {
                // régebbi szerver, hálózat vagy a kapu: a szöveg az importnál is látszik
                self.import.preview = None;
                self.import.load_error = Some(format!("{e:#}"));
                self.fail(e);
            }
            Done::Published(Ok(b)) => {
                let mut parts = Vec::new();
                if let Some(v) = b.groups_version {
                    parts.push(format!("group list version {v}"));
                }
                if let Some(v) = b.directory_version {
                    parts.push(format!("directory version {v}"));
                }
                if let Some(v) = b.policy_version {
                    parts.push(format!("policy version {v}"));
                }
                if self.planned.as_ref().map(|p| p.policy.is_some()).unwrap_or(false) {
                    self.policy_draft = None;
                }
                if self.planned.as_ref().map(|p| p.groups).unwrap_or(false) {
                    self.groups_draft = None;
                }
                // a csoportlista és a változata minden közzététellel változhat: újra kell tölteni
                self.groups_inputs = None;
                self.groups_view = None;
                self.planned = None;
                self.ok(format!(
                    "Published: {}. Employees' apps pick it up at their next sync (every 15 minutes).",
                    parts.join(", ")
                ));
                self.refresh();
            }
            Done::Loaded(Err(e))
            | Done::Verified(Err(e))
            | Done::Code(Err(e))
            | Done::Simple(Err(e))
            | Done::Unlocked(Err(e))
            | Done::Planned(Err(e))
            | Done::Published(Err(e))
            | Done::Groups(Err(e)) => self.fail(e),
        }
    }

    /// A titkok eldobása (jelszó, kódok, feloldott cégkulcs, aláírt de el nem küldött közzététel).
    pub(crate) fn forget_secrets(&mut self) {
        self.key_pw = Zeroizing::new(String::new());
        self.key_pw_since = None;
        self.signer = None;
        self.session_code = Zeroizing::new(String::new());
        self.risky_code = Zeroizing::new(String::new());
        self.planned_code = Zeroizing::new(String::new());
        self.planned = None;
        self.import.code = Zeroizing::new(String::new());
    }

    /// Időzítők: legfeljebb 5 perc a titkoknak, automatikus frissítés.
    pub(crate) fn tick(&mut self) {
        if self.signer.as_ref().map(|(_, t)| t.elapsed() >= SECRET_TTL).unwrap_or(false) {
            self.signer = None;
            self.planned = None;
            self.ok("The organisation key was locked (5 minutes passed). Unlock it again to sign.");
        }
        if self.key_pw.is_empty() {
            self.key_pw_since = None;
        } else if self.key_pw_since.get_or_insert_with(Instant::now).elapsed() >= SECRET_TTL {
            self.key_pw = Zeroizing::new(String::new());
            self.key_pw_since = None;
        }
        if self.phase == Phase::Ready
            && self.busy.is_none()
            && self.planned.is_none()
            && self.last_refresh.map(|t| t.elapsed() >= AUTO_REFRESH).unwrap_or(false)
        {
            self.refresh();
        }
    }

    pub(crate) fn fresh_left(&self) -> u64 {
        self.fresh_until.saturating_sub(now_unix())
    }

    pub(crate) fn signer_left(&self) -> Option<Duration> {
        self.signer.as_ref().map(|(_, t)| SECRET_TTL.saturating_sub(t.elapsed()))
    }

    // ── műveletek ──

    pub(crate) fn submit_session_code(&mut self) {
        let code = std::mem::replace(&mut self.session_code, Zeroizing::new(String::new()));
        self.run("Checking the code", move |ra| Done::Verified(ra.verify_code(&code)));
    }

    pub(crate) fn add_staff(&mut self) {
        let name = self.new_name.trim().to_string();
        if name.is_empty() {
            self.err_text("Enter the employee's name");
            return;
        }
        let hours = self.hours;
        let rid = ra::new_request_id();
        self.run("Adding the employee", move |ra| Done::Code(ra.staff_add(&rid, &name, hours)));
    }

    pub(crate) fn new_code(&mut self, s: &AdminStaff) {
        let (id, hours) = (s.id.clone(), self.hours);
        let rid = ra::new_request_id();
        self.run("Issuing a code", move |ra| Done::Code(ra.staff_code(&rid, &id, hours)));
    }

    pub(crate) fn approve_device(&mut self, d: &AdminDevice) {
        let Some(fp) = d.fingerprint.clone() else { return };
        let (mid, name) = (d.mailbox_id.clone(), d.name.clone());
        let rid = ra::new_request_id();
        self.approve = None;
        self.run("Approving", move |ra| {
            Done::Simple(ra.approve(&rid, &mid, &fp).map(|_| {
                format!("Device of {name} approved. It gets its certificate when you sign and publish the directory.")
            }))
        });
    }

    /// Magas kockázatú művelet megerősítése (új kóddal). A `request_id` az ablak megnyitásakor
    /// keletkezett, így egy újrapróbálás ugyanaz a kérés marad.
    pub(crate) fn confirm_risky(&mut self) {
        let Some((r, rid)) = self.risky.take() else { return };
        let code = std::mem::replace(&mut self.risky_code, Zeroizing::new(String::new()));
        self.run("Sending", move |ra| {
            let res = match &r {
                Risky::Disable { id, name, disabled } => ra
                    .set_disabled(&rid, id, *disabled, &code)
                    .map(|_| if *disabled { format!("{name} disabled.") } else { format!("{name} enabled.") }),
                Risky::Remove { id, name } => ra.remove(&rid, id, &code).map(|_| format!("{name} removed.")),
                Risky::Role { id, name, admin } => ra.set_role(&rid, id, *admin, &code).map(|_| {
                    if *admin {
                        format!("{name} is an administrator in the staff list; sign and publish the directory to make it effective.")
                    } else {
                        format!("{name} is a member now.")
                    }
                }),
                Risky::Reset2fa { id, name } => {
                    ra.reset_2fa(&rid, id, &code).map(|_| format!("Two-factor login of {name} was reset."))
                }
            };
            Done::Simple(res)
        });
    }

    pub(crate) fn unlock_key(&mut self) {
        let path = PathBuf::from(self.key_path.trim());
        let pw = std::mem::replace(&mut self.key_pw, Zeroizing::new(String::new()));
        self.key_pw_since = None;
        if self.key_path.trim().is_empty() {
            self.err_text("Choose the exported organisation key file first");
            return;
        }
        self.run("Unlocking the organisation key", move |ra| Done::Unlocked(ra.unlock_key(&path, pw.as_bytes())));
    }

    pub(crate) fn lock_key(&mut self) {
        self.signer = None;
        self.planned = None;
        self.key_pw = Zeroizing::new(String::new());
        self.key_pw_since = None;
    }

    /// Aláírás helyben (semmi nem megy el), utána megerősítés új kóddal. Cégkulcs nélkül nem indul.
    pub(crate) fn plan(&mut self, policy: Option<PolicySettings>) {
        let Some((signer, _)) = self.signer.clone() else {
            self.err_text("Unlock the organisation key first: signing happens only on this machine.");
            return;
        };
        let current = self.policy_view.as_ref().ok().cloned().flatten().map(|p| p.body.settings);
        self.run("Signing on this machine", move |ra| {
            let r = (|| {
                let expiring = match &policy {
                    Some(p) => {
                        let b = ra.retention_preview(p.retention_days)?;
                        (b.files, b.bytes)
                    }
                    None => (0, 0),
                };
                let publication = ra.plan(&signer, policy.clone())?;
                let guests_off =
                    policy.as_ref().is_some_and(|p| crate::org::policy::turns_guests_off(current.as_ref(), p));
                let changes = match &policy {
                    Some(p) => p.changes_from(current.as_ref()),
                    None => publication
                        .changes
                        .iter()
                        .map(|c| format!("{}: {} ({})", c.name, c.kind, c.device))
                        .collect(),
                };
                Ok(Planned { publication, policy, groups: false, changes, expiring, guests_off, request_id: ra::new_request_id() })
            })();
            Done::Planned(r)
        });
    }

    /// 3e-2: a csoportlista és a közzététel bemenetei (J). A listát a panel a saját horgonnyal ellenőrzi.
    pub(crate) fn load_groups(&mut self) {
        self.run("Loading groups", |ra| {
            Done::Groups(ra.publish_inputs().map(|inputs| {
                let view = ra
                    .verified_groups(&inputs)
                    .map(|v| v.map(|v| v.body.groups).unwrap_or_default())
                    .map_err(|e| format!("{e:#}"));
                (inputs, view)
            }))
        });
    }

    /// 3e-2: a szerkesztett lista aláírása helyben, friss bemenetekkel; utána megerősítés új kóddal.
    pub(crate) fn plan_groups(&mut self) {
        let Some((signer, _)) = self.signer.clone() else {
            self.err_text("Unlock the organisation key first: signing happens only on this machine.");
            return;
        };
        let Some(d) = self.groups_draft.clone() else { return };
        let refs = self.staff_refs();
        self.run("Signing on this machine", move |ra| {
            let r = (|| {
                let inputs = ra.publish_inputs()?;
                let publication = ra.plan_groups(&signer, &inputs, d.groups.clone())?;
                let mut changes = d.changes(&refs);
                for g in &d.groups {
                    let n = crate::server::org::group_device_count(&inputs, g);
                    if n > crate::org::groups::GROUP_DEVICE_WARN {
                        changes.push(format!(
                            "WARNING: \"{}\" has {n} devices: with the sender's own devices a send may exceed 256 recipients and be refused",
                            g.name
                        ));
                    }
                }
                Ok(Planned { publication, policy: None, groups: true, changes, expiring: (0, 0), guests_off: false, request_id: ra::new_request_id() })
            })();
            Done::Planned(r)
        });
    }

    fn staff_refs(&self) -> Vec<StaffRef> {
        self.staff.iter().map(|s| StaffRef { id: s.id.clone(), name: s.name.clone(), disabled: s.disabled }).collect()
    }

    pub(crate) fn publish_planned(&mut self) {
        let Some(p) = &self.planned else { return };
        if self.signer.is_none() {
            self.planned = None;
            self.err_text("The organisation key is locked; sign again.");
            return;
        }
        if p.expiring.0 > 0 && !self.delete_ack {
            self.err_text("Confirm the deletion of the stored messages first");
            return;
        }
        if p.guests_off && !self.guests_ack {
            self.err_text("Confirm the warning about older apps (guest uploads off) first");
            return;
        }
        let (publication, policy, delete, rid) =
            (p.publication.clone(), p.policy.is_some(), p.expiring.0 > 0 && self.delete_ack, p.request_id.clone());
        let code = std::mem::replace(&mut self.planned_code, Zeroizing::new(String::new()));
        if p.groups {
            self.run("Publishing", move |ra| Done::Published(ra.publish_groups(&rid, &publication, &code)));
            return;
        }
        self.run("Publishing", move |ra| Done::Published(ra.publish(&rid, &publication, policy, delete, &code)));
    }

    // ── kirajzolás ──

    /// 3f-2b: a futó import eseményei. A futás hibája, ha a szerver elutasította, a 3d-3 szerint hat (pl.
    /// rossz kódnál a munkamenet véget ér, új kód kell); a név szerinti jelentés az importnál látszik.
    pub(crate) fn poll_import(&mut self) {
        if self.import.job.is_none() {
            return;
        }
        let failed = self.import.poll();
        if self.import.job.is_none() {
            if let Some(e) = failed {
                if ra::refusal_code(&e).is_some() {
                    self.fail(e);
                }
            }
            self.refresh();
        }
    }

    /// 3f-2b: a CSV-import (közös felület; előnézet és futás a kliens közös kódjával).
    fn import_ui(&mut self, ui: &mut egui::Ui) {
        use crate::import_ui::{import_editor, ImportAction};
        ui.strong("Import employees from a CSV file");
        match import_editor(ui, &mut self.import, self.busy.is_some()) {
            Some(ImportAction::Preview) => self.import_preview(),
            Some(ImportAction::Start) => self.import_start(),
            Some(ImportAction::Resume) => self.import_resume(),
            None => {}
        }
    }

    /// A „Check file” gomb: a fájl beolvasása itt, az előnézet a szerver dolgozólistájával (a kliens közös
    /// kódja, `RemoteAdmin::plan_import`; régebbi szervernél érthető hiba).
    pub(crate) fn import_preview(&mut self) {
        let path = PathBuf::from(self.import.csv_path.trim());
        let skip = self.import.skip_existing;
        match crate::import_ui::read_csv_file(&path) {
            Ok(data) => self.run("Checking the file", move |ra| {
                Done::ImportPlan(ra.plan_import(&data, skip).map(|plan| (data, plan, skip)))
            }),
            Err(e) => {
                self.import.preview = None;
                self.import.load_error = Some(format!("{e:#}"));
            }
        }
    }

    /// A „Confirm import” gomb (háttérszálon; a kódot a felülettől kéri).
    pub(crate) fn import_start(&mut self) {
        if self.import.can_start() && self.busy.is_none() {
            crate::import_ui::start_remote(&mut self.import, self.ra.clone());
        }
    }

    /// A „Resume” gomb: egy be nem fejezett távoli import folytatása (kódot nem kér).
    pub(crate) fn import_resume(&mut self) {
        if self.import.unfinished && !self.import.running() && self.busy.is_none() {
            crate::import_ui::start_resume(&mut self.import, self.ra.clone());
        }
    }

    pub fn show(&mut self, ctx: &egui::Context) {
        self.poll();
        self.poll_import();
        self.tick();
        if self.busy.is_some() || self.signer.is_some() || self.fresh_left() > 0 || self.import.running() {
            ctx.request_repaint_after(Duration::from_millis(500));
        } else {
            ctx.request_repaint_after(Duration::from_secs(5));
        }
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if let Some(w) = self.busy {
                    ui.spinner();
                    ui.label(format!("{w}…"));
                }
                if let Some((ok, m)) = &self.status {
                    let c = if *ok { egui::Color32::from_rgb(40, 150, 70) } else { egui::Color32::from_rgb(200, 60, 60) };
                    ui.colored_label(c, m);
                }
            });
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                self.header_ui(ui);
                ui.separator();
                match self.phase.clone() {
                    Phase::ConfirmPin => self.confirm_pin_ui(ui),
                    Phase::Connecting => {
                        ui.label("Connecting to the server…");
                    }
                    Phase::Failed(m) => {
                        ui.colored_label(egui::Color32::from_rgb(200, 60, 60), m);
                        if ui.button("Try again").clicked() {
                            self.status = None;
                            self.start();
                        }
                    }
                    Phase::Disabled(m) => {
                        ui.colored_label(egui::Color32::from_rgb(200, 60, 60), "Remote administration is not available.");
                        ui.label(m);
                        ui.small("Nothing can be changed from here until the server's operator turns remote mode on \
                                  with the organisation key removed from the server.");
                        if ui.button("Check again").clicked() {
                            self.status = None;
                            self.start();
                        }
                    }
                    Phase::NeedCode => self.code_ui(ui, true),
                    Phase::Ready => self.ready_ui(ui),
                }
            });
        });
        self.dialogs(ctx);
    }

    fn header_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("2BSecret: remote administration");
        egui::Grid::new("remote_hdr").num_columns(2).show(ui, |ui| {
            ui.label("Server");
            ui.monospace(&self.ra.profile.addr);
            ui.end_row();
            ui.label("Pinned server key");
            ui.monospace(self.ra.profile.pins.iter().map(|p| p.chars().take(16).collect::<String>() + "…").collect::<Vec<_>>().join(", "))
                .on_hover_text("Checked in the TLS handshake of every request; a different key stops the connection before anything is sent.");
            ui.end_row();
            ui.label("Organisation key");
            ui.monospace(&self.ra.org_fp);
            ui.end_row();
            ui.label("Pinned from");
            if !self.ra.needs_pin_confirmation() {
                ui.label("your employee code (checked when this device joined)");
            } else if self.pin_confirmed {
                ui.colored_label(
                    egui::Color32::from_rgb(190, 130, 20),
                    "the server (trust on first use); you confirmed it for this session",
                );
            } else {
                ui.colored_label(egui::Color32::from_rgb(200, 60, 60), "the server (trust on first use); NOT confirmed");
            }
            ui.end_row();
            ui.label("Key on the server");
            match &self.phase {
                Phase::Ready => {
                    ui.colored_label(egui::Color32::from_rgb(40, 150, 70), "no (confirmed by the server with every request)");
                }
                Phase::Disabled(_) => {
                    ui.colored_label(egui::Color32::from_rgb(200, 60, 60), "possibly yes, or remote mode is off");
                }
                _ => {
                    ui.label("not checked yet");
                }
            }
            ui.end_row();
        });
    }

    /// A szervertől rögzített ujjlenyomat összevetése. Minden indításkor; semmi nem íródik.
    fn confirm_pin_ui(&mut self, ui: &mut egui::Ui) {
        let amber = egui::Color32::from_rgb(190, 130, 20);
        ui.colored_label(
            amber,
            "This device took the organisation key fingerprint from the server when it switched to company mode \
             (trust on first use). A hostile server could have given a fake one.",
        );
        ui.label("Compare EVERY character with the fingerprint printed when the organisation key was created \
                  (twobsecret-server org init), or shown by `twobsecret-server org status` on the server itself:");
        ui.add(egui::TextEdit::multiline(&mut self.ra.org_fp.as_str()).desired_rows(2).desired_width(520.0).font(egui::TextStyle::Monospace));
        ui.small("Nothing has been sent to the server yet. The confirmation is asked again at every start and is not saved.");
        ui.checkbox(&mut self.pin_ack, "I compared it: the fingerprints are identical");
        ui.horizontal(|ui| {
            if ui.add_enabled(self.pin_ack, egui::Button::new("Confirm and connect")).clicked() {
                self.confirm_pin();
            }
        });
        ui.small("If they differ: do not continue. Forget the company directory in the 2BSecret app and join again with \
                  a new employee code.");
    }

    /// A kód beírása: a munkamenethez (`first`) vagy az 5 perces ablakhoz.
    fn code_ui(&mut self, ui: &mut egui::Ui, first: bool) {
        if first {
            ui.label("Enter the 6-digit code from your authenticator app to start the administrator session.");
            ui.small("Two-factor login must be set up for you in the 2BSecret app (Server tab).");
        }
        ui.horizontal(|ui| {
            ui.label("Code:");
            let r = ui.add(egui::TextEdit::singleline(&mut *self.session_code).desired_width(80.0));
            let ok = crate::totp::normalize_code(&self.session_code).is_some() && self.busy.is_none();
            let label = if first { "Start session" } else { "Open 5-minute window" };
            if ui.add_enabled(ok, egui::Button::new(label)).clicked()
                || (ok && r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
            {
                self.submit_session_code();
            }
        });
    }

    fn ready_ui(&mut self, ui: &mut egui::Ui) {
        let green = egui::Color32::from_rgb(40, 150, 70);
        let amber = egui::Color32::from_rgb(190, 130, 20);
        // ── munkamenet és az 5 perces ablak ──
        ui.horizontal(|ui| {
            if let Some(u) = self.session_until {
                ui.label(format!("Session: active, {} h left.", u.saturating_sub(now_unix()) / 3600));
            } else {
                ui.label("Session: active.");
            }
            let left = self.fresh_left();
            if left > 0 {
                ui.colored_label(green, format!("Low-risk actions open: {} left", mmss(left)));
            } else {
                ui.colored_label(amber, "Low-risk actions (new employee, code, approval) need a code: window closed");
            }
            if ui.add_enabled(self.busy.is_none(), egui::Button::new("Refresh")).clicked() {
                self.refresh();
            }
        });
        if self.fresh_left() == 0 {
            self.code_ui(ui, false);
        }
        ui.small("High-risk actions (disable, remove, role, 2FA reset, publishing) ask for a NEW code each time.");
        ui.separator();
        self.key_ui(ui);
        ui.separator();
        self.staff_ui(ui);
        ui.separator();
        self.import_ui(ui);
        ui.separator();
        self.devices_ui(ui);
        ui.separator();
        self.policy_ui(ui);
        ui.separator();
        self.groups_ui(ui);
    }

    /// 3e-2: a csoportok (gombra betöltve). Módosítás: aláírás helyben, közzététel új kóddal (Ú).
    fn groups_ui(&mut self, ui: &mut egui::Ui) {
        let red = egui::Color32::from_rgb(200, 60, 60);
        ui.strong("Company groups");
        let (Some(inputs), Some(view)) = (self.groups_inputs.clone(), self.groups_view.clone()) else {
            ui.horizontal(|ui| {
                if ui.add_enabled(self.busy.is_none(), egui::Button::new("Load groups")).clicked() {
                    self.load_groups();
                }
                ui.small("Loads the signed group list and the device counts from the server.");
            });
            return;
        };
        let devices_of = |g: &OrgGroup| crate::server::org::group_device_count(&inputs, g);
        let current = match view {
            Err(e) => {
                ui.colored_label(red, format!("The server's group list does not verify with the organisation key: {e}"));
                Vec::new()
            }
            Ok(g) => g,
        };
        let refs = self.staff_refs();
        if self.groups_draft.is_none() {
            if current.is_empty() {
                ui.label("No groups.");
            }
            for g in &current {
                ui.label(format!("{}: {} member(s), {} device(s)", g.name, g.members.len(), devices_of(g)));
            }
            ui.horizontal(|ui| {
                if ui.button("Edit groups…").clicked() {
                    self.groups_draft = Some(GroupsDraft::new(current.clone()));
                }
                if ui.add_enabled(self.busy.is_none(), egui::Button::new("Reload")).clicked() {
                    self.load_groups();
                }
            });
            return;
        }
        let Some(d) = self.groups_draft.as_mut() else { return };
        groups_editor(ui, d, &refs, &devices_of);
        let changed = !d.changes(&refs).is_empty();
        ui.horizontal(|ui| {
            let can = changed && self.signer.is_some() && self.busy.is_none();
            if ui.add_enabled(can, egui::Button::new("Sign and review…")).clicked() {
                self.plan_groups();
            }
            if ui.button("Cancel").clicked() {
                self.groups_draft = None;
            }
            if self.signer.is_none() {
                ui.small("Unlock the organisation key to sign.");
            }
        });
    }

    fn key_ui(&mut self, ui: &mut egui::Ui) {
        ui.strong("Organisation key (only on this machine)");
        if let Some(left) = self.signer_left() {
            ui.horizontal(|ui| {
                ui.colored_label(egui::Color32::from_rgb(40, 150, 70), format!("Unlocked; locked again in {}", mmss(left.as_secs())));
                if ui.button("Lock now").clicked() {
                    self.lock_key();
                }
            });
            return;
        }
        ui.small("Signing (directory, policy) needs the exported key file (twobsecret-server org key export) and its \
                  admin password. The password and the unlocked key stay in memory for at most 5 minutes.");
        ui.horizontal(|ui| {
            ui.label("Key file:");
            ui.add(egui::TextEdit::singleline(&mut self.key_path).desired_width(260.0));
            if ui.button("Browse…").clicked() {
                if let Some(p) = rfd::FileDialog::new().add_filter("Organisation key", &["json"]).pick_file() {
                    self.key_path = p.display().to_string();
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("Admin password:");
            ui.add(egui::TextEdit::singleline(&mut *self.key_pw).password(true).desired_width(200.0));
            let ok = !self.key_pw.is_empty() && !self.key_path.trim().is_empty() && self.busy.is_none();
            if ui.add_enabled(ok, egui::Button::new("Unlock")).clicked() {
                self.unlock_key();
            }
        });
    }

    fn staff_ui(&mut self, ui: &mut egui::Ui) {
        let fresh = self.fresh_left() > 0 && self.busy.is_none();
        let idle = self.busy.is_none();
        ui.strong(format!("Employees ({})", self.staff.len()));
        ui.horizontal(|ui| {
            ui.label("New employee:");
            ui.add(egui::TextEdit::singleline(&mut self.new_name).desired_width(200.0));
            ui.label("code valid (hours):");
            ui.add(egui::DragValue::new(&mut self.hours).clamp_range(1..=720));
            if ui.add_enabled(fresh && !self.new_name.trim().is_empty(), egui::Button::new("Add")).clicked() {
                self.add_staff();
            }
        });
        let mut action: Option<UiAction> = None;
        egui::Grid::new("remote_staff").striped(true).num_columns(6).show(ui, |ui| {
            for h in ["Name", "Status", "Role", "Devices", "2FA", ""] {
                ui.strong(h);
            }
            ui.end_row();
            for s in &self.staff {
                ui.label(&s.name);
                ui.label(if s.disabled { "disabled" } else if s.pending_until.is_some() { "code issued" } else { "active" });
                ui.label(if s.admin { "admin" } else { "member" });
                ui.label(s.devices.to_string());
                ui.label(&s.totp);
                ui.horizontal(|ui| {
                    if !s.disabled && ui.add_enabled(fresh, egui::Button::new("New code")).clicked() {
                        let s = s.clone();
                        action = Some(Box::new(move |a: &mut Self| a.new_code(&s)));
                    }
                    let open = |r: Risky| -> UiAction {
                        Box::new(move |a: &mut Self| {
                            a.risky_code = Zeroizing::new(String::new());
                            a.risky = Some((r, ra::new_request_id()));
                        })
                    };
                    let (id, name) = (s.id.clone(), s.name.clone());
                    let label = if s.disabled { "Enable…" } else { "Disable…" };
                    if ui.add_enabled(idle, egui::Button::new(label)).clicked() {
                        action = Some(open(Risky::Disable { id: id.clone(), name: name.clone(), disabled: !s.disabled }));
                    }
                    let label = if s.admin { "Make member…" } else { "Make admin…" };
                    if !s.disabled && ui.add_enabled(idle, egui::Button::new(label)).clicked() {
                        action = Some(open(Risky::Role { id: id.clone(), name: name.clone(), admin: !s.admin }));
                    }
                    if s.totp != "off" && ui.add_enabled(idle, egui::Button::new("Reset 2FA…")).clicked() {
                        action = Some(open(Risky::Reset2fa { id: id.clone(), name: name.clone() }));
                    }
                    if s.disabled && ui.add_enabled(idle, egui::Button::new("Remove…")).clicked() {
                        action = Some(open(Risky::Remove { id, name }));
                    }
                });
                ui.end_row();
            }
        });
        if let Some(f) = action {
            f(self);
        }
    }

    fn devices_ui(&mut self, ui: &mut egui::Ui) {
        let red = egui::Color32::from_rgb(200, 60, 60);
        let amber = egui::Color32::from_rgb(190, 130, 20);
        ui.strong("Devices and directory");
        let Some(d) = self.devices.clone() else { return };
        match (&d.directory, &d.directory_error) {
            (_, Some(e)) => {
                ui.colored_label(red, format!("The published directory is invalid: {e}"));
            }
            (Some(dir), None) => {
                let age = now_unix().saturating_sub(dir.issued_unix) / 86_400;
                ui.label(format!(
                    "Directory version {}, signed {age} day(s) ago: {} device(s), {} revocation(s).",
                    dir.version, dir.entries, dir.revocations
                ));
                if !dir.pending.is_empty() {
                    ui.colored_label(amber, format!("{} change(s) wait for signing:", dir.pending.len()));
                    for p in &dir.pending {
                        ui.monospace(format!("• {}: {} ({})", p.name, p.kind, p.device));
                    }
                }
            }
            (None, None) => {
                ui.label("No directory has been published yet.");
            }
        }
        let fresh = self.fresh_left() > 0 && self.busy.is_none();
        let mut approve = None;
        egui::Grid::new("remote_devices").striped(true).num_columns(5).show(ui, |ui| {
            for h in ["Employee", "Device", "State", "Fingerprint", ""] {
                ui.strong(h);
            }
            ui.end_row();
            for dev in &d.devices {
                ui.label(&dev.name);
                ui.monospace(&dev.mailbox_id[..8.min(dev.mailbox_id.len())]);
                let cert = match (&dev.cert_role, dev.cert_not_after) {
                    (Some(r), Some(na)) => format!(" · cert {r}, {} day(s) left", na.saturating_sub(now_unix()) / 86_400),
                    _ => String::new(),
                };
                ui.label(format!("{}{cert}", dev.state));
                ui.monospace(dev.fingerprint.as_deref().map(|f| f.chars().take(16).collect::<String>() + "…").unwrap_or_default());
                if (dev.state == "pending" || dev.state == "key-changed") && dev.fingerprint.is_some() {
                    if ui.add_enabled(fresh, egui::Button::new("Approve…")).clicked() {
                        approve = Some(dev.clone());
                    }
                } else {
                    ui.label("");
                }
                ui.end_row();
            }
        });
        if approve.is_some() {
            self.approve = approve;
        }
        let can = self.signer.is_some() && self.busy.is_none();
        ui.horizontal(|ui| {
            if ui.add_enabled(can, egui::Button::new("Sign and publish directory…")).clicked() {
                self.plan(None);
            }
            if self.signer.is_none() {
                ui.small("Unlock the organisation key to sign.");
            }
        });
    }

    fn policy_ui(&mut self, ui: &mut egui::Ui) {
        let red = egui::Color32::from_rgb(200, 60, 60);
        ui.strong("Company policy");
        let current = match &self.policy_view {
            Err(e) => {
                ui.colored_label(red, format!("The server's policy does not verify with the organisation key: {e}"));
                None
            }
            Ok(None) => {
                ui.label("No policy: apps use their built-in behaviour.");
                None
            }
            Ok(Some(p)) => {
                let age = now_unix().saturating_sub(p.body.issued_unix) / 86_400;
                ui.label(format!("Policy version {}, signed {age} day(s) ago{}.", p.body.version, if p.stale { " (STALE)" } else { "" }));
                Some(p.body.settings.clone())
            }
        };
        if self.policy_draft.is_none() {
            if let Some(st) = &current {
                egui::Grid::new("remote_policy_view").striped(true).show(ui, |ui| {
                    for (k, v) in st.describe() {
                        ui.label(k);
                        ui.monospace(v);
                        ui.end_row();
                    }
                });
            }
            if ui.button(if current.is_some() { "Edit policy…" } else { "Create policy…" }).clicked() {
                self.policy_draft = Some(current.unwrap_or_else(PolicySettings::initial));
            }
            return;
        }
        let Some(d) = self.policy_draft.as_mut() else { return };
        crate::staff_ui::policy_editor(ui, d);
        let valid = d.validate();
        if let Err(e) = &valid {
            ui.colored_label(red, format!("{e:#}"));
        }
        let draft = d.clone();
        ui.horizontal(|ui| {
            let can = valid.is_ok() && self.signer.is_some() && self.busy.is_none();
            if ui.add_enabled(can, egui::Button::new("Sign and review…")).clicked() {
                self.plan(Some(draft));
            }
            if ui.button("Cancel").clicked() {
                self.policy_draft = None;
            }
            if self.signer.is_none() {
                ui.small("Unlock the organisation key to sign.");
            }
        });
    }

    fn dialogs(&mut self, ctx: &egui::Context) {
        let red = egui::Color32::from_rgb(200, 60, 60);
        if let Some(c) = self.popup.clone() {
            let mut open = true;
            egui::Window::new("Employee code").collapsible(false).open(&mut open).show(ctx, |ui| {
                ui.label(format!("One-time code for {} (valid until it is used, or {} h):", c.name,
                    c.expires_unix.saturating_sub(now_unix()) / 3600));
                ui.add(egui::TextEdit::multiline(&mut c.code.as_str()).desired_rows(3).desired_width(420.0));
                ui.horizontal(|ui| {
                    if ui.button("Copy").clicked() {
                        ui.output_mut(|o| o.copied_text = c.code.clone());
                    }
                    if ui.button("Close").clicked() {
                        self.popup = None;
                    }
                });
                ui.small("Give it to the employee in person or on a trusted channel. It is not shown again.");
            });
            if !open {
                self.popup = None;
            }
        }
        if let Some(d) = self.approve.clone() {
            egui::Window::new("Approve device").collapsible(false).show(ctx, |ui| {
                ui.label(format!("Device {} of {}.", &d.mailbox_id[..8.min(d.mailbox_id.len())], d.name));
                ui.label("Compare this fingerprint with the one on the employee's screen (in person or by phone):");
                ui.monospace(d.fingerprint.clone().unwrap_or_default());
                ui.horizontal(|ui| {
                    let fresh = self.fresh_left() > 0 && self.busy.is_none();
                    if ui.add_enabled(fresh, egui::Button::new("They match: approve")).clicked() {
                        self.approve_device(&d);
                    }
                    if ui.button("Cancel").clicked() {
                        self.approve = None;
                    }
                });
                if self.fresh_left() == 0 {
                    ui.small("The 5-minute window is closed: enter a code in the main window first.");
                }
            });
        }
        if let Some((r, _)) = self.risky.clone() {
            egui::Window::new(r.title()).collapsible(false).show(ctx, |ui| {
                ui.label(r.explain());
                ui.horizontal(|ui| {
                    ui.label("New code from your authenticator app:");
                    ui.add(egui::TextEdit::singleline(&mut *self.risky_code).desired_width(80.0));
                });
                ui.small("High-risk action: the server needs a code that was not used before.");
                ui.horizontal(|ui| {
                    let ok = crate::totp::normalize_code(&self.risky_code).is_some() && self.busy.is_none();
                    if ui.add_enabled(ok, egui::Button::new("Confirm")).clicked() {
                        self.confirm_risky();
                    }
                    if ui.button("Cancel").clicked() {
                        self.risky = None;
                        self.risky_code = Zeroizing::new(String::new());
                    }
                });
            });
        }
        if self.planned.is_some() {
            let mut cancel = false;
            let mut publish = false;
            egui::Window::new("Publish signed changes").collapsible(false).show(ctx, |ui| {
                let Some(p) = &self.planned else { return };
                let what = if p.groups {
                    "company group list (a group change is a high-risk action)"
                } else if p.policy.is_some() {
                    "company policy (and the directory with it)"
                } else {
                    "organisation directory"
                };
                ui.label(format!("Signed on this machine: {what}. Nothing has been sent yet."));
                if p.changes.is_empty() {
                    ui.label("No change in the content: this only renews the signature.");
                }
                for c in &p.changes {
                    ui.monospace(format!("• {c}"));
                }
                if p.expiring.0 > 0 {
                    ui.colored_label(red, format!(
                        "The shorter retention DELETES {} stored message(s) ({} bytes) on the server. This cannot be undone.",
                        p.expiring.0, p.expiring.1
                    ));
                    ui.checkbox(&mut self.delete_ack, format!("Yes, delete these {} message(s)", p.expiring.0));
                }
                if p.guests_off {
                    ui.colored_label(red, format!("Guest uploads off. {}", crate::org::policy::OLD_CLIENTS_GUESTS_WARNING));
                    ui.checkbox(&mut self.guests_ack, "I understand: older apps stop sending");
                }
                ui.horizontal(|ui| {
                    ui.label("New code from your authenticator app:");
                    ui.add(egui::TextEdit::singleline(&mut *self.planned_code).desired_width(80.0));
                });
                ui.horizontal(|ui| {
                    let ok = crate::totp::normalize_code(&self.planned_code).is_some()
                        && self.busy.is_none()
                        && self.signer.is_some()
                        && (p.expiring.0 == 0 || self.delete_ack)
                        && (!p.guests_off || self.guests_ack);
                    if ui.add_enabled(ok, egui::Button::new("Publish")).clicked() {
                        publish = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
            if publish {
                self.publish_planned();
            }
            if cancel {
                self.planned = None;
                self.planned_code = Zeroizing::new(String::new());
            }
        }
    }
}

/// A szerver adatai (három olvasó kérés, J szint); a házirendet a saját horgonnyal ellenőrzi.
fn load(ra: &RemoteAdmin) -> anyhow::Result<Snapshot> {
    let staff = ra.staff()?;
    let devices = ra.devices()?;
    let policy = ra.policy()?;
    let policy_view = ra.verified_policy(&policy).map_err(|e| format!("{e:#}"));
    Ok(Snapshot { staff, devices, policy, policy_view })
}

impl eframe::App for RemoteAdminApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.show(ctx);
    }
}

impl Drop for RemoteAdminApp {
    fn drop(&mut self) {
        self.forget_secrets();
        self.ra.forget_session();
    }
}

/// A távoli panel indítása az eszköz profiljával (`device_dir`).
pub fn run_remote_admin(device_dir: PathBuf) -> anyhow::Result<()> {
    let ra = RemoteAdmin::for_device(&device_dir)?;
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([980.0, 760.0]),
        ..Default::default()
    };
    eframe::run_native(
        "2BSecret remote administration",
        opts,
        Box::new(move |_cc| Box::new(RemoteAdminApp::new(ra))),
    )
    .map_err(|e| anyhow::anyhow!(e.to_string()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::mailbox::{ServerProfile, ServerRefused};

    pub(crate) fn frame(app: &mut RemoteAdminApp) {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| app.show(ctx));
    }

    fn refused(code: &str) -> anyhow::Error {
        anyhow::Error::new(ServerRefused(format!("text [{code}]")))
    }

    /// Egy panel elérhetetlen szerverrel (a kirajzoláshoz; a hálózati rész a végpontok közötti tesztben).
    fn offline_app() -> RemoteAdminApp {
        let p = ServerProfile {
            version: 1,
            addr: "127.0.0.1:1".into(),
            pins: vec!["x".repeat(43)],
            mailbox_id: "ab".repeat(16),
            protection_mode: String::new(),
            mak_protected_b64: String::new(),
            enrolled_unix: 0,
            org_fp: None,
        };
        let ra = RemoteAdmin::with_key(p, ed25519_dalek::SigningKey::from_bytes(&[7; 32]), "cd".repeat(32));
        RemoteAdminApp::build(ra, true)
    }

    fn staff(name: &str, disabled: bool, admin: bool, totp: &str) -> AdminStaff {
        AdminStaff {
            id: format!("{:0>32}", name.len()),
            name: name.into(),
            created_unix: 1,
            disabled,
            admin,
            devices: 1,
            pending_until: (!admin).then_some(now_unix() + 3600),
            totp: totp.into(),
        }
    }

    fn device(name: &str, state: &str) -> AdminDevice {
        AdminDevice {
            staff_id: "1".repeat(32),
            name: name.into(),
            mailbox_id: "2".repeat(32),
            fingerprint: Some("f".repeat(64)),
            submitted_unix: Some(1),
            approved_unix: None,
            state: state.into(),
            cert_serial: Some(3),
            cert_not_after: Some(now_unix() + 86_400 * 30),
            cert_role: Some("member".into()),
        }
    }

    fn test_signer() -> OrgSigner {
        let f = crate::org::create_org_key(b"render test org password 123").unwrap();
        crate::org::unlock_org_key(&f, b"render test org password 123").unwrap()
    }

    #[test]
    fn remote_admin_ui_renders_in_every_state() {
        // elérhetetlen szerver: hiba-állapot, a panel nem esik szét
        let mut app = offline_app();
        assert!(matches!(app.phase, Phase::Failed(_)), "{:?}", app.phase);
        frame(&mut app);
        for ph in [
            Phase::ConfirmPin,
            Phase::Connecting,
            Phase::NeedCode,
            Phase::Disabled("off".into()),
            Phase::Failed("x".into()),
            Phase::Ready,
        ] {
            app.phase = ph;
            frame(&mut app);
            app.busy = Some("Working");
            frame(&mut app);
            app.busy = None;
        }

        // kész állapot adatokkal, minden eszköz-állapottal és könyvtár-változattal
        app.phase = Phase::Ready;
        app.staff = vec![
            staff("Kiss Anna", false, true, "active"),
            staff("Nagy Béla", true, false, "off"),
            staff("Tóth Ede", false, false, "locked"),
        ];
        let mut devices = AdminDevicesBody {
            devices: ["pending", "approved", "key-changed", "no-identity", "disabled"]
                .iter()
                .map(|s| device("Kiss Anna", s))
                .collect(),
            directory: Some(AdminDirectory {
                version: 4,
                issued_unix: now_unix() - 86_400,
                max_age_secs: 7 * 86_400,
                entries: 3,
                revocations: 1,
                pending: vec![AdminPending { name: "Kiss Anna".into(), device: "222222".into(), kind: "add".into() }],
            }),
            directory_error: None,
        };
        app.devices = Some(devices.clone());
        for fresh in [0, now_unix() + 200] {
            app.fresh_until = fresh;
            app.session_until = Some(now_unix() + 3600);
            frame(&mut app);
        }
        devices.directory = None;
        devices.directory_error = Some("bad signature".into());
        app.devices = Some(devices.clone());
        frame(&mut app);
        devices.directory_error = None;
        app.devices = Some(devices);
        frame(&mut app);

        // házirend: nincs, érvénytelen, érvényes (elavult is), szerkesztés kulccsal és nélküle
        app.policy_view = Err("does not verify".into());
        frame(&mut app);
        let body = crate::org::policy::new_policy_body("org", 2, now_unix() - 86_400, PolicySettings::initial());
        for stale in [false, true] {
            app.policy_view = Ok(Some(VerifiedPolicy { body: body.clone(), stale }));
            frame(&mut app);
        }
        app.policy_draft = Some(PolicySettings::initial());
        frame(&mut app);
        let mut bad = PolicySettings::initial();
        bad.min_client_version = "nope".into();
        app.policy_draft = Some(bad);
        frame(&mut app);

        // feloldott cégkulcs: a gombok aktívak, a hátralévő idő látszik
        app.signer = Some((Arc::new(test_signer()), Instant::now()));
        frame(&mut app);
        assert!(app.signer_left().unwrap() <= SECRET_TTL);

        // ablakok: kód, jóváhagyás (nyitott és zárt ablakkal), minden magas kockázatú művelet, közzététel
        app.popup = Some(AdminCodeBody {
            staff_id: "1".repeat(32),
            name: "Kiss Anna".into(),
            code: "2bsrv1:xyz".into(),
            expires_unix: now_unix() + 7200,
        });
        frame(&mut app);
        app.popup = None;
        app.approve = Some(device("Kiss Anna", "pending"));
        for fresh in [0, now_unix() + 100] {
            app.fresh_until = fresh;
            frame(&mut app);
        }
        app.approve = None;
        let (id, name) = ("1".repeat(32), "Nagy Béla".to_string());
        for r in [
            Risky::Disable { id: id.clone(), name: name.clone(), disabled: true },
            Risky::Disable { id: id.clone(), name: name.clone(), disabled: false },
            Risky::Remove { id: id.clone(), name: name.clone() },
            Risky::Role { id: id.clone(), name: name.clone(), admin: true },
            Risky::Role { id: id.clone(), name: name.clone(), admin: false },
            Risky::Reset2fa { id: id.clone(), name: name.clone() },
        ] {
            app.risky = Some((r, ra::new_request_id()));
            app.risky_code = Zeroizing::new("123456".into());
            frame(&mut app);
        }
        app.risky = None;
        let publication = Publication { directory: None, directory_version: None, policy: None, policy_version: None, groups: None, groups_version: None, changes: vec![] };
        for (policy, expiring, ack) in [(None, (0, 0), false), (Some(PolicySettings::initial()), (3, 900), false), (Some(PolicySettings::initial()), (3, 900), true)] {
            app.planned = Some(Planned {
                publication: publication.clone(),
                policy,
                groups: false,
                changes: vec!["Retention: 30 -> 7".into()],
                expiring,
                guests_off: false,
                request_id: ra::new_request_id(),
            });
            app.delete_ack = ack;
            app.planned_code = Zeroizing::new("123456".into());
            frame(&mut app);
        }
        // a törlés kifejezett tudomásulvétele nélkül nem megy el semmi
        app.delete_ack = false;
        app.publish_planned();
        assert!(app.planned.is_some());
        assert!(matches!(&app.status, Some((false, m)) if m.contains("deletion")));
        app.status = Some((true, "ok".into()));
        frame(&mut app);
        app.status = Some((false, "bad".into()));
        frame(&mut app);
    }

    /// Szervertől rögzített cégkulcs: megerősítés előtt egyetlen kapcsolat sem nyílik, semmilyen
    /// művelettel; a jelölőnégyzet nélkül a megerősítés sem megy. A kódból rögzített eset változatlan.
    #[test]
    fn server_pinned_fingerprint_needs_confirmation_before_any_network() {
        let code_app = offline_app();
        assert!(code_app.ra.connections() > 0, "pinned from the code: connects at once, as before");
        assert!(matches!(code_app.phase, Phase::Failed(_)));
        assert!(!code_app.pin_unconfirmed());

        let mut ra = code_app.ra.clone();
        drop(code_app);
        ra.pin_source = crate::mailbox::PIN_FROM_SERVER.into();
        let before = ra.connections();
        let mut app = RemoteAdminApp::build(ra, true);
        assert_eq!(app.phase, Phase::ConfirmPin);
        frame(&mut app);
        // minden hálózati út zárva
        app.refresh();
        app.new_name = "Kiss Anna".into();
        app.add_staff();
        app.session_code = Zeroizing::new("123456".into());
        app.submit_session_code();
        app.key_path = "/nonexistent/org.key.json".into();
        app.key_pw = Zeroizing::new("pw".into());
        app.unlock_key();
        app.signer = Some((Arc::new(test_signer()), Instant::now()));
        app.plan(None);
        app.start();
        frame(&mut app);
        assert_eq!(app.ra.connections(), before, "no connection before the fingerprint is confirmed");
        assert_eq!(app.phase, Phase::ConfirmPin);
        assert!(app.planned.is_none());
        // jelölés nélkül a megerősítés sem megy
        app.confirm_pin();
        assert!(!app.pin_confirmed);
        assert_eq!(app.ra.connections(), before);
        // megerősítés után kapcsolódik (itt elérhetetlen szerverhez)
        app.pin_ack = true;
        app.confirm_pin();
        assert!(app.pin_confirmed && app.ra.connections() > before);
        frame(&mut app);
    }

    #[test]
    fn secrets_stay_at_most_five_minutes_and_gate_errors_switch_state() {
        let mut app = offline_app();
        app.phase = Phase::Ready;
        let old = Instant::now().checked_sub(SECRET_TTL).unwrap();
        // a feloldott kulcs 5 perc után eltűnik, a félkész közzététellel együtt; aláírni nem enged
        app.signer = Some((Arc::new(test_signer()), old));
        app.planned = Some(Planned {
            publication: Publication { directory: None, directory_version: None, policy: None, policy_version: None, groups: None, groups_version: None, changes: vec![] },
            policy: None,
            groups: false,
            changes: vec![],
            expiring: (0, 0),
            guests_off: false,
            request_id: ra::new_request_id(),
        });
        app.tick();
        assert!(app.signer.is_none() && app.planned.is_none());
        app.plan(None);
        assert!(matches!(&app.status, Some((false, m)) if m.contains("Unlock the organisation key")));
        // a beírt, de nem használt jelszó is legfeljebb 5 percig marad
        app.key_pw = Zeroizing::new("typed password".into());
        app.tick();
        assert!(!app.key_pw.is_empty());
        app.key_pw_since = Some(old);
        app.tick();
        assert!(app.key_pw.is_empty());
        // feloldáskor a jelszó azonnal törlődik a mezőből (rossz fájlnál is)
        app.key_path = "/nonexistent/org.key.json".into();
        app.key_pw = Zeroizing::new("typed password".into());
        app.unlock_key();
        assert!(app.key_pw.is_empty() && app.signer.is_none());

        // admin_disabled: minden titok eldobva, a panel letiltott állapotba vált
        app.signer = Some((Arc::new(test_signer()), Instant::now()));
        app.risky_code = Zeroizing::new("123456".into());
        app.fail(refused(E_ADMIN_DISABLED));
        assert!(matches!(app.phase, Phase::Disabled(_)));
        assert!(app.signer.is_none() && app.risky_code.is_empty());

        // S művelet lejárt ablakkal: az ablak bezárul, a panel kódot kér
        app.phase = Phase::Ready;
        app.fresh_until = now_unix() + 100;
        app.fail(refused(E_TOTP_REQUIRED));
        assert_eq!(app.fresh_left(), 0);
        assert_eq!(app.phase, Phase::Ready);
        // lejárt munkamenet: új kód kell
        app.fail(refused(E_UNAUTHORIZED));
        assert_eq!(app.phase, Phase::NeedCode);
        // a kód után is elutasítva: nem admin (érthető magyarázattal)
        app.session_until = Some(now_unix() + 100);
        app.fail(refused(E_UNAUTHORIZED));
        assert!(matches!(&app.phase, Phase::Failed(m) if m.contains("administrator")));
        // egyéb hiba: csak üzenet
        app.phase = Phase::Ready;
        app.fail(refused(E_ADMIN_LAST));
        assert_eq!(app.phase, Phase::Ready);
        assert!(app.status.as_ref().unwrap().1.contains(E_ADMIN_LAST));
    }
}
