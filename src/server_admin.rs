//! 3d: távoli admin, szerveroldal. A `server.rs` gyermekmodulja (`#[path = "server_admin.rs"] pub mod admin;`).
//!
//! A jogosultsági mátrix: `docs/PHASE3D-PERMISSIONS.md` (jóváhagyva 2026-12-13). Minden `Admin*` kérés
//! a közös kapun ([`ServerState::admin_gate`]) megy át, mielőtt a művelethez érne:
//!
//! 1. MAK-belépés egy ismert postaládával;
//! 2. a dolgozó aktív;
//! 3. admin a `staff.json`-ban ÉS az eszköz érvényes, vissza nem vont tanúsítványa `admin` szerepű
//!    a kiadott (a cég gyökerével ellenőrzött) könyvtárban;
//! 4. érvényes TOTP-munkamenet ennek a dolgozónak, a mostani titkával;
//! 5. a távoli mód be van kapcsolva, és a cégkulcs NINCS a szerveren (különben `admin_disabled`);
//! 6. (3d-2: a művelet TOTP-szintje);
//! 7. `Admin*` kvóta.
//!
//! Az 1–4. bármelyike hiányzik: mindig ugyanaz az `unauthorized` válasz, és hibás próbának számít.
//!
//! Napló NINCS (a 4. fázisig): csak műveletenkénti darabszám az `admin-counters.json`-ban, név,
//! azonosító és időpont nélkül. A szerver stderr-jére sem kerül személyhez köthető `Admin*` sor.

use super::*;
use crate::org::{OrgCert, ROLE_ADMIN};
use std::collections::BTreeMap;
use std::time::SystemTime;

/// A távoli mód kapcsolója (jelzőfájl az adatkönyvtárban).
const REMOTE_MARK: &str = "remote-admin";
/// A névtelen műveletszámláló.
const COUNTERS_FILE: &str = "admin-counters.json";
/// `Admin*` kvóta adminonként: ennyi kérés egy ablakban.
pub const ADMIN_QUOTA: u32 = 120;
/// A kvóta ablaka (másodperc).
pub const ADMIN_QUOTA_WINDOW_SECS: u64 = 600;

// ───────────────────────── A távoli mód kapcsolója (csak helyben) ─────────────────────────

/// A távoli mód állapota.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteStatus {
    /// A kapcsoló be van-e kapcsolva (`admin remote on`).
    pub switched_on: bool,
    /// A titkos cégkulcs a szerveren van-e (távoli módban nem lehet).
    pub key_on_server: bool,
    /// Van-e cégkulcs egyáltalán (nyilvános fele a szerveren).
    pub org_initialised: bool,
    /// Hány aktív admin van a `staff.json`-ban.
    pub admins: usize,
}

impl RemoteStatus {
    /// Kiszolgál-e most a szerver `Admin*` kéréseket.
    pub fn effective(&self) -> bool {
        self.switched_on && !self.key_on_server && self.org_initialised
    }
}

pub fn remote_status(dir: &Path) -> Result<RemoteStatus> {
    Ok(RemoteStatus {
        switched_on: dir.join(REMOTE_MARK).exists(),
        key_on_server: org::key_on_server(dir),
        org_initialised: org::org_public(dir)?.is_some(),
        admins: staff::list_staff(dir)?.iter().filter(|s| s.admin && !s.disabled).count(),
    })
}

/// A távoli mód be- és kikapcsolása (helyben: `admin remote on|off`). Bekapcsoláskor ellenőrzi,
/// hogy a cégkulcs nincs a szerveren; a futó szerver ezt minden kérésnél újra nézi.
pub fn set_remote(dir: &Path, on: bool) -> Result<()> {
    let _l = staff::DirLock::acquire(dir)?;
    let mark = dir.join(REMOTE_MARK);
    if !on {
        if mark.exists() {
            fs::remove_file(&mark)?;
        }
        return Ok(());
    }
    if org::org_public(dir)?.is_none() {
        return Err(anyhow!("This server has no organisation key yet (run `org init` first)"));
    }
    if org::key_on_server(dir) {
        return Err(anyhow!(
            "The organisation key is still on this server. Remote admin needs it on the admin's computer only: \
             export it (`org key export --out FILE`) and remove it (`org key remove-from-server --exported FILE`) first"
        ));
    }
    write_file_atomic(&mark, b"1\n")
}

// ───────────────────────── Névtelen számláló ─────────────────────────

/// Egy művelet kimeneteinek száma.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpCount {
    pub ok: u64,
    pub denied: u64,
    pub rate_limited: u64,
}

/// Az `admin-counters.json`: csak darabszámok. Nincs benne név, azonosító, postaláda, eszköz,
/// ujjlenyomat, IP-cím vagy időpont (csak a számlálás kezdetének napja, Unix-napban).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminCounters {
    pub since_unix_day: u64,
    pub ops: BTreeMap<String, OpCount>,
}

pub fn admin_counters(dir: &Path) -> AdminCounters {
    fs::read(dir.join(COUNTERS_FILE))
        .ok()
        .and_then(|d| serde_json::from_slice(&d).ok())
        .unwrap_or_default()
}

#[derive(Clone, Copy)]
enum Outcome {
    Ok,
    Denied,
    RateLimited,
}

// ───────────────────────── A kapu állapota ─────────────────────────

type FileStamp = Option<(SystemTime, u64)>;
/// A tanúsítvány-gyorsítótár: a forrásfájlok bélyege és az eszköz szerinti tanúsítványok.
type CertCache = Option<(Vec<FileStamp>, HashMap<String, OrgCert>)>;

fn stamp(path: &Path) -> FileStamp {
    fs::metadata(path).ok().map(|m| (m.modified().unwrap_or(SystemTime::UNIX_EPOCH), m.len()))
}

/// A memóriában tartott kapu-állapot.
#[derive(Default)]
pub(super) struct AdminState {
    /// A kiadott könyvtár ellenőrzött tanúsítványai eszköz szerint, a fájlok bélyegével.
    certs: Mutex<CertCache>,
    /// Kvóta: dolgozó → (ablak kezdete, kérések száma).
    quota: Mutex<HashMap<String, (u64, u32)>>,
    /// A számlálófájl írásainak sorba rendezése.
    counters: Mutex<()>,
}

/// A kapun átjutott admin.
pub(super) struct AdminCtx {
    #[allow(dead_code)] // 3d-2: a módosító műveletek (önmaga, utolsó admin, sebességkorlát) használják
    pub staff_id: String,
    #[allow(dead_code)]
    pub mailbox_id: String,
}

fn op_name(req: &Request) -> &'static str {
    match req {
        Request::AdminStaffList {} => "staff_list",
        Request::AdminDevices {} => "devices",
        Request::AdminPolicyGet {} => "policy_get",
        Request::AdminRetentionPreview { .. } => "retention_preview",
        _ => "other",
    }
}

fn device_state(s: org::DeviceState) -> &'static str {
    match s {
        org::DeviceState::Disabled => "disabled",
        org::DeviceState::NoIdentity => "no-identity",
        org::DeviceState::Pending => "pending",
        org::DeviceState::Approved => "approved",
        org::DeviceState::KeyChanged => "key-changed",
    }
}

fn totp_state(s: twofa::TwoFaState) -> &'static str {
    match s {
        twofa::TwoFaState::Off => "off",
        twofa::TwoFaState::Pending => "pending",
        twofa::TwoFaState::Active => "active",
        twofa::TwoFaState::Locked => "locked",
        twofa::TwoFaState::Broken => "broken",
    }
}

fn json_reply<T: Serialize>(body: &T) -> Result<Reply> {
    let bytes = serde_json::to_vec(body)?;
    if bytes.len() as u64 > MAX_ADMIN_BODY {
        return reply(Response::err(E_TOO_LARGE));
    }
    Ok((Response::ok(), bytes))
}

impl ServerState {
    /// Az érvényes tanúsítványok eszköz szerint (a kiadott könyvtárból, a cég gyökerével
    /// ellenőrizve). Fájlváltozáskor újraolvassa; hiba esetén üres (fail closed: nincs admin).
    fn admin_certs(&self) -> HashMap<String, OrgCert> {
        let stamps: Vec<FileStamp> = ["directory.json", "org.pub.json", "org.key.json"]
            .iter()
            .map(|f| stamp(&self.dir.join(f)))
            .collect();
        let mut g = self.admin.certs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((s, m)) = g.as_ref() {
            if *s == stamps {
                return m.clone();
            }
        }
        let map: HashMap<String, OrgCert> = org::list_certs(&self.dir)
            .unwrap_or_default()
            .into_iter()
            .map(|c| (c.device_id.clone(), c))
            .collect();
        *g = Some((stamps, map.clone()));
        map
    }

    fn admin_count(&self, op: &str, outcome: Outcome) {
        let _g = self.admin.counters.lock().unwrap_or_else(|e| e.into_inner());
        let mut c = admin_counters(&self.dir);
        if c.since_unix_day == 0 {
            c.since_unix_day = now_unix() / DAY_SECS;
        }
        let e = c.ops.entry(op.to_string()).or_default();
        match outcome {
            Outcome::Ok => e.ok += 1,
            Outcome::Denied => e.denied += 1,
            Outcome::RateLimited => e.rate_limited += 1,
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&c) {
            let _ = write_file_atomic(&self.dir.join(COUNTERS_FILE), &bytes);
        }
    }

    /// A közös kapu. Hibánál a válasz hibakódja.
    pub(super) fn admin_gate(&self, sess: &Session) -> std::result::Result<AdminCtx, &'static str> {
        let unauthorized = || {
            self.fail(sess.peer);
            E_UNAUTHORIZED
        };
        // 1–2. belépett, aktív dolgozó
        let Some(mid) = sess.authed.as_deref() else { return Err(unauthorized()) };
        let Some((staff_id, _)) = staff::active_member(&self.dir, mid) else { return Err(unauthorized()) };
        // 3. admin a staff.json-ban ÉS az eszköz tanúsítványában (a lefokozás így azonnal hat)
        if !staff::is_admin(&self.dir, &staff_id) {
            return Err(unauthorized());
        }
        let certs = self.admin_certs();
        let cert_ok = certs
            .get(mid)
            .map(|c| c.staff_id == staff_id && c.role == ROLE_ADMIN)
            .unwrap_or(false);
        if !cert_ok {
            return Err(unauthorized());
        }
        // 4. TOTP-munkamenet (a kötelezőségtől függetlenül)
        if !self.totp_session_valid(sess, &staff_id) {
            return Err(unauthorized());
        }
        // 5. távoli mód, kulcs nincs a szerveren (csak az admin tudja meg)
        let remote = remote_status(&self.dir).map(|r| r.effective()).unwrap_or(false);
        if !remote {
            return Err(E_ADMIN_DISABLED);
        }
        // 7. kvóta
        let now = now_unix();
        let mut q = self.admin.quota.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() > 10_000 {
            q.clear();
        }
        let e = q.entry(staff_id.clone()).or_insert((now, 0));
        if now.saturating_sub(e.0) >= ADMIN_QUOTA_WINDOW_SECS {
            *e = (now, 0);
        }
        if e.1 >= ADMIN_QUOTA {
            return Err(E_QUOTA);
        }
        e.1 += 1;
        Ok(AdminCtx { staff_id, mailbox_id: mid.to_string() })
    }

    pub(super) fn op_admin(&self, sess: &mut Session, req: Request) -> Result<Reply> {
        let op = op_name(&req);
        let _ctx = match self.admin_gate(sess) {
            Ok(c) => c,
            Err(code) => {
                let outcome = if code == E_QUOTA || code == E_ADMIN_RATE { Outcome::RateLimited } else { Outcome::Denied };
                self.admin_count(op, outcome);
                return reply(Response::err(code));
            }
        };
        let r = match req {
            Request::AdminStaffList {} => self.op_admin_staff_list(),
            Request::AdminDevices {} => self.op_admin_devices(),
            Request::AdminPolicyGet {} => self.op_admin_policy_get(),
            Request::AdminRetentionPreview { retention_days } => self.op_admin_retention_preview(retention_days),
            _ => reply(Response::err(E_BAD_REQUEST)),
        };
        let ok = matches!(&r, Ok((resp, _)) if resp.ok);
        self.admin_count(op, if ok { Outcome::Ok } else { Outcome::Denied });
        r
    }

    // ── olvasó műveletek (3d-1) ──

    fn op_admin_staff_list(&self) -> Result<Reply> {
        let staff = staff::list_staff(&self.dir)?
            .into_iter()
            .map(|s| AdminStaff {
                totp: totp_state(twofa::state_of(&self.dir, &s.id)).to_string(),
                id: s.id,
                name: s.name,
                created_unix: s.created_unix,
                disabled: s.disabled,
                admin: s.admin,
                devices: s.devices as u32,
                pending_until: s.pending_until,
            })
            .collect();
        json_reply(&AdminStaffBody { staff })
    }

    fn op_admin_devices(&self) -> Result<Reply> {
        let devices = org::list_devices(&self.dir)?
            .into_iter()
            .map(|d| AdminDevice {
                staff_id: d.staff_id,
                name: d.name,
                mailbox_id: d.mailbox_id,
                fingerprint: d.fingerprint,
                submitted_unix: d.submitted_unix,
                approved_unix: d.approved_unix,
                state: device_state(d.state).to_string(),
                cert_serial: d.cert.map(|c| c.0),
                cert_not_after: d.cert.map(|c| c.1),
                cert_role: d.cert_role,
            })
            .collect();
        let (directory, directory_error) = match org::directory_info(&self.dir) {
            Ok(Some(i)) => (
                Some(AdminDirectory {
                    version: i.version,
                    issued_unix: i.issued_unix,
                    max_age_secs: i.max_age_secs,
                    entries: i.entries as u64,
                    revocations: i.revocations as u64,
                    pending: i
                        .pending
                        .into_iter()
                        .map(|p| AdminPending { name: p.name, device: p.device, kind: p.kind })
                        .collect(),
                }),
                None,
            ),
            Ok(None) => (None, None),
            Err(e) => (None, Some(format!("{e:#}"))),
        };
        json_reply(&AdminDevicesBody { devices, directory, directory_error })
    }

    fn op_admin_policy_get(&self) -> Result<Reply> {
        let policy_json = org::policy_bytes(&self.dir)?.and_then(|b| String::from_utf8(b).ok());
        json_reply(&AdminPolicyBody { policy_json, high_water: org::policy_high_water(&self.dir) })
    }

    fn op_admin_retention_preview(&self, retention_days: u32) -> Result<Reply> {
        let (lo, hi) = crate::org::policy::RETENTION_DAYS;
        if !(lo..=hi).contains(&retention_days) {
            return reply(Response::err(E_BAD_REQUEST));
        }
        let (files, bytes) = files_expiring_with_retention(&self.dir, retention_days)?;
        json_reply(&AdminRetentionBody { files: files as u64, bytes })
    }
}
