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
//! 6. a művelet TOTP-szintje: J (munkamenet), S (5 percen belüli kód), Ú (új kód a kérésben);
//! 7. `Admin*` kvóta, letiltásnál és törlésnél a külön sebességkorlát is.
//!
//! Az 1–4. bármelyike hiányzik: mindig ugyanaz az `unauthorized` válasz, és hibás próbának számít.
//! Az 5. után (csak admin jut ide) jön az idempotencia: a módosító kérések `request_id`-je alapján
//! egy újraküldött, már végrehajtott kérés a kész választ kapja, másodszor nem fut le.
//!
//! 3f-2a: az `AdminStaffImport` a 6. pontban saját szintet kap (lásd [`Level::ImportRun`]): a futást egy új,
//! elhasználódó TOTP-kód nyitja meg 5 percre; a munkamenet „friss kód” ablaka ehhez nem elég.
//!
//! Napló NINCS (a 4. fázisig): csak műveletenkénti darabszám az `admin-counters.json`-ban, rögzített
//! mezőkkel (`ok`, `denied`, `rate_limited`), név, azonosító és időpont nélkül. A szerver stderr-jére
//! sem kerül személyhez köthető `Admin*` sor.

use super::*;
use crate::org::{OrgCert, ROLE_ADMIN};
use std::collections::BTreeMap;
use std::time::SystemTime;
use zeroize::Zeroizing;

/// A távoli mód kapcsolója (jelzőfájl az adatkönyvtárban).
const REMOTE_MARK: &str = "remote-admin";
/// A névtelen műveletszámláló.
const COUNTERS_FILE: &str = "admin-counters.json";
/// `Admin*` kvóta adminonként: ennyi kérés egy ablakban.
pub const ADMIN_QUOTA: u32 = 120;
/// A kvóta ablaka (másodperc).
pub const ADMIN_QUOTA_WINDOW_SECS: u64 = 600;
/// Sebességkorlát (távolról): letiltás és törlés együtt adminonként ennyi / óra …
pub const DESTRUCTIVE_PER_ADMIN: usize = 5;
pub const DESTRUCTIVE_PER_ADMIN_WINDOW_SECS: u64 = 3600;
/// … és a szerveren összesen ennyi / 24 óra.
pub const DESTRUCTIVE_TOTAL: usize = 10;
pub const DESTRUCTIVE_TOTAL_WINDOW_SECS: u64 = 24 * 3600;
/// Az idempotencia-tár: egy kész válasz ennyi ideig adható vissza újra (másodperc) …
pub const IDEMPOTENCY_SECS: u64 = 600;
/// … legfeljebb ennyi bejegyzéssel (memóriában).
const MAX_IDEMPOTENCY_ENTRIES: usize = 1024;
/// A csatlakozási kód érvényessége távolról: 1 óra – 30 nap.
const CODE_HOURS: (u32, u32) = (1, 720);
/// 3f-2a: egy importfutás ablaka a kód után (másodperc; ugyanannyi, mint az S szint „friss kód” ablaka).
pub const IMPORT_WINDOW_SECS: u64 = twofa::FRESH_CODE_SECS;
/// 3f-2a: egy importfutás állapota ennyi tétlenség után törlődik a memóriából (másodperc) …
const IMPORT_RUN_KEEP_SECS: u64 = 3600;
/// … és legfeljebb ennyi futás van nyilván egyszerre.
const MAX_IMPORT_RUNS: usize = 256;
/// 3f-2a: a 24 órás importkorlát ablaka (másodperc).
pub const IMPORT_DAY_SECS: u64 = 24 * 3600;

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

/// Egy idempotens kérés állapota: fut (`None`) vagy kész (a válasz). A válasz teste kódokat is tartalmazhat
/// (`AdminStaffAdd`, `AdminStaffCode`, `AdminStaffImport`): csak memóriában, legfeljebb 10 percig, és a
/// törléskor nullázódik (`Zeroizing`). Naplóba soha nem kerül.
struct IdemEntry {
    params: [u8; 32],
    expires_unix: u64,
    reply: Option<(Response, Zeroizing<Vec<u8>>)>,
}

/// 3f-2a: egy távoli importfutás (memóriában; a szerver újraindításakor elvész, ilyenkor új kód kell).
struct ImportRun {
    /// Az admin, aki megnyitotta (más nem folytathatja).
    staff_id: String,
    /// Az ablak vége (a futást nyitó vagy újranyitó kód + 5 perc).
    until: u64,
    rows: usize,
    codes: usize,
    last_unix: u64,
}

/// 3f-2a: az importfutások és a 24 órás sorszámláló (csak időpont és darabszám, név nélkül).
#[derive(Default)]
struct ImportState {
    runs: HashMap<String, ImportRun>,
    /// (időpont, felvett sorok) a sikeres kötegekről.
    day: Vec<(u64, usize)>,
}

impl ImportState {
    fn purge(&mut self, now: u64) {
        self.day.retain(|(t, _)| now.saturating_sub(*t) < IMPORT_DAY_SECS);
        self.runs.retain(|_, r| r.until > now || now.saturating_sub(r.last_unix) < IMPORT_RUN_KEEP_SECS);
        while self.runs.len() > MAX_IMPORT_RUNS {
            let Some(oldest) = self.runs.iter().min_by_key(|(_, r)| r.last_unix).map(|(k, _)| k.clone()) else { break };
            self.runs.remove(&oldest);
        }
    }

    fn day_rows(&self) -> usize {
        self.day.iter().map(|(_, n)| n).sum()
    }
}

/// A letiltások és törlések időpontjai (sebességkorlát).
#[derive(Default)]
struct DestructiveLog {
    per_admin: HashMap<String, Vec<u64>>,
    total: Vec<u64>,
}

/// A memóriában tartott kapu-állapot (lásd docs/SCALING.md: példányonkénti).
#[derive(Default)]
pub(super) struct AdminState {
    /// A kiadott könyvtár ellenőrzött tanúsítványai eszköz szerint, a fájlok bélyegével.
    certs: Mutex<CertCache>,
    /// Kvóta: dolgozó → (ablak kezdete, kérések száma).
    quota: Mutex<HashMap<String, (u64, u32)>>,
    /// A számlálófájl írásainak sorba rendezése.
    counters: Mutex<()>,
    /// 3d-2: idempotencia: (dolgozó, `request_id`) → a kérés lenyomata és a kész válasz.
    idem: Mutex<HashMap<(String, String), IdemEntry>>,
    /// 3d-2: a sebességkorlát időpontjai (csak időpont, név nélkül az összesítőben).
    destructive: Mutex<DestructiveLog>,
    /// 3f-2a: importfutások és a 24 órás sorszámláló. A zár a köteg teljes idejére fogva marad, így a
    /// párhuzamos kötegek sem léphetik túl a futás és a nap korlátját.
    imports: Mutex<ImportState>,
    /// Tesztekhez: elrejtett képességek (régebbi szerver utánzása).
    #[cfg(test)]
    pub(super) hidden_caps: Mutex<Vec<String>>,
    /// Tesztekhez: a háttér-takarítás órájának eltolása (másodperc) és gyakorisága (ms; 0 = az éles 60 s).
    #[cfg(test)]
    purge_offset: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    purge_every_ms: std::sync::atomic::AtomicU64,
}

/// A háttér-takarítás (`admin_purge`) gyakorisága a szerver fő ciklusában.
pub const ADMIN_PURGE_SECS: u64 = 60;

/// A kapun átjutott admin.
pub(super) struct AdminCtx {
    pub staff_id: String,
    #[allow(dead_code)]
    pub mailbox_id: String,
}

/// A művelet TOTP-szintje.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    /// Érvényes munkamenet (olvasás).
    Session,
    /// 5 percen belül megadott kód (alacsony kockázat).
    Fresh,
    /// Új kód a kérésben (magas kockázat).
    NewCode,
    /// 3f-2a, tömeges fiókkészítés: a futás első kötege új, elhasználódó kódot visz (mint az Ú), és ez nyit
    /// 5 perces ablakot a futás további kötegeinek. Egy ellopott munkamenet a telefon nélkül nem indíthat
    /// importot (a munkamenet S ablaka itt nem számít).
    ImportRun,
}

fn op_name(req: &Request) -> &'static str {
    match req {
        Request::AdminStaffList {} => "staff_list",
        Request::AdminDevices {} => "devices",
        Request::AdminPolicyGet {} => "policy_get",
        Request::AdminRetentionPreview { .. } => "retention_preview",
        Request::AdminPublishInputs {} => "publish_inputs",
        Request::AdminStaffAdd { .. } => "staff_add",
        Request::AdminStaffCode { .. } => "staff_code",
        Request::AdminApprove { .. } => "approve",
        Request::AdminStaffSetDisabled { disabled: true, .. } => "staff_disable",
        Request::AdminStaffSetDisabled { disabled: false, .. } => "staff_enable",
        Request::AdminStaffRemove { .. } => "staff_remove",
        Request::AdminStaffSetRole { .. } => "staff_role",
        Request::Admin2faReset { .. } => "totp_reset",
        Request::AdminPublishDirectory { .. } => "publish_directory",
        Request::AdminPublishPolicy { .. } => "publish_policy",
        Request::AdminPublishGroups { .. } => "publish_groups",
        Request::AdminStaffImport { .. } => "staff_import",
        _ => "other",
    }
}

fn level_of(req: &Request) -> Level {
    match req {
        Request::AdminStaffAdd { .. } | Request::AdminStaffCode { .. } | Request::AdminApprove { .. } => Level::Fresh,
        Request::AdminStaffSetDisabled { .. }
        | Request::AdminStaffRemove { .. }
        | Request::AdminStaffSetRole { .. }
        | Request::Admin2faReset { .. }
        | Request::AdminPublishDirectory { .. }
        | Request::AdminPublishPolicy { .. }
        | Request::AdminPublishGroups { .. } => Level::NewCode,
        Request::AdminStaffImport { .. } => Level::ImportRun,
        _ => Level::Session,
    }
}

/// A kérés új kódja (Ú szint).
fn totp_code_of(req: &Request) -> &str {
    match req {
        Request::AdminStaffSetDisabled { totp_code, .. }
        | Request::AdminStaffRemove { totp_code, .. }
        | Request::AdminStaffSetRole { totp_code, .. }
        | Request::Admin2faReset { totp_code, .. }
        | Request::AdminPublishDirectory { totp_code, .. }
        | Request::AdminPublishPolicy { totp_code, .. }
        | Request::AdminPublishGroups { totp_code, .. } => totp_code,
        _ => "",
    }
}

/// A módosító kérés `request_id`-je és a paramétereinek lenyomata (a kód és az azonosító nélkül,
/// a testtel együtt). Olvasó kérésnél `None`.
fn idem_key(req: &Request, body: &[u8]) -> Option<(String, [u8; 32])> {
    let id = match req {
        Request::AdminStaffAdd { request_id, .. }
        | Request::AdminStaffCode { request_id, .. }
        | Request::AdminApprove { request_id, .. }
        | Request::AdminStaffSetDisabled { request_id, .. }
        | Request::AdminStaffRemove { request_id, .. }
        | Request::AdminStaffSetRole { request_id, .. }
        | Request::Admin2faReset { request_id, .. }
        | Request::AdminPublishDirectory { request_id, .. }
        | Request::AdminPublishPolicy { request_id, .. }
        | Request::AdminPublishGroups { request_id, .. }
        | Request::AdminStaffImport { request_id, .. } => request_id.clone(),
        _ => return None,
    };
    let mut v = serde_json::to_value(req).ok()?;
    if let Some(o) = v.as_object_mut() {
        o.remove("totp_code");
        o.remove("request_id");
    }
    let mut h = Sha256::new();
    h.update(b"2BSP admin request v1\0");
    h.update(v.to_string().as_bytes());
    h.update((body.len() as u64).to_be_bytes());
    h.update(body);
    Some((id, h.finalize().into()))
}

/// Ennek az idempotens kérésnek az állapota a tárban.
enum Idem {
    /// Új: végrehajtható (a tár „fut” jelzést kapott).
    Run,
    /// Már kész: a korábbi válasz.
    Done(Box<Reply>),
    /// Ugyanaz az azonosító más kéréssel, vagy még fut.
    Reused,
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
    json_reply_max(body, MAX_ADMIN_BODY)
}

fn json_reply_max<T: Serialize>(body: &T, max: u64) -> Result<Reply> {
    let bytes = serde_json::to_vec(body)?;
    if bytes.len() as u64 > max {
        return reply(Response::err(E_TOO_LARGE));
    }
    Ok((Response::ok(), bytes))
}

/// Egy módosító művelet eredménye: siker (test nélkül) vagy a hibakód.
fn done(r: std::result::Result<(), &'static str>) -> Result<Reply> {
    match r {
        Ok(()) => reply(Response::ok()),
        Err(e) => reply(Response::err(e)),
    }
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
        Ok(AdminCtx { staff_id, mailbox_id: mid.to_string() })
    }

    /// 7. `Admin*` kvóta adminonként.
    fn admin_quota(&self, staff_id: &str) -> std::result::Result<(), &'static str> {
        let now = now_unix();
        let mut q = self.admin.quota.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() > 10_000 {
            q.clear();
        }
        let e = q.entry(staff_id.to_string()).or_insert((now, 0));
        if now.saturating_sub(e.0) >= ADMIN_QUOTA_WINDOW_SECS {
            *e = (now, 0);
        }
        if e.1 >= ADMIN_QUOTA {
            return Err(E_QUOTA);
        }
        e.1 += 1;
        Ok(())
    }

    /// 6. a művelet TOTP-szintje.
    fn admin_level(&self, sess: &mut Session, ctx: &AdminCtx, req: &Request) -> std::result::Result<(), &'static str> {
        match level_of(req) {
            Level::Session => Ok(()),
            Level::Fresh if now_unix() <= sess.fresh_until => Ok(()),
            Level::Fresh => Err(E_TOTP_REQUIRED),
            Level::NewCode => self.consume_admin_code(sess, &ctx.staff_id, totp_code_of(req)),
            // a művelet maga ellenőrzi (a futás állapotával együtt, egy zár alatt)
            Level::ImportRun => Ok(()),
        }
    }

    /// A lejárt idempotencia-bejegyzések (bennük kódok) és importfutások törlése. A szerver percenként
    /// hívja, forgalom nélkül is; a törölt válasz-testek nullázódnak.
    pub(super) fn admin_purge(&self) {
        #[cfg(test)]
        let now = now_unix() + self.admin.purge_offset.load(std::sync::atomic::Ordering::SeqCst);
        #[cfg(not(test))]
        let now = now_unix();
        self.admin_purge_at(now);
    }

    /// Milyen gyakran fusson a háttér-takarítás (élesben `ADMIN_PURGE_SECS`).
    pub(super) fn admin_purge_every(&self) -> std::time::Duration {
        #[cfg(test)]
        {
            let ms = self.admin.purge_every_ms.load(std::sync::atomic::Ordering::SeqCst);
            if ms > 0 {
                return std::time::Duration::from_millis(ms);
            }
        }
        std::time::Duration::from_secs(ADMIN_PURGE_SECS)
    }

    /// Tesztekhez: a háttér-takarítás `offset` másodperccel későbbi órával, `every_ms` gyakorisággal fut
    /// (kérés nélkül, a fő ciklusból), így a 10 perces lejárat várakozás nélkül próbálható.
    #[cfg(test)]
    pub(crate) fn admin_purge_simulate(&self, offset: u64, every_ms: u64) {
        use std::sync::atomic::Ordering::SeqCst;
        self.admin.purge_offset.store(offset, SeqCst);
        self.admin.purge_every_ms.store(every_ms, SeqCst);
    }

    pub(super) fn admin_purge_at(&self, now: u64) {
        self.admin.idem.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, e| e.expires_unix > now);
        self.admin.imports.lock().unwrap_or_else(|e| e.into_inner()).purge(now);
    }

    /// Tesztekhez: hány bejegyzés van az idempotencia-tárban, és hányban van kész válasz.
    #[cfg(test)]
    pub(crate) fn idem_counts(&self) -> (usize, usize) {
        let m = self.admin.idem.lock().unwrap_or_else(|e| e.into_inner());
        (m.len(), m.values().filter(|e| e.reply.is_some()).count())
    }

    /// Tesztekhez: az idő múlásának utánzása a tisztításnál.
    #[cfg(test)]
    pub(crate) fn admin_purge_after(&self, secs: u64) {
        self.admin_purge_at(now_unix() + secs);
    }

    /// Tesztekhez: a nap korlátjából ennyi sort „elhasznál” (a 500. és 501. sor próbájához).
    #[cfg(test)]
    pub(crate) fn import_day_preset(&self, rows: usize) {
        let mut st = self.admin.imports.lock().unwrap_or_else(|e| e.into_inner());
        st.day = vec![(now_unix(), rows)];
    }

    /// Tesztekhez: a futás eddig kiadott kódjainak száma (a 256-os futáskorlát próbájához sok sor nélkül).
    #[cfg(test)]
    pub(crate) fn import_run_preset_codes(&self, run_id: &str, codes: usize) {
        let mut st = self.admin.imports.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = st.runs.get_mut(run_id) {
            r.codes = codes;
        }
    }

    /// Tesztekhez: minden futás ablakának lezárása (mintha lejárt volna az 5 perc).
    #[cfg(test)]
    pub(crate) fn import_expire_windows(&self) {
        let mut st = self.admin.imports.lock().unwrap_or_else(|e| e.into_inner());
        for r in st.runs.values_mut() {
            r.until = 0;
        }
    }

    /// 3f-2a: egy importköteg. A sorok ellenőrzése ugyanaz a kód, mint a helyi importnál
    /// (`csv_import::check_batch_names`, `apply_batch`). Hibánál semmi nem íródik, és a válasz csak hibakód
    /// (név nincs benne, a naplóba sem kerül).
    fn op_admin_staff_import(&self, sess: &mut Session, ctx: &AdminCtx, req: Request) -> Result<Reply> {
        let Request::AdminStaffImport { run_id, totp_code, hours, names, .. } = req else {
            return reply(Response::err(E_BAD_REQUEST));
        };
        if !is_hex_id(&run_id) || !(CODE_HOURS.0..=CODE_HOURS.1).contains(&hours) {
            return reply(Response::err(E_BAD_REQUEST));
        }
        let Ok(rows) = staff::csv_import::check_batch_names(&names) else {
            return reply(Response::err(E_BAD_REQUEST));
        };
        let mut st = self.admin.imports.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        st.purge(now);
        if st.runs.get(&run_id).is_some_and(|r| r.staff_id != ctx.staff_id) {
            return reply(Response::err(E_BAD_REQUEST));
        }
        // 6. a futás szintje: új kód nyitja (vagy újranyitja) az ablakot; kód nélkül csak a nyitott ablakon belül
        if totp_code.trim().is_empty() {
            if !st.runs.get(&run_id).is_some_and(|r| now <= r.until) {
                return reply(Response::err(E_TOTP_REQUIRED));
            }
        } else {
            if let Err(e) = self.consume_admin_code(sess, &ctx.staff_id, &totp_code) {
                return reply(Response::err(e));
            }
            let run = st.runs.entry(run_id.clone()).or_insert(ImportRun {
                staff_id: ctx.staff_id.clone(),
                until: 0,
                rows: 0,
                codes: 0,
                last_unix: now,
            });
            run.until = now + IMPORT_WINDOW_SECS;
        }
        // 7. kvóta (egy köteg = egy egység), majd a nap korlátja
        if let Err(e) = self.admin_quota(&ctx.staff_id) {
            return reply(Response::err(e));
        }
        let day_used = st.day_rows();
        if day_used + rows.len() > IMPORT_DAY_ROWS {
            return reply(Response::err(E_ADMIN_IMPORT_LIMIT));
        }
        let run_codes = st.runs.get(&run_id).map(|r| r.codes).unwrap_or(0);
        let max_codes = IMPORT_RUN_CODES.saturating_sub(run_codes);
        let added = match staff::csv_import::apply_batch(&self.dir, &rows, hours as u64 * 3600, max_codes)? {
            Ok(a) => a,
            Err(staff::csv_import::BatchRefusal::Exists { .. }) => return reply(Response::err(E_ADMIN_EXISTS)),
            Err(staff::csv_import::BatchRefusal::Full) => return reply(Response::err(E_QUOTA)),
        };
        let codes = added.iter().filter(|a| a.code.is_some()).count();
        st.day.push((now, added.len()));
        let run = st.runs.get_mut(&run_id).ok_or_else(|| anyhow!("import run missing"))?;
        run.rows += added.len();
        run.codes += codes;
        run.last_unix = now;
        let body = AdminImportBody {
            run_rows: run.rows as u64,
            run_codes: run.codes as u64,
            window_until: run.until,
            day_rows_left: IMPORT_DAY_ROWS.saturating_sub(day_used + added.len()) as u64,
            rows: added
                .into_iter()
                .map(|a| AdminImportRow {
                    staff_id: a.id,
                    name: a.name,
                    expires_unix: a.code.as_ref().map(|c| c.1),
                    code: a.code.map(|c| c.0),
                })
                .collect(),
        };
        // A test az idempotencia-tárba `Zeroizing`-ként kerül (ott él 10 percig); ez a példány a TLS-írás után
        // felszabadul.
        Ok((Response::ok(), serde_json::to_vec(&body)?))
    }

    fn idem_begin(&self, staff_id: &str, id: &str, params: [u8; 32]) -> Idem {
        let now = now_unix();
        let mut m = self.admin.idem.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, e| e.expires_unix > now);
        let key = (staff_id.to_string(), id.to_string());
        match m.get(&key) {
            Some(e) if e.params != params => return Idem::Reused,
            Some(IdemEntry { reply: Some((resp, body)), .. }) => {
                return Idem::Done(Box::new((resp.clone(), body.to_vec())))
            }
            Some(_) => return Idem::Reused,
            None => {}
        }
        if m.len() >= MAX_IDEMPOTENCY_ENTRIES {
            // Nem várt mennyiség: a kész bejegyzések mennek (a futók maradnak).
            m.retain(|_, e| e.reply.is_none());
        }
        m.insert(key, IdemEntry { params, expires_unix: now + IDEMPOTENCY_SECS, reply: None });
        Idem::Run
    }

    /// A kész kérés válasza a tárba (csak siker); hibánál a „fut” jelzés törlődik, újrapróbálható.
    fn idem_end(&self, staff_id: &str, id: &str, r: &Result<Reply>) {
        let mut m = self.admin.idem.lock().unwrap_or_else(|e| e.into_inner());
        let key = (staff_id.to_string(), id.to_string());
        match r {
            Ok((resp, body)) if resp.ok => {
                if let Some(e) = m.get_mut(&key) {
                    e.reply = Some((resp.clone(), Zeroizing::new(body.clone())));
                    e.expires_unix = now_unix() + IDEMPOTENCY_SECS;
                }
            }
            _ => {
                m.remove(&key);
            }
        }
    }

    fn admin_refuse(&self, op: &'static str, code: &'static str) -> Result<Reply> {
        let outcome = if code == E_QUOTA || code == E_ADMIN_RATE { Outcome::RateLimited } else { Outcome::Denied };
        self.admin_count(op, outcome);
        reply(Response::err(code))
    }

    pub(super) fn op_admin(&self, sess: &mut Session, req: Request, body_len: u64, input: &mut dyn Read) -> Result<Reply> {
        let op = op_name(&req);
        // A testet be kell olvasni, hogy a kapcsolat szinkronban maradjon; belépés nélkül nem
        // olvassuk (protokollhiba, a kapcsolat zár), és a korlátnál nagyobbat sem.
        let body = if body_len > 0 {
            if sess.authed.is_none() {
                self.admin_count(op, Outcome::Denied);
                return Err(anyhow!("unauthorized body"));
            }
            let mut input = input;
            read_body(&mut input, body_len, MAX_ADMIN_DOCS_BODY)?
        } else {
            Vec::new()
        };
        // 1–5. a közös kapu
        let ctx = match self.admin_gate(sess) {
            Ok(c) => c,
            Err(code) => return self.admin_refuse(op, code),
        };
        // Idempotencia: a már kész kérés válasza (a kódot nem fogyasztja, a kvótát nem terheli).
        let idem = idem_key(&req, &body);
        if let Some((id, params)) = &idem {
            if !is_hex_id(id) {
                return self.admin_refuse(op, E_BAD_REQUEST);
            }
            match self.idem_begin(&ctx.staff_id, id, *params) {
                Idem::Run => {}
                Idem::Done(r) => return Ok(*r),
                Idem::Reused => return self.admin_refuse(op, E_ADMIN_REUSED),
            }
        }
        // 6. TOTP-szint, 7. kvóta (az importnál a művelet maga, a futás állapotával egy zár alatt)
        let r = if matches!(req, Request::AdminStaffImport { .. }) {
            self.op_admin_staff_import(sess, &ctx, req)
        } else {
            let checked = self.admin_level(sess, &ctx, &req).and_then(|_| self.admin_quota(&ctx.staff_id));
            match checked {
                Err(code) => reply(Response::err(code)),
                Ok(()) => self.admin_dispatch(&ctx, req, &body),
            }
        };
        if let Some((id, _)) = &idem {
            self.idem_end(&ctx.staff_id, id, &r);
        }
        let outcome = match &r {
            Ok((resp, _)) if resp.ok => Outcome::Ok,
            Ok((resp, _)) if matches!(resp.error.as_deref(), Some(E_QUOTA) | Some(E_ADMIN_RATE)) => Outcome::RateLimited,
            _ => Outcome::Denied,
        };
        self.admin_count(op, outcome);
        r
    }

    fn admin_dispatch(&self, ctx: &AdminCtx, req: Request, body: &[u8]) -> Result<Reply> {
        match req {
            Request::AdminStaffList {} => self.op_admin_staff_list(),
            Request::AdminDevices {} => self.op_admin_devices(),
            Request::AdminPolicyGet {} => self.op_admin_policy_get(),
            Request::AdminRetentionPreview { retention_days } => self.op_admin_retention_preview(retention_days),
            Request::AdminPublishInputs {} => {
                let inputs = org::publish_inputs(&self.dir)?;
                json_reply_max(&inputs, MAX_ADMIN_INPUTS_BODY)
            }
            Request::AdminStaffAdd { name, hours, .. } => self.op_admin_staff_add(&name, hours),
            Request::AdminStaffCode { staff_id, hours, .. } => self.op_admin_staff_code(&staff_id, hours),
            Request::AdminApprove { mailbox_id, fingerprint, .. } => {
                done(org::remote_approve(&self.dir, &mailbox_id, &fingerprint)?)
            }
            Request::AdminStaffSetDisabled { staff_id, disabled, .. } => {
                let change = staff::RemoteChange::SetDisabled(disabled);
                if disabled {
                    self.destructive(&ctx.staff_id, || staff::remote_change(&self.dir, &ctx.staff_id, &staff_id, change))
                } else {
                    done(staff::remote_change(&self.dir, &ctx.staff_id, &staff_id, change)?)
                }
            }
            Request::AdminStaffRemove { staff_id, .. } => self.destructive(&ctx.staff_id, || {
                staff::remote_change(&self.dir, &ctx.staff_id, &staff_id, staff::RemoteChange::Remove)
            }),
            Request::AdminStaffSetRole { staff_id, role, .. } => {
                let admin = match role.as_str() {
                    ROLE_ADMIN => true,
                    crate::org::ROLE_MEMBER => false,
                    _ => return reply(Response::err(E_BAD_REQUEST)),
                };
                done(staff::remote_change(&self.dir, &ctx.staff_id, &staff_id, staff::RemoteChange::SetRole(admin))?)
            }
            Request::Admin2faReset { staff_id, .. } => {
                let r = staff::remote_change(&self.dir, &ctx.staff_id, &staff_id, staff::RemoteChange::TwoFaReset)?;
                if r.is_ok() {
                    self.drop_tickets_of(&staff_id);
                }
                done(r)
            }
            Request::AdminPublishDirectory { .. } => self.op_admin_publish(body, org::RemoteDocKind::Directory),
            Request::AdminPublishPolicy { delete_expired, .. } => {
                self.op_admin_publish(body, org::RemoteDocKind::Policy { delete_expired })
            }
            Request::AdminPublishGroups { .. } => self.op_admin_publish(body, org::RemoteDocKind::Groups),
            _ => reply(Response::err(E_BAD_REQUEST)),
        }
    }

    /// Letiltás / törlés a sebességkorláttal: adminonként 5 / óra, összesen 10 / 24 óra. A korlát a
    /// művelet idejére zárva marad (párhuzamos kérések sem léphetik túl); csak a sikeres számít.
    fn destructive(
        &self,
        staff_id: &str,
        f: impl FnOnce() -> Result<std::result::Result<(), &'static str>>,
    ) -> Result<Reply> {
        let now = now_unix();
        let mut log = self.admin.destructive.lock().unwrap_or_else(|e| e.into_inner());
        log.total.retain(|t| now.saturating_sub(*t) < DESTRUCTIVE_TOTAL_WINDOW_SECS);
        log.per_admin.retain(|_, v| {
            v.retain(|t| now.saturating_sub(*t) < DESTRUCTIVE_PER_ADMIN_WINDOW_SECS);
            !v.is_empty()
        });
        let mine = log.per_admin.get(staff_id).map(|v| v.len()).unwrap_or(0);
        if mine >= DESTRUCTIVE_PER_ADMIN || log.total.len() >= DESTRUCTIVE_TOTAL {
            return reply(Response::err(E_ADMIN_RATE));
        }
        let r = f()?;
        if r.is_ok() {
            log.total.push(now);
            log.per_admin.entry(staff_id.to_string()).or_default().push(now);
        }
        done(r)
    }

    fn op_admin_staff_add(&self, name: &str, hours: u32) -> Result<Reply> {
        let Ok(name) = staff::clean_name(name) else { return reply(Response::err(E_BAD_REQUEST)) };
        if !(CODE_HOURS.0..=CODE_HOURS.1).contains(&hours) {
            return reply(Response::err(E_BAD_REQUEST));
        }
        let ttl = hours as u64 * 3600;
        let _l = staff::DirLock::acquire(&self.dir)?;
        match staff::add_staff_locked(&self.dir, &name, ttl)? {
            Ok((staff_id, code)) => json_reply(&AdminCodeBody { staff_id, name, code, expires_unix: staff::code_expires(ttl) }),
            Err(staff::AddRefused::Full) => reply(Response::err(E_QUOTA)),
            Err(staff::AddRefused::Exists) => reply(Response::err(E_ADMIN_EXISTS)),
        }
    }

    fn op_admin_staff_code(&self, staff_id: &str, hours: u32) -> Result<Reply> {
        if !(CODE_HOURS.0..=CODE_HOURS.1).contains(&hours) {
            return reply(Response::err(E_BAD_REQUEST));
        }
        match staff::remote_issue_code(&self.dir, staff_id, hours as u64 * 3600)? {
            Ok((name, code, expires_unix)) => {
                json_reply(&AdminCodeBody { staff_id: staff_id.to_string(), name, code, expires_unix })
            }
            Err(e) => reply(Response::err(e)),
        }
    }

    fn op_admin_publish(&self, body: &[u8], kind: org::RemoteDocKind) -> Result<Reply> {
        let Ok(docs) = serde_json::from_slice::<AdminSignedDocs>(body) else {
            return reply(Response::err(E_BAD_REQUEST));
        };
        match org::accept_remote(&self.dir, &docs, kind)? {
            Ok(published) => json_reply(&published),
            Err(e) => reply(Response::err(e)),
        }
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
