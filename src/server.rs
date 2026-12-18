//! 2. fázis: a postaláda-szerver.
//!
//! Felhasználói fiókok nélküli, kis szolgáltatás: a postaládát egy Ed25519
//! kulcs (MAK) azonosítja, a feltöltési jogot névjegyenkénti, visszavonható
//! token adja. A szerver csak átlátszatlan, titkosított bájtokat tárol: nincs
//! fájlnév, feladó, címzett, tartalom, és alapból nincs IP-napló.
//!
//! Védelmi elvek:
//! * minden azonosító (postaláda, fájl) pontosan 32 hex karakter, így útvonal-
//!   bejárás nem lehetséges;
//! * a tokeneknek csak a hash-ét tároljuk;
//! * a tulajdonosi belépés a TLS-kapcsolathoz kötött (exporter), ezért nem
//!   továbbítható;
//! * minden kérés és minden tároló szigorúan korlátozott (méret, darabszám,
//!   kvóta, napi limit, egyidejű kapcsolatok, lejárat);
//! * a hibaválaszok általánosak, nem árulnak el belső állapotot.

use super::*;
use crate::proto::*;

use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use rustls::{ServerConnection, StreamOwned};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DAY_SECS: u64 = 24 * 3600;

// Dolgozói nyilvántartás (vállalati mód, 1. fázis).
#[path = "server_staff.rs"]
pub mod staff;

// Cégkulcs és cégkönyvtár (vállalati mód, 2. fázis).
#[path = "server_org.rs"]
pub mod org;

// TOTP a szerver felé (vállalati mód, 3a).
#[path = "server_twofa.rs"]
pub mod twofa;
/// 3d: távoli admin (`Admin*` műveletek, közös kapu, távoli mód kapcsolója).
#[path = "server_admin.rs"]
pub mod admin;
/// Vezetett első beállítás (`twobsecret-server setup`); csak meglévő függvényeket hív.
#[path = "server_setup.rs"]
pub mod setup;

// ───────────────────────── Beállítások ─────────────────────────

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct ServerSettings {
    /// Ezen a címen hallgat (pl. 0.0.0.0:7443).
    pub listen: String,
    /// Ezen a címen érik el a kliensek (ez kerül a szerver-kódba).
    pub public_addr: String,
    pub cert_path: String,
    pub key_path: String,
    /// További (pl. következő) kulcs-pinek, hogy a kulcscsere ne szakítson meg.
    #[serde(default)]
    pub extra_pins: Vec<String>,
    pub max_mailboxes: u32,
    pub max_mailbox_bytes: u64,
    pub max_file_bytes: u64,
    pub retention_secs: u64,
    pub pending_retention_secs: u64,
    pub token_files_per_day: u32,
    pub token_bytes_per_day: u64,
    pub max_tokens_per_mailbox: usize,
    pub max_pending_per_token: usize,
    pub max_connections: usize,
    /// Egy IP-címről egyszerre nyitható kapcsolatok legnagyobb száma.
    #[serde(default = "default_conn_per_ip")]
    pub max_connections_per_ip: usize,
    /// Egy postaládában tárolható fájlok (lezártak és függők) legnagyobb száma. A
    /// `List` válasz egy keretben fér el (16 KiB), ezért ennél többet nem engedünk.
    #[serde(default = "default_max_files")]
    pub max_files_per_mailbox: usize,
    /// Egy postaládában tárolható prekey-ek legnagyobb száma.
    #[serde(default = "default_max_prekeys")]
    pub max_prekeys: usize,
    /// Egy feltöltő-token naponta legfeljebb ennyi prekey-t kérhet ki.
    #[serde(default = "default_token_prekeys")]
    pub token_prekeys_per_day: u32,
    #[serde(default = "default_prekey_retention")]
    pub prekey_retention_secs: u64,
    #[serde(default)]
    pub verbose: bool,
}

fn default_conn_per_ip() -> usize {
    16
}
fn default_max_files() -> usize {
    120
}
fn default_max_prekeys() -> usize {
    200
}
fn default_token_prekeys() -> u32 {
    50
}
fn default_prekey_retention() -> u64 {
    30 * DAY_SECS
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:7443".into(),
            public_addr: "localhost:7443".into(),
            cert_path: "server.crt.pem".into(),
            key_path: "server.key.pem".into(),
            extra_pins: Vec::new(),
            max_mailboxes: 64,
            max_mailbox_bytes: 4 << 30,
            max_file_bytes: 2 << 30,
            retention_secs: 7 * DAY_SECS,
            pending_retention_secs: DAY_SECS,
            token_files_per_day: 50,
            token_bytes_per_day: 1 << 30,
            max_tokens_per_mailbox: 64,
            max_pending_per_token: 8,
            max_connections: 64,
            max_connections_per_ip: default_conn_per_ip(),
            max_files_per_mailbox: default_max_files(),
            max_prekeys: default_max_prekeys(),
            token_prekeys_per_day: default_token_prekeys(),
            prekey_retention_secs: default_prekey_retention(),
            verbose: false,
        }
    }
}

impl ServerSettings {
    fn validate(&self) -> Result<()> {
        validate_addr(&self.public_addr)?;
        if self.max_file_bytes == 0 || self.max_file_bytes > MAX_PARTS * PART_SIZE {
            return Err(anyhow!("max_file_bytes is out of range"));
        }
        if self.max_connections == 0 || self.max_mailboxes == 0 {
            return Err(anyhow!("limits must be positive"));
        }
        for p in &self.extra_pins {
            validate_pins(std::slice::from_ref(p))?;
        }
        Ok(())
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn settings_path(dir: &Path) -> PathBuf {
    dir.join("config.json")
}

pub fn load_settings(dir: &Path) -> Result<ServerSettings> {
    let data = fs::read(settings_path(dir))
        .with_context(|| format!("No server configuration in {} (run `init` first)", dir.display()))?;
    let s: ServerSettings =
        serde_json::from_slice(&data).map_err(|e| anyhow!("config.json is invalid: {e}"))?;
    s.validate()?;
    Ok(s)
}

fn resolve(dir: &Path, p: &str) -> PathBuf {
    let path = Path::new(p);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        dir.join(path)
    }
}

// ───────────────────────── Lemezen tárolt adatok ─────────────────────────

#[derive(Serialize, Deserialize, Clone)]
struct TokenRec {
    hash_hex: String,
    created_unix: u64,
    day_start_unix: u64,
    files_today: u32,
    bytes_today: u64,
    #[serde(default)]
    prekeys_today: u32,
}

#[derive(Serialize, Deserialize)]
struct MailboxMeta {
    mak_pub_b64: String,
    created_unix: u64,
    tokens: Vec<TokenRec>,
    /// Tagsági feltöltők napi számlálói (vállalati mód): a `hash_hex` a feladó postaládájából
    /// képzett hash, nem token.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    members: Vec<TokenRec>,
}

/// Melyik számlálóhoz tartozik egy feltöltő: kiadott token vagy tagság.
#[derive(Clone, Copy)]
enum Slot {
    Token(usize),
    Member(usize),
}

fn slot_rec(mb: &mut MailboxMeta, slot: Slot) -> &mut TokenRec {
    match slot {
        Slot::Token(i) => &mut mb.tokens[i],
        Slot::Member(i) => &mut mb.members[i],
    }
}

/// A tagsági feltöltő azonosítója (a feladó postaládájából; a fájlok `uploader_hash_hex`-e).
fn member_hash_hex(sender_mid: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"2BSP member uploader v1\0");
    h.update(sender_mid.as_bytes());
    hex_encode(&h.finalize())
}

#[derive(Serialize, Deserialize)]
struct FileMeta {
    total_len: u64,
    parts: u64,
    uploader_hash_hex: String,
    created_unix: u64,
    committed: bool,
    committed_unix: u64,
}

#[derive(Serialize, Deserialize, Default)]
struct EnrollFile {
    tokens: Vec<EnrollRec>,
}

#[derive(Serialize, Deserialize, Clone)]
struct EnrollRec {
    hash_hex: String,
    expires_unix: u64,
    /// Ha a kódot egy felvett dolgozóhoz adták ki (vállalati mód), az azonosítója.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    staff_id: Option<String>,
}

fn part_count(total_len: u64) -> u64 {
    (total_len + PART_SIZE - 1) / PART_SIZE
}

fn expected_part_len(total_len: u64, parts: u64, index: u64) -> u64 {
    if index + 1 < parts {
        PART_SIZE
    } else {
        total_len - PART_SIZE * (parts - 1)
    }
}

fn part_name(index: u64) -> String {
    format!("part-{index:05}")
}

// ───────────────────────── Szerverállapot ─────────────────────────

pub struct ServerState {
    dir: PathBuf,
    settings: ServerSettings,
    /// Az összes metaadat-módosítás egyetlen zár alatt (kicsi, ritka műveletek).
    lock: Mutex<()>,
    throttle: Mutex<HashMap<IpAddr, (u32, Instant)>>,
    active: AtomicUsize,
    /// Egyidejű kapcsolatok IP-nként.
    per_ip: Mutex<HashMap<IpAddr, usize>>,
    /// Csak tesztekhez: a `Ping` képességek nélkül felel, mint egy régebbi szerver.
    legacy_ping: AtomicBool,
    /// TOTP-munkamenet-jegyek (csak memóriában): jegy-hash → jegy.
    tickets: Mutex<HashMap<[u8; 32], twofa::Ticket>>,
    /// A TOTP-titkok kulcsa (a szerver TLS-kulcsából); `None`, ha nem olvasható.
    totp_key: Option<crate::totp::RecordKey>,
    /// 3c: az aláírt házirend (fájlváltozáskor újraolvasva és ellenőrizve).
    policy: org::PolicyCache,
    /// 3d: a távoli admin kapu állapota (tanúsítvány-gyorsítótár, kvóta, sebességkorlát, számláló).
    admin: admin::AdminState,
}

struct Session {
    peer: IpAddr,
    authed: Option<String>,
    /// Ezen a kapcsolaton megvan-e a TOTP-munkamenet (kód vagy érvényes jegy).
    step_up: bool,
    /// 3d: kinek a TOTP-titkával (és melyik generációjával) jött létre a munkamenet; a távoli admin
    /// kapu ezt veti össze a mostani rekorddal (közben visszaállított 2FA = nincs munkamenet).
    step_up_staff: Option<(String, String)>,
    /// 3d-2: eddig számít „frissnek” a TOTP-kód (megadás + 5 perc), az S szintű admin műveletekhez.
    /// Jeggyel átvitt munkamenetnél az eredeti kód ideje számít.
    fresh_until: u64,
    challenge: Option<(String, [u8; 32])>,
    exporter: [u8; 32],
}

impl ServerState {
    /// Tesztekhez: az IP-nkénti hibaszámláló nullázása (sok szándékos hibát tartalmazó teszt).
    #[cfg(test)]
    pub(crate) fn clear_throttle(&self) {
        self.throttle.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// Tesztekhez: régebbi (képességeket nem jelentő) szerver utánzása.
    #[cfg(test)]
    pub(crate) fn emulate_legacy_ping(&self, on: bool) {
        self.legacy_ping.store(on, Ordering::Relaxed);
    }

    /// A bejelentett képességek (tesztben egyesek elrejthetők, mint egy régebbi szervernél).
    fn caps(&self) -> Vec<String> {
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut caps: Vec<String> = SERVER_CAPS.iter().map(|c| c.to_string()).collect();
        #[cfg(test)]
        {
            let hidden = self.admin.hidden_caps.lock().unwrap_or_else(|e| e.into_inner());
            caps.retain(|c| !hidden.contains(c));
        }
        caps
    }

    /// Tesztekhez: egy régebbi szerver utánzása, amely ezeket a képességeket még nem ismeri.
    #[cfg(test)]
    pub(crate) fn emulate_without_caps(&self, caps: &[&str]) {
        *self.admin.hidden_caps.lock().unwrap_or_else(|e| e.into_inner()) = caps.iter().map(|c| c.to_string()).collect();
    }

    fn mailbox_dir(&self, mid: &str) -> PathBuf {
        self.dir.join("mailboxes").join(mid)
    }

    fn file_dir(&self, mid: &str, fid: &str) -> PathBuf {
        self.mailbox_dir(mid).join("files").join(fid)
    }

    fn load_mailbox(&self, mid: &str) -> Option<MailboxMeta> {
        if !is_hex_id(mid) {
            return None;
        }
        // Letiltott dolgozó postaládája: úgy viselkedik, mintha nem létezne.
        if staff::mailbox_is_disabled(&self.dir, mid) {
            return None;
        }
        serde_json::from_slice(&fs::read(self.mailbox_dir(mid).join("mailbox.json")).ok()?).ok()
    }

    fn save_mailbox(&self, mid: &str, meta: &MailboxMeta) -> Result<()> {
        write_file_atomic(
            &self.mailbox_dir(mid).join("mailbox.json"),
            &serde_json::to_vec_pretty(meta)?,
        )
    }

    fn load_file_meta(&self, mid: &str, fid: &str) -> Option<FileMeta> {
        if !is_hex_id(mid) || !is_hex_id(fid) {
            return None;
        }
        serde_json::from_slice(&fs::read(self.file_dir(mid, fid).join("meta.json")).ok()?).ok()
    }

    fn save_file_meta(&self, mid: &str, fid: &str, meta: &FileMeta) -> Result<()> {
        write_file_atomic(
            &self.file_dir(mid, fid).join("meta.json"),
            &serde_json::to_vec(meta)?,
        )
    }

    /// A postaláda összes fájlazonosítója.
    fn file_ids(&self, mid: &str) -> Vec<String> {
        let mut ids = Vec::new();
        if let Ok(rd) = fs::read_dir(self.mailbox_dir(mid).join("files")) {
            for e in rd.flatten() {
                if let Some(name) = e.file_name().to_str() {
                    if is_hex_id(name) {
                        ids.push(name.to_string());
                    }
                }
            }
        }
        ids
    }

    fn used_bytes(&self, mid: &str) -> u64 {
        self.file_ids(mid)
            .iter()
            .filter_map(|f| self.load_file_meta(mid, f))
            .map(|m| m.total_len)
            .sum()
    }

    fn log(&self, msg: &str) {
        if self.settings.verbose {
            eprintln!("[2bsecret-server] {msg}");
        }
    }

    // ── 3c: a házirend szerveroldali része ──

    /// Az érvényes házirend (`None`: nincs; ilyenkor a `config.json` és a beépített értékek).
    /// A házirend változását (és hibáját) mindig naplózza: ez az adminnak szól, nem személyes adat.
    fn policy(&self) -> Option<crate::org::policy::PolicySettings> {
        let (p, msg) = self.policy.effective(&self.dir);
        if let Some(m) = msg {
            eprintln!("[2bsecret-server] {m}");
        }
        p
    }

    /// Tokenes (vendég) feltöltés engedélyezett-e (`allow_guests`).
    pub(crate) fn guests_allowed(&self) -> bool {
        self.policy().map(|p| p.allow_guests).unwrap_or(true)
    }

    /// Egy fájl legnagyobb mérete: a `config.json` és a házirend közül a kisebb.
    pub(crate) fn max_file_bytes(&self) -> u64 {
        let cfg = self.settings.max_file_bytes;
        self.policy().map(|p| cfg.min(p.max_file_mb.saturating_mul(1024 * 1024))).unwrap_or(cfg)
    }

    /// A kézbesített fájlok megőrzési ideje: a `config.json` és a házirend közül a kisebb.
    pub(crate) fn retention_secs(&self) -> u64 {
        let cfg = self.settings.retention_secs;
        self.policy().map(|p| cfg.min(p.retention_days as u64 * DAY_SECS)).unwrap_or(cfg)
    }

    /// A TOTP-munkamenet-jegy élettartama (`totp_every_hours`; alapból 12 óra).
    pub(crate) fn ticket_secs(&self) -> u64 {
        self.policy().map(|p| p.totp_every_hours as u64 * 3600).unwrap_or(crate::totp::SESSION_SECS)
    }

    // ── sebességkorlát a hibás belépésekre (csak memóriában, IP-t nem naplózunk) ──

    /// Egy új kapcsolat foglalása az IP-nek; hamis, ha az IP elérte a korlátot.
    fn acquire_ip(&self, ip: IpAddr) -> bool {
        let mut map = self.per_ip.lock().unwrap_or_else(|e| e.into_inner());
        let n = map.entry(ip).or_insert(0);
        if *n >= self.settings.max_connections_per_ip {
            return false;
        }
        *n += 1;
        true
    }

    fn release_ip(&self, ip: IpAddr) {
        let mut map = self.per_ip.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = map.get_mut(&ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&ip);
            }
        }
    }

    /// Csak tesztekhez: a hibás belépések számlálójának törlése (a fuzz-forgalom
    /// szándékosan hibás kéréseket küld, amik a loopback címet átmenetileg tiltanák).
    #[cfg(test)]
    pub fn reset_throttle(&self) {
        self.throttle.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    fn blocked(&self, ip: IpAddr) -> bool {
        let mut map = self.throttle.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(&ip) {
            Some((count, since)) if since.elapsed() < Duration::from_secs(600) => *count >= 8,
            Some(_) => {
                map.remove(&ip);
                false
            }
            None => false,
        }
    }

    fn fail(&self, ip: IpAddr) {
        let mut map = self.throttle.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 10_000 {
            map.clear();
        }
        let entry = map.entry(ip).or_insert((0, Instant::now()));
        if entry.1.elapsed() >= Duration::from_secs(600) {
            *entry = (0, Instant::now());
        }
        entry.0 += 1;
    }

    // ── karbantartás ──

    /// Lejárt fájlok, félbehagyott feltöltések és beléptető tokenek törlése.
    pub fn sweep(&self) {
        let retention = self.retention_secs();
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        if let Ok(rd) = fs::read_dir(self.dir.join("mailboxes")) {
            for mb in rd.flatten() {
                let Some(mid) = mb.file_name().to_str().map(str::to_string) else { continue };
                if !is_hex_id(&mid) {
                    continue;
                }
                for fid in self.file_ids(&mid) {
                    let expired = match self.load_file_meta(&mid, &fid) {
                        Some(m) => {
                            let age = now.saturating_sub(if m.committed {
                                m.committed_unix
                            } else {
                                m.created_unix
                            });
                            age > if m.committed {
                                retention
                            } else {
                                self.settings.pending_retention_secs
                            }
                        }
                        // Sérült vagy félkész bejegyzés: töröljük.
                        None => true,
                    };
                    if expired {
                        let _ = fs::remove_dir_all(self.file_dir(&mid, &fid));
                    }
                }
            }
        }
        // Lejárt prekey-k.
        if let Ok(rd) = fs::read_dir(self.dir.join("mailboxes")) {
            for mb in rd.flatten() {
                let Some(mid) = mb.file_name().to_str().map(str::to_string) else { continue };
                if !is_hex_id(&mid) {
                    continue;
                }
                for (_, path, mtime) in self.prekey_files(&mid) {
                    let age = SystemTime::now()
                        .duration_since(mtime)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    if age > self.settings.prekey_retention_secs {
                        let _ = fs::remove_file(path);
                    }
                }
            }
        }
        let path = self.dir.join("enroll.json");
        let _dl = staff::DirLock::acquire(&self.dir).ok();
        if _dl.is_none() {
            return;
        }
        if let Ok(data) = fs::read(&path) {
            if let Ok(mut ef) = serde_json::from_slice::<EnrollFile>(&data) {
                let before = ef.tokens.len();
                ef.tokens.retain(|t| t.expires_unix > now);
                if ef.tokens.len() != before {
                    let _ = write_file_atomic(&path, &serde_json::to_vec_pretty(&ef).unwrap_or_default());
                }
            }
        }
    }
}

// ───────────────────────── Kérések kezelése ─────────────────────────

type Reply = (Response, Vec<u8>);

/// Vendég-művelet (3c, `allow_guests`): tokennel (nem tagsági üres tokennel) végzett feltöltés vagy
/// előkulcs-kérés, és új vendégtoken kiadása.
fn is_guest_op(req: &Request) -> bool {
    match req {
        Request::FetchPrekey { token_b64, .. }
        | Request::UploadBegin { token_b64, .. }
        | Request::UploadPart { token_b64, .. }
        | Request::UploadStatus { token_b64, .. }
        | Request::UploadCommit { token_b64, .. } => token_b64 != MEMBER_TOKEN,
        Request::AddToken { .. } => true,
        _ => false,
    }
}

fn reply(r: Response) -> Result<Reply> {
    Ok((r, Vec::new()))
}

impl ServerState {
    fn handle(
        &self,
        sess: &mut Session,
        req: Request,
        body_len: u64,
        input: &mut dyn Read,
    ) -> Result<Reply> {
        // Csak a UploadPart hordoz testet; minden más kérésnél protokollhiba.
        if !matches!(
            req,
            Request::UploadPart { .. }
                | Request::PutPrekeys {}
                | Request::SubmitIdentity {}
                | Request::AdminPublishDirectory { .. }
                | Request::AdminPublishPolicy { .. }
                | Request::AdminPublishGroups { .. }
        ) && body_len != 0
        {
            return Err(anyhow!("unexpected body"));
        }
        // 3a: ha a TOTP kötelező, a dolgozói adatműveletekhez TOTP-munkamenet kell.
        if twofa::needs_step_up(&req) && self.step_up_missing(sess) {
            return reply(Response::err(E_TOTP_REQUIRED));
        }
        // 3c: `allow_guests = false` mellett tokenes (vendég) feltöltés és új vendégtoken nincs.
        // A tagsági feltöltést (üres token) nem érinti. Nem számít hibás próbának.
        if is_guest_op(&req) && !self.guests_allowed() {
            return reply(Response::err(E_POLICY));
        }
        match req {
            Request::Ping {} => {
                if self.legacy_ping.load(Ordering::Relaxed) {
                    return reply(Response::ok());
                }
                reply(Response { caps: Some(self.caps()), ..Response::ok() })
            }
            Request::Enroll { token_b64, mak_pub_b64 } => self.op_enroll(sess, &token_b64, &mak_pub_b64),
            Request::AuthBegin { mailbox_id } => self.op_auth_begin(sess, &mailbox_id),
            Request::AuthFinish { sig_b64 } => self.op_auth_finish(sess, &sig_b64),
            Request::List {} => {
                let mid = require_owner(sess)?;
                self.op_list(&mid)
            }
            Request::Download { fid, part } => {
                let mid = require_owner(sess)?;
                self.op_download(&mid, &fid, part)
            }
            Request::Delete { fid } => {
                let mid = require_owner(sess)?;
                self.op_delete(&mid, &fid)
            }
            Request::AddToken { token_hash_b64 } => {
                let mid = require_owner(sess)?;
                self.op_add_token(&mid, &token_hash_b64)
            }
            Request::RevokeToken { token_hash_b64 } => {
                let mid = require_owner(sess)?;
                self.op_revoke_token(&mid, &token_hash_b64)
            }
            Request::ListTokens {} => {
                let mid = require_owner(sess)?;
                self.op_list_tokens(&mid)
            }
            Request::PrekeyCount {} => {
                let mid = require_owner(sess)?;
                self.op_prekey_count(&mid)
            }
            Request::PutPrekeys {} => {
                let mid = require_owner(sess)?;
                self.op_put_prekeys(&mid, body_len, input)
            }
            Request::ClearPrekeys {} => {
                let mid = require_owner(sess)?;
                self.op_clear_prekeys(&mid)
            }
            Request::FetchPrekey { mailbox_id, token_b64 } => {
                self.op_fetch_prekey(sess, &mailbox_id, &token_b64)
            }
            Request::UploadBegin { mailbox_id, token_b64, total_len } => {
                self.op_upload_begin(sess, &mailbox_id, &token_b64, total_len)
            }
            Request::UploadPart { mailbox_id, token_b64, fid, index } => {
                self.op_upload_part(sess, &mailbox_id, &token_b64, &fid, index, body_len, input)
            }
            Request::UploadStatus { mailbox_id, token_b64, fid } => {
                self.op_upload_status(sess, &mailbox_id, &token_b64, &fid)
            }
            Request::UploadCommit { mailbox_id, token_b64, fid } => {
                self.op_upload_commit(sess, &mailbox_id, &token_b64, &fid)
            }
            Request::SubmitIdentity {} => {
                let mid = require_owner(sess)?;
                self.op_submit_identity(&mid, body_len, input)
            }
            Request::DirSnapshot { since } => {
                let mid = require_owner(sess)?;
                self.op_dir_snapshot(&mid, since)
            }
            Request::DirGet { staff_id } => {
                let mid = require_owner(sess)?;
                self.op_dir_get(&mid, &staff_id)
            }
            Request::OrgInfo {} => {
                let mid = require_owner(sess)?;
                self.op_org_info(&mid)
            }
            Request::TotpStatus {} => self.op_totp_status(sess),
            Request::TotpEnrollBegin {} => self.op_totp_enroll_begin(sess),
            Request::TotpEnrollFinish { code } => self.op_totp_check(sess, &code, true),
            Request::TotpVerify { code } => self.op_totp_check(sess, &code, false),
            Request::AuthTicket { ticket_b64 } => self.op_auth_ticket(sess, &ticket_b64),
            Request::PolicyGet { since } => {
                let mid = require_owner(sess)?;
                self.op_policy_get(&mid, since)
            }
            Request::GroupsGet { since } => {
                let mid = require_owner(sess)?;
                self.op_groups_get(&mid, since)
            }
            Request::FetchPrekeys { mailbox_ids } => self.op_fetch_prekeys(sess, &mailbox_ids),
            Request::AdminStaffList {}
            | Request::AdminDevices {}
            | Request::AdminPolicyGet {}
            | Request::AdminRetentionPreview { .. }
            | Request::AdminPublishInputs {}
            | Request::AdminStaffAdd { .. }
            | Request::AdminStaffCode { .. }
            | Request::AdminApprove { .. }
            | Request::AdminStaffSetDisabled { .. }
            | Request::AdminStaffRemove { .. }
            | Request::AdminStaffSetRole { .. }
            | Request::Admin2faReset { .. }
            | Request::AdminPublishDirectory { .. }
            | Request::AdminPublishPolicy { .. }
            | Request::AdminPublishGroups { .. }
            | Request::AdminStaffImport { .. } => self.op_admin(sess, req, body_len, input),
        }
    }

    /// 3e-2: az aláírt csoportlista (mint a házirend: aktív dolgozónak, `since` szerint).
    fn op_groups_get(&self, mid: &str, since: u64) -> Result<Reply> {
        if staff::active_member(&self.dir, mid).is_none() {
            return reply(Response::err(E_UNAUTHORIZED));
        }
        let Some(bytes) = org::groups_bytes(&self.dir)? else {
            return reply(Response::err(E_NOT_FOUND));
        };
        let version = crate::org::groups::peek_groups_version(&bytes);
        let mut r = Response::ok();
        r.groups_version = version;
        match version {
            Some(v) if v <= since => reply(r),
            _ => Ok((r, bytes)),
        }
    }

    /// 3e-2: kötegelt előkulcs-kérés egy kapcsolaton. Csak tagsági: a belépett, aktív dolgozó kér
    /// aktív dolgozók postaládáiból, postaládánként ugyanazzal a kvótával, mint a `FetchPrekey`. A nem
    /// aktív postaláda `unknown` (a hívó nem lassul miatta: a könyvtár elavult lehet).
    fn op_fetch_prekeys(&self, sess: &Session, ids: &[String]) -> Result<Reply> {
        let Some(sender) = sess.authed.as_deref() else {
            return reply(Response::err(E_UNAUTHORIZED));
        };
        if staff::active_member(&self.dir, sender).is_none() {
            return reply(Response::err(E_UNAUTHORIZED));
        }
        let unique: std::collections::HashSet<&str> = ids.iter().map(String::as_str).collect();
        if ids.is_empty() || ids.len() > MAX_FETCH_PREKEYS || unique.len() != ids.len() || !ids.iter().all(|m| is_hex_id(m)) {
            return reply(Response::err(E_BAD_REQUEST));
        }
        let mut out = FetchPrekeysBody::default();
        for mid in ids {
            let missing = |reason: &str| MissingPrekey { mailbox_id: mid.clone(), reason: reason.to_string() };
            if staff::active_member(&self.dir, mid).is_none() {
                out.missing.push(missing("unknown"));
                continue;
            }
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let Some((mb, idx, _)) = self.uploader(sess, mid, MEMBER_TOKEN) else {
                out.missing.push(missing("unknown"));
                continue;
            };
            match self.take_prekey_locked(mid, mb, idx)? {
                Ok(bytes) => match serde_json::from_slice::<PrekeyPublic>(&bytes) {
                    Ok(prekey) => out.prekeys.push(FetchedPrekey { mailbox_id: mid.clone(), prekey }),
                    Err(_) => out.missing.push(missing("none")),
                },
                Err(code) if code == E_QUOTA => out.missing.push(missing("quota")),
                Err(_) => out.missing.push(missing("none")),
            }
        }
        let body = serde_json::to_vec(&out)?;
        if body.len() as u64 > MAX_FETCH_PREKEYS_BODY {
            return reply(Response::err(E_INTERNAL));
        }
        Ok((Response::ok(), body))
    }

    fn op_policy_get(&self, mid: &str, since: u64) -> Result<Reply> {
        // A házirend a cég aktív dolgozóinak szól, mint a könyvtár.
        if staff::active_member(&self.dir, mid).is_none() {
            return reply(Response::err(E_UNAUTHORIZED));
        }
        let Some(bytes) = org::policy_bytes(&self.dir)? else {
            return reply(Response::err(E_NOT_FOUND));
        };
        let version = crate::org::policy::peek_policy_version(&bytes);
        let mut r = Response::ok();
        r.policy_version = version;
        match version {
            Some(v) if v <= since => reply(r),
            _ => Ok((r, bytes)),
        }
    }

    // ── vállalati mód ──

    fn op_submit_identity(&self, mid: &str, body_len: u64, input: &mut dyn Read) -> Result<Reply> {
        let mut input = input;
        let body = read_body(&mut input, body_len, crate::org::MAX_CLAIM_BYTES)?;
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.load_mailbox(mid).is_none() {
            return reply(Response::err(E_NOT_FOUND));
        }
        match org::store_claim(&self.dir, mid, &body)? {
            None => reply(Response::ok()),
            Some(code) => reply(Response::err(code)),
        }
    }

    fn op_dir_snapshot(&self, mid: &str, since: u64) -> Result<Reply> {
        // A könyvtár (nevek) csak a cég aktív dolgozóinak szól.
        if staff::active_member(&self.dir, mid).is_none() {
            return reply(Response::err(E_UNAUTHORIZED));
        }
        let Some(bytes) = org::directory_bytes(&self.dir)? else {
            return reply(Response::err(E_NOT_FOUND));
        };
        let version = org::snapshot_version(&bytes);
        let mut r = Response::ok();
        r.dir_version = version;
        match version {
            Some(v) if v <= since => reply(r),
            _ => Ok((r, bytes)),
        }
    }

    fn op_dir_get(&self, mid: &str, staff_id: &str) -> Result<Reply> {
        if staff::active_member(&self.dir, mid).is_none() {
            return reply(Response::err(E_UNAUTHORIZED));
        }
        if !is_hex_id(staff_id) {
            return reply(Response::err(E_BAD_REQUEST));
        }
        let certs = org::staff_certs(&self.dir, staff_id)?;
        if certs.is_empty() {
            return reply(Response::err(E_NOT_FOUND));
        }
        Ok((Response::ok(), serde_json::to_vec(&certs)?))
    }

    fn op_org_info(&self, mid: &str) -> Result<Reply> {
        if staff::active_member(&self.dir, mid).is_none() {
            return reply(Response::err(E_UNAUTHORIZED));
        }
        match org::org_public(&self.dir)? {
            Some(p) => Ok((Response::ok(), serde_json::to_vec(&p)?)),
            None => reply(Response::err(E_NOT_FOUND)),
        }
    }

    fn op_enroll(&self, sess: &Session, token_b64: &str, mak_pub_b64: &str) -> Result<Reply> {
        let token = match decode_token_b64url(token_b64) {
            Ok(t) => t,
            Err(_) => {
                self.fail(sess.peer);
                return reply(Response::err(E_UNAUTHORIZED));
            }
        };
        let mak: Option<[u8; 32]> = B64.decode(mak_pub_b64).ok().and_then(|v| v.as_slice().try_into().ok());
        let Some(mak) = mak.filter(|m| EdVerifyingKey::from_bytes(m).is_ok()) else {
            return reply(Response::err(E_BAD_REQUEST));
        };
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _dl = staff::DirLock::acquire(&self.dir)?;
        let path = self.dir.join("enroll.json");
        let mut ef: EnrollFile = fs::read(&path)
            .ok()
            .and_then(|d| serde_json::from_slice(&d).ok())
            .unwrap_or_default();
        let now = now_unix();
        let hash_hex = hex_encode(&token_hash(&token));
        let Some(pos) = ef
            .tokens
            .iter()
            .position(|t| t.hash_hex == hash_hex && t.expires_unix > now)
        else {
            drop(_g);
            self.fail(sess.peer);
            return reply(Response::err(E_UNAUTHORIZED));
        };
        let count = fs::read_dir(self.dir.join("mailboxes"))
            .map(|rd| rd.flatten().count())
            .unwrap_or(0);
        if count >= self.settings.max_mailboxes as usize {
            return reply(Response::err(E_QUOTA));
        }
        // Dolgozóhoz kötött kód: a dolgozónak léteznie kell, nem lehet letiltva, és az
        // eszközkorlátja sem telhetett be.
        let staff_id = ef.tokens[pos].staff_id.clone();
        if let Some(sid) = &staff_id {
            if !staff::may_enroll(&self.dir, sid) {
                return reply(Response::err(E_UNAUTHORIZED));
            }
        }
        // Egyszer használatos: előbb töröljük a tokent, aztán hozzuk létre a postaládát.
        ef.tokens.remove(pos);
        write_file_atomic(&path, &serde_json::to_vec_pretty(&ef)?)?;
        let mid = random_hex_id();
        fs::create_dir_all(self.mailbox_dir(&mid).join("files"))?;
        self.save_mailbox(
            &mid,
            &MailboxMeta {
                mak_pub_b64: B64.encode(mak),
                created_unix: now,
                tokens: Vec::new(),
                members: Vec::new(),
            },
        )?;
        if let Some(sid) = &staff_id {
            staff::link_mailbox(&self.dir, sid, &mid)?;
        }
        let mut r = Response::ok();
        r.mailbox_id = Some(mid);
        reply(r)
    }

    fn op_auth_begin(&self, sess: &mut Session, mailbox_id: &str) -> Result<Reply> {
        sess.authed = None;
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut nonce);
        // Létező és nem létező postaládára ugyanúgy választ adunk: a hiba csak a
        // 2. lépésben derül ki.
        sess.challenge = Some((mailbox_id.to_string(), nonce));
        let mut r = Response::ok();
        r.nonce_b64 = Some(B64.encode(nonce));
        reply(r)
    }

    fn op_auth_finish(&self, sess: &mut Session, sig_b64: &str) -> Result<Reply> {
        let Some((mid, nonce)) = sess.challenge.take() else {
            return reply(Response::err(E_BAD_REQUEST));
        };
        let ok = (|| {
            let mb = {
                let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
                self.load_mailbox(&mid)?
            };
            let pk: [u8; 32] = B64.decode(&mb.mak_pub_b64).ok()?.as_slice().try_into().ok()?;
            let vk = EdVerifyingKey::from_bytes(&pk).ok()?;
            let sig = EdSignature::from_slice(&B64.decode(sig_b64).ok()?).ok()?;
            vk.verify_strict(&auth_message(&mid, &nonce, &sess.exporter), &sig).ok()
        })()
        .is_some();
        if ok {
            sess.authed = Some(mid);
            // Új belépés: a TOTP-munkamenet nem öröklődik egy másik postaládáról.
            sess.step_up = false;
            reply(Response::ok())
        } else {
            self.fail(sess.peer);
            reply(Response::err(E_UNAUTHORIZED))
        }
    }

    fn op_list(&self, mid: &str) -> Result<Reply> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut files: Vec<FileInfo> = self
            .file_ids(mid)
            .into_iter()
            .filter_map(|fid| {
                let m = self.load_file_meta(mid, &fid)?;
                m.committed.then_some(FileInfo {
                    fid,
                    size: m.total_len,
                    parts: m.parts,
                    received_unix: m.committed_unix,
                })
            })
            .collect();
        files.sort_by_key(|f| (f.received_unix, f.fid.clone()));
        // Biztonsági tartalék: a válasznak egy keretben (MAX_JSON) el kell férnie, különben
        // a kapcsolat lezárul, és a tulajdonos nem tudna listázni/törölni. A korlátot
        // `max_files_per_mailbox` amúgy is biztosítja; ha egy régi konfiguráció miatt
        // mégis több lenne, a legrégebbieket adjuk vissza (azok törlése után jön a többi).
        let mut size = 256usize;
        let mut keep = 0usize;
        for f in &files {
            size += serde_json::to_vec(f).map(|v| v.len() + 1).unwrap_or(160);
            if size > MAX_JSON {
                break;
            }
            keep += 1;
        }
        files.truncate(keep);
        let mut r = Response::ok();
        r.files = Some(files);
        reply(r)
    }

    fn op_download(&self, mid: &str, fid: &str, part: u64) -> Result<Reply> {
        let meta = {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            self.load_file_meta(mid, fid)
        };
        let Some(meta) = meta.filter(|m| m.committed && part < m.parts) else {
            return reply(Response::err(E_NOT_FOUND));
        };
        let want = expected_part_len(meta.total_len, meta.parts, part);
        let data = fs::read(self.file_dir(mid, fid).join(part_name(part)))?;
        if data.len() as u64 != want {
            return Err(anyhow!("stored part has a wrong size"));
        }
        Ok((Response::ok(), data))
    }

    fn op_delete(&self, mid: &str, fid: &str) -> Result<Reply> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if !is_hex_id(fid) || !self.file_dir(mid, fid).exists() {
            return reply(Response::err(E_NOT_FOUND));
        }
        fs::remove_dir_all(self.file_dir(mid, fid))?;
        reply(Response::ok())
    }

    fn op_add_token(&self, mid: &str, hash_b64: &str) -> Result<Reply> {
        let Some(hash) = decode_hash_b64(hash_b64) else {
            return reply(Response::err(E_BAD_REQUEST));
        };
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mut mb) = self.load_mailbox(mid) else {
            return reply(Response::err(E_NOT_FOUND));
        };
        let hex = hex_encode(&hash);
        if !mb.tokens.iter().any(|t| t.hash_hex == hex) {
            if mb.tokens.len() >= self.settings.max_tokens_per_mailbox {
                return reply(Response::err(E_QUOTA));
            }
            mb.tokens.push(TokenRec {
                hash_hex: hex,
                created_unix: now_unix(),
                day_start_unix: now_unix(),
                files_today: 0,
                bytes_today: 0,
                prekeys_today: 0,
            });
            self.save_mailbox(mid, &mb)?;
        }
        reply(Response::ok())
    }

    fn op_revoke_token(&self, mid: &str, hash_b64: &str) -> Result<Reply> {
        let Some(hash) = decode_hash_b64(hash_b64) else {
            return reply(Response::err(E_BAD_REQUEST));
        };
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mut mb) = self.load_mailbox(mid) else {
            return reply(Response::err(E_NOT_FOUND));
        };
        let hex = hex_encode(&hash);
        let before = mb.tokens.len();
        mb.tokens.retain(|t| t.hash_hex != hex);
        if mb.tokens.len() == before {
            return reply(Response::err(E_NOT_FOUND));
        }
        self.save_mailbox(mid, &mb)?;
        // A visszavont token félbehagyott feltöltései is törlődnek (a már
        // lezártak megmaradnak: azokat a tulajdonos kapta meg).
        for fid in self.file_ids(mid) {
            if let Some(m) = self.load_file_meta(mid, &fid) {
                if !m.committed && m.uploader_hash_hex == hex {
                    let _ = fs::remove_dir_all(self.file_dir(mid, &fid));
                }
            }
        }
        reply(Response::ok())
    }

    fn op_list_tokens(&self, mid: &str) -> Result<Reply> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mb) = self.load_mailbox(mid) else {
            return reply(Response::err(E_NOT_FOUND));
        };
        let now = now_unix();
        let tokens = mb
            .tokens
            .iter()
            .filter_map(|t| {
                let hash = hex_decode(&t.hash_hex)?;
                let fresh = now.saturating_sub(t.day_start_unix) < DAY_SECS;
                Some(TokenInfo {
                    token_hash_b64: B64.encode(hash),
                    files_today: if fresh { t.files_today } else { 0 },
                    bytes_today: if fresh { t.bytes_today } else { 0 },
                })
            })
            .collect();
        let mut r = Response::ok();
        r.tokens = Some(tokens);
        reply(r)
    }

    /// Feltöltő-token ellenőrzése. Hibánál (nincs postaláda, rossz token) ugyanaz a
    /// válasz, és a hibázó IP lassul.
    ///
    /// Üres token (`MEMBER_TOKEN`): tagsági feltöltés. Ekkor a kapcsolatnak tulajdonosként
    /// be kell lépnie, és a feladó és a címzett postaládája is egy aktív (nem letiltott)
    /// dolgozóé kell legyen. A számláló új bejegyzése csak a hívó mentésével kerül lemezre.
    fn uploader(
        &self,
        sess: &Session,
        mid: &str,
        token_b64: &str,
    ) -> Option<(MailboxMeta, Slot, String)> {
        let found = (|| {
            if token_b64 == MEMBER_TOKEN {
                let sender = sess.authed.as_deref()?;
                staff::active_member(&self.dir, sender)?;
                staff::active_member(&self.dir, mid)?;
                let hex = member_hash_hex(sender);
                let mut mb = self.load_mailbox(mid)?;
                let idx = match mb.members.iter().position(|t| t.hash_hex == hex) {
                    Some(i) => i,
                    None => {
                        let now = now_unix();
                        mb.members.push(TokenRec {
                            hash_hex: hex.clone(),
                            created_unix: now,
                            day_start_unix: now,
                            files_today: 0,
                            bytes_today: 0,
                            prekeys_today: 0,
                        });
                        mb.members.len() - 1
                    }
                };
                return Some((mb, Slot::Member(idx), hex));
            }
            let token = decode_token_b64url(token_b64).ok()?;
            let hex = hex_encode(&token_hash(&token));
            let mb = self.load_mailbox(mid)?;
            let idx = mb.tokens.iter().position(|t| t.hash_hex == hex)?;
            Some((mb, Slot::Token(idx), hex))
        })();
        if found.is_none() {
            self.fail(sess.peer);
        }
        found
    }

    fn op_upload_begin(
        &self,
        sess: &Session,
        mid: &str,
        token_b64: &str,
        total_len: u64,
    ) -> Result<Reply> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some((mut mb, idx, hex)) = self.uploader(sess, mid, token_b64) else {
            return reply(Response::err(E_UNAUTHORIZED));
        };
        if total_len == 0 || total_len > self.max_file_bytes() {
            return reply(Response::err(E_TOO_LARGE));
        }
        let now = now_unix();
        let tok = slot_rec(&mut mb, idx);
        if now.saturating_sub(tok.day_start_unix) >= DAY_SECS {
            tok.day_start_unix = now;
            tok.files_today = 0;
            tok.bytes_today = 0;
            tok.prekeys_today = 0;
        }
        if tok.files_today >= self.settings.token_files_per_day
            || tok.bytes_today.saturating_add(total_len) > self.settings.token_bytes_per_day
        {
            return reply(Response::err(E_QUOTA));
        }
        let pending = self
            .file_ids(mid)
            .iter()
            .filter_map(|f| self.load_file_meta(mid, f))
            .filter(|m| !m.committed && m.uploader_hash_hex == hex)
            .count();
        if pending >= self.settings.max_pending_per_token {
            return reply(Response::err(E_BUSY));
        }
        if self.used_bytes(mid).saturating_add(total_len) > self.settings.max_mailbox_bytes
            || self.file_ids(mid).len() >= self.settings.max_files_per_mailbox
        {
            return reply(Response::err(E_QUOTA));
        }
        tok.files_today += 1;
        tok.bytes_today += total_len;
        let fid = random_hex_id();
        fs::create_dir_all(self.file_dir(mid, &fid))?;
        self.save_file_meta(
            mid,
            &fid,
            &FileMeta {
                total_len,
                parts: part_count(total_len),
                uploader_hash_hex: hex,
                created_unix: now,
                committed: false,
                committed_unix: 0,
            },
        )?;
        self.save_mailbox(mid, &mb)?;
        let mut r = Response::ok();
        r.fid = Some(fid);
        reply(r)
    }

    // ── prekey-k (3. fázis) ──

    fn prekey_dir(&self, mid: &str) -> PathBuf {
        self.mailbox_dir(mid).join("prekeys")
    }

    /// A postaláda prekey-fájljai, a legrégebbitől kezdve.
    fn prekey_files(&self, mid: &str) -> Vec<(String, PathBuf, SystemTime)> {
        let mut v = Vec::new();
        if let Ok(rd) = fs::read_dir(self.prekey_dir(mid)) {
            for e in rd.flatten() {
                let Some(name) = e.file_name().to_str().map(str::to_string) else { continue };
                let Some(id) = name.strip_suffix(".json") else { continue };
                if !is_hex_id(id) {
                    continue;
                }
                let mtime = e.metadata().and_then(|m| m.modified()).unwrap_or(UNIX_EPOCH);
                v.push((id.to_string(), e.path(), mtime));
            }
        }
        v.sort_by_key(|(_, _, t)| *t);
        v
    }

    fn op_prekey_count(&self, mid: &str) -> Result<Reply> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut r = Response::ok();
        r.prekey_count = Some(self.prekey_files(mid).len() as u32);
        reply(r)
    }

    fn op_put_prekeys(&self, mid: &str, body_len: u64, input: &mut dyn Read) -> Result<Reply> {
        // A testet minden esetben végig kell olvasni (szinkron), a méretet korlátozzuk.
        let mut input = input;
        let body = read_body(&mut input, body_len, MAX_PREKEY_BODY)?;
        let Ok(list) = serde_json::from_slice::<Vec<PrekeyPublic>>(&body) else {
            return reply(Response::err(E_BAD_REQUEST));
        };
        if list.is_empty() || list.len() > MAX_PREKEYS_PER_PUT {
            return reply(Response::err(E_BAD_REQUEST));
        }
        let now = now_unix();
        let mut seen = std::collections::HashSet::new();
        for p in &list {
            if p.check_shape().is_err()
                || !seen.insert(p.id.clone())
                || p.created_unix > now + DAY_SECS
                || now.saturating_sub(p.created_unix) > self.settings.prekey_retention_secs
            {
                return reply(Response::err(E_BAD_REQUEST));
            }
        }
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.load_mailbox(mid).is_none() {
            return reply(Response::err(E_NOT_FOUND));
        }
        let existing = self.prekey_files(mid);
        if existing.len() + list.len() > self.settings.max_prekeys {
            return reply(Response::err(E_QUOTA));
        }
        if list.iter().any(|p| existing.iter().any(|(id, _, _)| *id == p.id)) {
            return reply(Response::err(E_BAD_REQUEST));
        }
        fs::create_dir_all(self.prekey_dir(mid))?;
        // Mindent vagy semmit: hiba esetén a már kiírtakat visszavonjuk, hogy a kliens
        // hibajelzése után ne maradjon félig feltöltött köteg a szerveren.
        let mut written: Vec<PathBuf> = Vec::new();
        for p in &list {
            let path = self.prekey_dir(mid).join(format!("{}.json", p.id));
            let res = serde_json::to_vec(p)
                .map_err(anyhow::Error::from)
                .and_then(|data| write_file_atomic_new(&path, &data));
            match res {
                Ok(()) => written.push(path),
                Err(e) => {
                    for w in &written {
                        let _ = fs::remove_file(w);
                    }
                    return Err(e);
                }
            }
        }
        let mut r = Response::ok();
        r.prekey_count = Some((existing.len() + list.len()) as u32);
        reply(r)
    }

    fn op_clear_prekeys(&self, mid: &str) -> Result<Reply> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        for (_, path, _) in self.prekey_files(mid) {
            let _ = fs::remove_file(path);
        }
        let mut r = Response::ok();
        r.prekey_count = Some(0);
        reply(r)
    }

    /// Egy prekey kiadása a feltöltő-tokennek. A kiadás atomikus (egy zár alatt:
    /// elolvassuk és töröljük), így ugyanazt a prekey-t két feladó nem kaphatja meg.
    fn op_fetch_prekey(&self, sess: &Session, mid: &str, token_b64: &str) -> Result<Reply> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some((mb, idx, _)) = self.uploader(sess, mid, token_b64) else {
            return reply(Response::err(E_UNAUTHORIZED));
        };
        match self.take_prekey_locked(mid, mb, idx)? {
            Ok(bytes) => Ok((Response::ok(), bytes)),
            Err(code) => reply(Response::err(code)),
        }
    }

    /// Egy előkulcs kiadása és törlése (a hívó tartja a `lock`-ot, és azonosította a feltöltőt).
    /// `Err(E_QUOTA)`: a napi korlát; `Err(E_NOT_FOUND)`: nincs érvényes előkulcs.
    fn take_prekey_locked(&self, mid: &str, mut mb: MailboxMeta, idx: Slot) -> Result<std::result::Result<Vec<u8>, &'static str>> {
        let now = now_unix();
        let tok = slot_rec(&mut mb, idx);
        if now.saturating_sub(tok.day_start_unix) >= DAY_SECS {
            tok.day_start_unix = now;
            tok.files_today = 0;
            tok.bytes_today = 0;
            tok.prekeys_today = 0;
        }
        if tok.prekeys_today >= self.settings.token_prekeys_per_day {
            return Ok(Err(E_QUOTA));
        }
        // A legrégebbi érvényes prekey; a sérült vagy lejárt bejegyzéseket kidobjuk.
        for (_, path, mtime) in self.prekey_files(mid) {
            let age = SystemTime::now()
                .duration_since(mtime)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let data = fs::read(&path).ok();
            let valid = data
                .as_ref()
                .filter(|d| d.len() < 16 * 1024)
                .and_then(|d| serde_json::from_slice::<PrekeyPublic>(d).ok())
                .filter(|p| p.check_shape().is_ok());
            let _ = fs::remove_file(&path);
            if let (Some(_), Some(bytes)) = (valid, data) {
                if age > self.settings.prekey_retention_secs {
                    continue;
                }
                slot_rec(&mut mb, idx).prekeys_today += 1;
                self.save_mailbox(mid, &mb)?;
                return Ok(Ok(bytes));
            }
        }
        Ok(Err(E_NOT_FOUND))
    }

    /// A feltöltéshez tartozó, nem lezárt fájl metaadata, ha a token a készítőé.
    fn own_pending(&self, mid: &str, hex: &str, fid: &str) -> Option<FileMeta> {
        self.load_file_meta(mid, fid)
            .filter(|m| m.uploader_hash_hex == hex && !m.committed)
    }

    #[allow(clippy::too_many_arguments)]
    fn op_upload_part(
        &self,
        sess: &Session,
        mid: &str,
        token_b64: &str,
        fid: &str,
        index: u64,
        body_len: u64,
        input: &mut dyn Read,
    ) -> Result<Reply> {
        let (meta, hex) = {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let Some((_, _, hex)) = self.uploader(sess, mid, token_b64) else {
                return Err(anyhow!("unauthorized body"));
            };
            (self.own_pending(mid, &hex, fid), hex)
        };
        // A test beolvasását itt nem lehet kihagyni (a kapcsolat szinkronban kell
        // maradjon), ezért hiba esetén protokollhibát jelzünk, és a kapcsolat zár.
        let Some(meta) = meta else {
            return Err(anyhow!("unknown upload"));
        };
        if index >= meta.parts || body_len != expected_part_len(meta.total_len, meta.parts, index) {
            return Err(anyhow!("invalid part"));
        }
        let path = self.file_dir(mid, fid).join(part_name(index));
        let tmp = temp_sibling_path(&path);
        let result = (|| -> Result<()> {
            let mut f = private_new_file_options().open(&tmp)?;
            let mut remaining = body_len;
            let mut buf = vec![0u8; 64 * 1024];
            while remaining > 0 {
                let n = remaining.min(buf.len() as u64) as usize;
                input.read_exact(&mut buf[..n])?;
                f.write_all(&buf[..n])?;
                remaining -= n as u64;
            }
            f.sync_all()?;
            // A lezárás közben (a test beolvasása alatt) a feltöltés lezárulhatott vagy
            // visszavonódhatott: a beillesztés előtt újra ellenőrizzük, a zár alatt.
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            if self.own_pending(mid, &hex, fid).is_none() {
                return Err(anyhow!("upload no longer pending"));
            }
            fs::rename(&tmp, &path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result?;
        reply(Response::ok())
    }

    fn op_upload_status(&self, sess: &Session, mid: &str, token_b64: &str, fid: &str) -> Result<Reply> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some((_, _, hex)) = self.uploader(sess, mid, token_b64) else {
            return reply(Response::err(E_UNAUTHORIZED));
        };
        let Some(meta) = self.own_pending(mid, &hex, fid) else {
            return reply(Response::err(E_NOT_FOUND));
        };
        let present: Vec<u64> = (0..meta.parts)
            .filter(|i| {
                fs::metadata(self.file_dir(mid, fid).join(part_name(*i)))
                    .map(|m| m.len() == expected_part_len(meta.total_len, meta.parts, *i))
                    .unwrap_or(false)
            })
            .collect();
        let mut r = Response::ok();
        r.parts_present = Some(present);
        reply(r)
    }

    fn op_upload_commit(&self, sess: &Session, mid: &str, token_b64: &str, fid: &str) -> Result<Reply> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some((_, _, hex)) = self.uploader(sess, mid, token_b64) else {
            return reply(Response::err(E_UNAUTHORIZED));
        };
        let Some(mut meta) = self.own_pending(mid, &hex, fid) else {
            return reply(Response::err(E_NOT_FOUND));
        };
        for i in 0..meta.parts {
            let ok = fs::metadata(self.file_dir(mid, fid).join(part_name(i)))
                .map(|m| m.len() == expected_part_len(meta.total_len, meta.parts, i))
                .unwrap_or(false);
            if !ok {
                return reply(Response::err(E_BAD_REQUEST));
            }
        }
        meta.committed = true;
        meta.committed_unix = now_unix();
        self.save_file_meta(mid, fid, &meta)?;
        sync_parent_dir(&self.file_dir(mid, fid).join("meta.json"));
        reply(Response::ok())
    }
}

fn require_owner(sess: &Session) -> Result<String> {
    sess.authed
        .clone()
        .ok_or_else(|| anyhow!("not authenticated"))
}

// ───────────────────────── Kapcsolatkezelés ─────────────────────────

/// Olvasás határidővel: a teljes beolvasásnak egy adott időpontig be kell fejeződnie,
/// nem csak minden egyes `read` hívásnak (különben egy bájtonként csorgó kapcsolat
/// örökké életben tartaná magát).
struct DeadlineRead<'a> {
    tls: &'a mut StreamOwned<ServerConnection, TcpStream>,
    deadline: Instant,
}

impl Read for DeadlineRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "deadline"));
        }
        let _ = self.tls.sock.set_read_timeout(Some(left.min(Duration::from_secs(60))));
        self.tls.read(buf)
    }
}

/// Egy kérés kerete (JSON + testhossz) legfeljebb ennyi ideig (üresjárattal együtt).
const REQUEST_FRAME_DEADLINE: Duration = Duration::from_secs(60);
/// Egy kérés testének beolvasása legfeljebb ennyi ideig tarthat.
const REQUEST_BODY_DEADLINE: Duration = Duration::from_secs(180);
/// A TLS-kézfogás legfeljebb ennyi ideig tarthat.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);

fn serve_connection(state: Arc<ServerState>, tls_cfg: Arc<rustls::ServerConfig>, tcp: TcpStream, peer: IpAddr) {
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(60)));
    let Ok(conn) = ServerConnection::new(tls_cfg) else { return };
    let mut tls = StreamOwned::new(conn, tcp);
    let hs_deadline = Instant::now() + HANDSHAKE_DEADLINE;
    while tls.conn.is_handshaking() {
        let left = hs_deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        let _ = tls.sock.set_read_timeout(Some(left));
        if tls.conn.complete_io(&mut tls.sock).is_err() {
            return;
        }
    }
    let Ok(exporter) = tls.conn.export_keying_material([0u8; 32], EXPORTER_LABEL, None) else {
        return;
    };
    let _ = tls.sock.set_read_timeout(Some(Duration::from_secs(60)));

    let mut sess = Session {
        peer,
        authed: None,
        step_up: false,
        step_up_staff: None,
        fresh_until: 0,
        challenge: None,
        exporter,
    };
    loop {
        let (req, body_len) = {
            let mut r = DeadlineRead {
                tls: &mut tls,
                deadline: Instant::now() + REQUEST_FRAME_DEADLINE,
            };
            let req: Request = match read_json(&mut r) {
                Ok(req) => req,
                Err(_) => return, // EOF, időtúllépés vagy hibás keret: lezárjuk
            };
            let Ok(body_len) = read_body_len(&mut r) else { return };
            (req, body_len)
        };
        let outcome = {
            let mut r = DeadlineRead {
                tls: &mut tls,
                deadline: Instant::now() + REQUEST_BODY_DEADLINE,
            };
            state.handle(&mut sess, req, body_len, &mut r)
        };
        let (resp, body) = match outcome {
            Ok(r) => r,
            Err(e) => {
                state.log(&format!("request failed: {e:#}"));
                // Protokollhiba vagy belső hiba: általános válasz, és lezárjuk,
                // mert a kapcsolat szinkronja már nem biztos.
                let _ = write_msg(&mut tls, &Response::err(E_INTERNAL), &[]);
                let _ = tls.conn.send_close_notify();
                let _ = tls.flush();
                return;
            }
        };
        if resp.error.as_deref() == Some(E_UNAUTHORIZED) {
            // Lassítás: a találgatás drága. A zárakon kívül alszunk, hogy más
            // kapcsolatokat ne tartson fel.
            std::thread::sleep(Duration::from_millis(250));
        }
        if write_msg(&mut tls, &resp, &body).is_err() {
            return;
        }
    }
}

/// Futó szerver (a tesztek és a `run` parancs is ezt használja).
pub struct RunningServer {
    pub addr: SocketAddr,
    pub pins: Vec<String>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
    state: Arc<ServerState>,
}

impl RunningServer {
    pub fn state(&self) -> &Arc<ServerState> {
        &self.state
    }

    /// Leállítás és a szálak megvárása.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

    /// Blokkol, amíg a szerver le nem áll (`run` parancs).
    pub fn wait(mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Elindítja a szervert az adatkönyvtárból. A `listen_override` a tesztekhez
/// (pl. `127.0.0.1:0`) kell.
pub fn start(data_dir: &Path, listen_override: Option<&str>) -> Result<RunningServer> {
    let mut settings = load_settings(data_dir)?;
    if let Some(l) = listen_override {
        settings.listen = l.to_string();
    }
    let cert = resolve(data_dir, &settings.cert_path);
    let key = resolve(data_dir, &settings.key_path);
    let tls_cfg = server_tls_config(&cert, &key)?;
    let mut pins = vec![pin_of_cert_file(&cert)?];
    pins.extend(settings.extra_pins.iter().cloned());

    let listener = TcpListener::bind(&settings.listen)
        .with_context(|| format!("Cannot listen on {}", settings.listen))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    fs::create_dir_all(data_dir.join("mailboxes"))?;

    let totp_key = match twofa::record_key(data_dir, &settings) {
        Ok(k) => Some(k),
        Err(e) => {
            eprintln!("Two-factor login is unavailable: {e:#}");
            None
        }
    };
    let state = Arc::new(ServerState {
        dir: data_dir.to_path_buf(),
        settings,
        lock: Mutex::new(()),
        throttle: Mutex::new(HashMap::new()),
        active: AtomicUsize::new(0),
        per_ip: Mutex::new(HashMap::new()),
        legacy_ping: AtomicBool::new(false),
        tickets: Mutex::new(HashMap::new()),
        totp_key,
        policy: org::PolicyCache::default(),
        admin: admin::AdminState::default(),
    });
    let stop = Arc::new(AtomicBool::new(false));
    let (st, sp) = (state.clone(), stop.clone());
    let handle = std::thread::spawn(move || {
        let mut last_sweep = Instant::now() - Duration::from_secs(3600);
        let mut last_purge = Instant::now();
        while !sp.load(Ordering::SeqCst) {
            if last_purge.elapsed() >= st.admin_purge_every() {
                // 3f-2a: a memóriában tartott admin-válaszok (kódokkal) 10 perc után törlődnek, forgalom nélkül is.
                st.admin_purge();
                last_purge = Instant::now();
            }
            if last_sweep.elapsed() >= Duration::from_secs(300) {
                // Külön szálon, hogy a takarítás ne tartsa fel az új kapcsolatok fogadását.
                let st3 = st.clone();
                std::thread::spawn(move || st3.sweep());
                last_sweep = Instant::now();
            }
            match listener.accept() {
                Ok((tcp, peer)) => {
                    let ip = peer.ip();
                    if st.active.load(Ordering::SeqCst) >= st.settings.max_connections
                        || st.blocked(ip)
                        || !st.acquire_ip(ip)
                    {
                        continue; // eldobjuk
                    }
                    let _ = tcp.set_nonblocking(false);
                    st.active.fetch_add(1, Ordering::SeqCst);
                    let (st2, cfg) = (st.clone(), tls_cfg.clone());
                    std::thread::spawn(move || {
                        serve_connection(st2.clone(), cfg, tcp, ip);
                        st2.active.fetch_sub(1, Ordering::SeqCst);
                        st2.release_ip(ip);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    });
    Ok(RunningServer {
        addr,
        pins,
        stop,
        handle: Some(handle),
        state,
    })
}

// ───────────────────────── Telepítés és adminisztráció ─────────────────────────

/// Első beállítás: adatkönyvtár, konfiguráció és (ha nincs megadva) öntanúsítvány.
pub fn init(
    data_dir: &Path,
    listen: &str,
    public_addr: &str,
    external_cert: Option<(&Path, &Path)>,
) -> Result<ServerSettings> {
    if settings_path(data_dir).exists() {
        return Err(anyhow!(
            "{} already contains a server configuration; refusing to overwrite it",
            data_dir.display()
        ));
    }
    let (host, _) = validate_addr(public_addr)?;
    fs::create_dir_all(data_dir.join("mailboxes"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700))?;
    }
    let mut settings = ServerSettings {
        listen: listen.to_string(),
        public_addr: public_addr.to_string(),
        ..ServerSettings::default()
    };
    match external_cert {
        Some((cert, key)) => {
            settings.cert_path = cert.to_string_lossy().into_owned();
            settings.key_path = key.to_string_lossy().into_owned();
            // Ellenőrzés: olvasható-e, és illik-e egymáshoz.
            server_tls_config(cert, key)?;
        }
        None => {
            let mut names = vec!["localhost".to_string(), host.clone()];
            names.sort();
            names.dedup();
            let ck = rcgen::generate_simple_self_signed(names)
                .map_err(|e| anyhow!("Cannot generate a certificate: {e}"))?;
            write_file_atomic_new(&data_dir.join(&settings.cert_path), ck.cert.pem().as_bytes())?;
            write_file_atomic_new(
                &data_dir.join(&settings.key_path),
                ck.signing_key.serialize_pem().as_bytes(),
            )?;
        }
    }
    settings.validate()?;
    write_file_atomic_new(&settings_path(data_dir), &serde_json::to_vec_pretty(&settings)?)?;
    Ok(settings)
}

/// A szerver kulcs-pinjei (az aktuális + a beállított további pinek).
pub fn server_pins(data_dir: &Path) -> Result<Vec<String>> {
    let settings = load_settings(data_dir)?;
    let mut pins = vec![pin_of_cert_file(&resolve(data_dir, &settings.cert_path))?];
    pins.extend(settings.extra_pins.iter().cloned());
    Ok(pins)
}

/// Egyszer használatos csatlakozási kód kiadása egy új felhasználónak.
pub fn create_enroll_code(data_dir: &Path, ttl_secs: u64) -> Result<String> {
    let _l = staff::DirLock::acquire(data_dir)?;
    staff::create_enroll_code_locked(data_dir, ttl_secs, None)
}

/// Egy nem futó szerver állapota (adminisztratív lekérdezésekhez).
fn offline_state(data_dir: &Path) -> Result<ServerState> {
    let settings = load_settings(data_dir)?;
    Ok(ServerState {
        dir: data_dir.to_path_buf(),
        settings,
        lock: Mutex::new(()),
        throttle: Mutex::new(HashMap::new()),
        active: AtomicUsize::new(0),
        per_ip: Mutex::new(HashMap::new()),
        legacy_ping: AtomicBool::new(false),
        tickets: Mutex::new(HashMap::new()),
        totp_key: None,
        policy: org::PolicyCache::default(),
        admin: admin::AdminState::default(),
    })
}

/// Hány kézbesített fájl (és mennyi bájt) törlődne a következő takarításnál, ha a megőrzési
/// idő `retention_days` napra rövidülne (3c: a házirend aláírása előtt az admin ezt látja). A
/// `config.json`-nál hosszabb megőrzés nem érvényes, ezért az a felső határ.
pub fn files_expiring_with_retention(data_dir: &Path, retention_days: u32) -> Result<(usize, u64)> {
    let state = offline_state(data_dir)?;
    let limit = state.settings.retention_secs.min(retention_days as u64 * DAY_SECS);
    let now = now_unix();
    let (mut files, mut bytes) = (0usize, 0u64);
    if let Ok(rd) = fs::read_dir(data_dir.join("mailboxes")) {
        for mb in rd.flatten() {
            let Some(mid) = mb.file_name().to_str().filter(|m| is_hex_id(m)).map(str::to_string) else { continue };
            for fid in state.file_ids(&mid) {
                if let Some(m) = state.load_file_meta(&mid, &fid) {
                    if m.committed && now.saturating_sub(m.committed_unix) > limit {
                        files += 1;
                        bytes += m.total_len;
                    }
                }
            }
        }
    }
    Ok((files, bytes))
}

/// Rövid állapotjelentés (nincs személyes adat: csak darabszámok).
pub fn status(data_dir: &Path) -> Result<String> {
    let state = offline_state(data_dir)?;
    let mut mailboxes = 0usize;
    let mut files = 0usize;
    let mut bytes = 0u64;
    if let Ok(rd) = fs::read_dir(data_dir.join("mailboxes")) {
        for mb in rd.flatten() {
            if let Some(mid) = mb.file_name().to_str().filter(|m| is_hex_id(m)) {
                mailboxes += 1;
                for fid in state.file_ids(mid) {
                    if let Some(m) = state.load_file_meta(mid, &fid) {
                        files += 1;
                        bytes += m.total_len;
                    }
                }
            }
        }
    }
    Ok(format!(
        "Mailboxes: {mailboxes}\nStored files (incl. unfinished uploads): {files}\nReserved bytes: {bytes}\nPins: {}",
        server_pins(data_dir)?.join(", ")
    ))
}

/// Egy postaláda törlése (pl. elvesztett eszköz).
pub fn delete_mailbox(data_dir: &Path, mailbox_id: &str) -> Result<()> {
    if !is_hex_id(mailbox_id) {
        return Err(anyhow!("Invalid mailbox id"));
    }
    let dir = data_dir.join("mailboxes").join(mailbox_id);
    if !dir.exists() {
        return Err(anyhow!("No such mailbox"));
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

/// A postaládák azonosítói (admin parancs).
pub fn list_mailboxes(data_dir: &Path) -> Result<Vec<String>> {
    let mut v = Vec::new();
    for e in fs::read_dir(data_dir.join("mailboxes"))?.flatten() {
        if let Some(n) = e.file_name().to_str().filter(|n| is_hex_id(n)) {
            v.push(n.to_string());
        }
    }
    v.sort();
    Ok(v)
}
