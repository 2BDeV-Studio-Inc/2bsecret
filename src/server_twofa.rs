//! Vállalati mód, 3a: TOTP a szerver felé (a `server.rs` gyermekmodulja).
//!
//! * `totp/<staff_id>.json`: a dolgozó TOTP-rekordja (`crate::totp::TotpRecord`); a titok a
//!   szerver TLS-kulcsából HKDF-fel levezetett kulccsal titkosított.
//! * `totp/required`: jelzőfájl. Ha létezik, a dolgozói postaládák tulajdonosi műveletei és a
//!   tagsági feltöltések csak érvényes TOTP-munkamenettel mennek (a szerver újraindítás nélkül látja).
//! * A munkamenet-jegyek **csak a szerver memóriájában** vannak (hash, postaláda, generáció, lejárat);
//!   a szerver újraindítása után új kód kell. A „Reset 2FA” új generációt jelent: a régi jegyek
//!   attól kezdve érvénytelenek, a futó szerveren is.
//! * Zárolt rekordnál a szerver a kódot **nem ellenőrzi**, és jó vagy rossz kódra ugyanazt felel.

use super::*;
use crate::totp::{self as t, RecordKey, TotpRecord};

const TOTP_DIR: &str = "totp";
const REQUIRED_MARKER: &str = "required";
/// A memóriában tartott jegyek legnagyobb száma (a lejártak takarítása után).
const MAX_TICKETS: usize = 20_000;

fn totp_dir(dir: &Path) -> PathBuf {
    dir.join(TOTP_DIR)
}

fn record_path(dir: &Path, staff_id: &str) -> PathBuf {
    totp_dir(dir).join(format!("{staff_id}.json"))
}

/// Kötelező-e a TOTP a dolgozóknak.
pub fn is_required(dir: &Path) -> bool {
    totp_dir(dir).join(REQUIRED_MARKER).exists()
}

/// A kötelező TOTP be- vagy kikapcsolása (admin felület, parancssor).
pub fn set_required(dir: &Path, on: bool) -> Result<()> {
    load_settings(dir)?;
    let _l = staff::DirLock::acquire(dir)?;
    let marker = totp_dir(dir).join(REQUIRED_MARKER);
    if on {
        fs::create_dir_all(totp_dir(dir))?;
        write_file_atomic(&marker, b"")?;
    } else {
        match fs::remove_file(&marker) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// A dolgozó rekordja. Nincs: `None`; sérült: hiba (fail closed).
fn load_record(dir: &Path, staff_id: &str) -> Result<Option<TotpRecord>> {
    if !is_hex_id(staff_id) {
        return Err(anyhow!("invalid staff id"));
    }
    let path = record_path(dir, staff_id);
    match fs::metadata(&path) {
        Ok(m) if m.len() > t::MAX_RECORD_BYTES => return Err(anyhow!("two-factor record too large")),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    Ok(Some(TotpRecord::parse(&fs::read(&path)?)?))
}

fn save_record(dir: &Path, staff_id: &str, r: &TotpRecord) -> Result<()> {
    fs::create_dir_all(totp_dir(dir))?;
    write_file_atomic(&record_path(dir, staff_id), &serde_json::to_vec_pretty(r)?)
}

/// A dolgozó kétlépcsős belépésének állapota (admin nézet).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwoFaState {
    /// Nincs beállítva.
    Off,
    /// A beállítás elkezdődött, az első kódot még nem írta be.
    Pending,
    Active,
    /// Túl sok hibás kód: átmenetileg zárolva.
    Locked,
    /// Sérült rekord vagy más szerverkulcs: „Reset 2FA” kell.
    Broken,
}

impl TwoFaState {
    pub fn label(&self) -> &'static str {
        match self {
            TwoFaState::Off => "2FA off",
            TwoFaState::Pending => "2FA setup started",
            TwoFaState::Active => "2FA on",
            TwoFaState::Locked => "2FA locked (too many wrong codes)",
            TwoFaState::Broken => "2FA BROKEN: reset it",
        }
    }
}

/// Egy dolgozó állapota az admin felülethez (a titkot nem nyitja ki).
pub fn state_of(dir: &Path, staff_id: &str) -> TwoFaState {
    match load_record(dir, staff_id) {
        Ok(None) => TwoFaState::Off,
        Ok(Some(r)) if r.locked(now_unix()) => TwoFaState::Locked,
        Ok(Some(r)) if r.confirmed => TwoFaState::Active,
        Ok(Some(_)) => TwoFaState::Pending,
        Err(_) => TwoFaState::Broken,
    }
}

/// „Reset 2FA”: a dolgozó TOTP-titka törlődik (a következő belépéskor újra beállítja), és a
/// futó szerver munkamenet-jegyei is érvénytelenné válnak (a generáció megszűnik).
/// Vissza: volt-e mit törölni.
pub fn reset(dir: &Path, staff_id: &str) -> Result<bool> {
    if !is_hex_id(staff_id) {
        return Err(anyhow!("invalid staff id"));
    }
    let _l = staff::DirLock::acquire(dir)?;
    match fs::remove_file(record_path(dir, staff_id)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// A titkosító kulcs a szerver TLS-kulcsából.
pub(super) fn record_key(dir: &Path, settings: &ServerSettings) -> Result<RecordKey> {
    let key_file = resolve(dir, &settings.key_path);
    let material = Zeroizing::new(
        fs::read(&key_file).with_context(|| format!("Cannot read the server key {}", key_file.display()))?,
    );
    RecordKey::derive(&material)
}

/// Egy memóriában tartott munkamenet-jegy.
pub(super) struct Ticket {
    mid: String,
    staff_id: String,
    generation: String,
    expires_unix: u64,
}

fn ticket_hash(raw: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"2BSP totp ticket v1\0");
    h.update(raw);
    h.finalize().into()
}

/// Melyik kérés kér TOTP-munkamenetet (ha a TOTP kötelező, és a hívó dolgozó). A TOTP-műveletek,
/// a belépés, a beléptetés és a vendégek tokenes feltöltése nem.
pub(super) fn needs_step_up(req: &Request) -> bool {
    match req {
        Request::List {}
        | Request::Download { .. }
        | Request::Delete { .. }
        | Request::AddToken { .. }
        | Request::RevokeToken { .. }
        | Request::ListTokens {}
        | Request::PrekeyCount {}
        | Request::PutPrekeys {}
        | Request::ClearPrekeys {}
        | Request::SubmitIdentity {}
        | Request::DirSnapshot { .. }
        | Request::DirGet { .. }
        | Request::OrgInfo {}
        | Request::PolicyGet { .. } => true,
        // Tagsági feltöltés: a feladó a saját belépésével küld.
        Request::FetchPrekey { token_b64, .. }
        | Request::UploadBegin { token_b64, .. }
        | Request::UploadPart { token_b64, .. }
        | Request::UploadStatus { token_b64, .. }
        | Request::UploadCommit { token_b64, .. } => token_b64 == MEMBER_TOKEN,
        _ => false,
    }
}

impl ServerState {
    /// A kapu: ha a TOTP kötelező, és a hívó egy aktív dolgozó postaládájával lépett be, érvényes
    /// munkamenet kell. Nem dolgozói (személyes módú) postaládákat nem érint.
    pub(super) fn step_up_missing(&self, sess: &Session) -> bool {
        let Some(mid) = sess.authed.as_deref() else { return false };
        if sess.step_up || !is_required(&self.dir) {
            return false;
        }
        staff::active_member(&self.dir, mid).is_some()
    }

    /// 3d: van-e ezen a kapcsolaton érvényes TOTP-munkamenet ennek a dolgozónak, a mostani
    /// (meg nem változott, megerősített) titkával. A kötelezőségtől független: az admin kapu mindig kéri.
    pub(super) fn totp_session_valid(&self, sess: &Session, staff_id: &str) -> bool {
        let Some((sid, generation)) = sess.step_up_staff.as_ref() else { return false };
        if !sess.step_up || sid != staff_id {
            return false;
        }
        matches!(load_record(&self.dir, staff_id), Ok(Some(r)) if r.confirmed && r.generation == *generation)
    }

    fn totp_info(&self, sess: &Session, staff_id: Option<&str>) -> TotpInfo {
        let rec = staff_id.and_then(|s| load_record(&self.dir, s).ok().flatten());
        TotpInfo {
            required: Some(staff_id.is_some() && is_required(&self.dir)),
            enrolled: Some(rec.as_ref().map(|r| r.confirmed).unwrap_or(false)),
            step_up: Some(sess.step_up),
            ..TotpInfo::default()
        }
    }

    fn issue_ticket(&self, sess: &mut Session, mid: &str, staff_id: &str, generation: &str) -> TotpInfo {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let now = now_unix();
        // 3c: a házirend `totp_every_hours` értéke (alapból 12 óra).
        let expires = now + self.ticket_secs();
        let mut map = self.tickets.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, tk| tk.expires_unix > now);
        if map.len() >= MAX_TICKETS {
            // Nem várt mennyiség: inkább mindenki írjon be új kódot, mint hogy a memória nőjön.
            map.clear();
        }
        map.insert(
            ticket_hash(&raw),
            Ticket {
                mid: mid.to_string(),
                staff_id: staff_id.to_string(),
                generation: generation.to_string(),
                expires_unix: expires,
            },
        );
        sess.step_up = true;
        sess.step_up_staff = Some((staff_id.to_string(), generation.to_string()));
        TotpInfo {
            required: Some(is_required(&self.dir)),
            enrolled: Some(true),
            step_up: Some(true),
            ticket_b64: Some(encode_b64url(&raw)),
            expires_unix: Some(expires),
            ..TotpInfo::default()
        }
    }

    pub(super) fn op_totp_status(&self, sess: &Session) -> Result<Reply> {
        let mid = require_owner(sess)?;
        let staff_id = staff::active_member(&self.dir, &mid).map(|(id, _)| id);
        reply(Response { totp: Some(self.totp_info(sess, staff_id.as_deref())), ..Response::ok() })
    }

    /// Beállítás kezdete: új titok (a még meg nem erősített felülírható; a megerősített csak
    /// „Reset 2FA” után cserélhető).
    pub(super) fn op_totp_enroll_begin(&self, sess: &Session) -> Result<Reply> {
        let mid = require_owner(sess)?;
        let Some((staff_id, name)) = staff::active_member(&self.dir, &mid) else {
            return reply(Response::err(E_NOT_FOUND));
        };
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _l = staff::DirLock::acquire(&self.dir)?;
        let now = now_unix();
        match load_record(&self.dir, &staff_id) {
            Ok(Some(r)) if r.confirmed => return reply(Response::err(E_TOTP_ENROLLED)),
            Ok(Some(r)) if r.locked(now) => return reply(Response::err(E_RATE)),
            Ok(_) => {}
            Err(e) => {
                self.log(&format!("two-factor record of {staff_id} unreadable: {e:#}"));
                return reply(Response::err(E_TOTP_RESET));
            }
        }
        let Some(key) = self.totp_key.as_ref() else {
            return reply(Response::err(E_INTERNAL));
        };
        let (rec, secret) = TotpRecord::new(key, &staff_id, now)?;
        save_record(&self.dir, &staff_id, &rec)?;
        let info = TotpInfo {
            secret_b32: Some(t::base32(&secret)),
            uri: Some(t::otpauth_uri("2BSecret", &name, &secret)),
            ..self.totp_info(sess, Some(&staff_id))
        };
        reply(Response { totp: Some(info), ..Response::ok() })
    }

    /// Kód ellenőrzése (`enroll`: a még meg nem erősített titok első kódja; különben a megerősített
    /// titoké). Siker: munkamenet-jegy. Zárolt rekordnál a kódot nem nézzük.
    pub(super) fn op_totp_check(&self, sess: &mut Session, code: &str, enroll: bool) -> Result<Reply> {
        let mid = require_owner(sess)?;
        let Some((staff_id, _)) = staff::active_member(&self.dir, &mid) else {
            return reply(Response::err(E_NOT_FOUND));
        };
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _l = staff::DirLock::acquire(&self.dir)?;
        let now = now_unix();
        let mut rec = match load_record(&self.dir, &staff_id) {
            Ok(Some(r)) => r,
            Ok(None) => return reply(Response::err(E_NOT_FOUND)),
            Err(e) => {
                self.log(&format!("two-factor record of {staff_id} unreadable: {e:#}"));
                return reply(Response::err(E_TOTP_RESET));
            }
        };
        if rec.confirmed == enroll {
            // Megerősített titkot nem lehet újra „beállítani”, és megerősítetlennel nem lehet belépni.
            return reply(Response::err(if enroll { E_TOTP_ENROLLED } else { E_NOT_FOUND }));
        }
        if rec.locked(now) {
            // Zárolva: a kódot meg sem nézzük, így a válaszból semmi nem derül ki a titokról.
            return reply(Response::err(E_RATE));
        }
        let Some(key) = self.totp_key.as_ref() else {
            return reply(Response::err(E_INTERNAL));
        };
        let secret = match rec.secret(key, &staff_id) {
            Ok(s) => s,
            Err(e) => {
                self.log(&format!("two-factor secret of {staff_id}: {e:#}"));
                return reply(Response::err(E_TOTP_RESET));
            }
        };
        match t::check_code(&secret, code, now, rec.last_step) {
            t::CodeCheck::Accepted(step) => {
                rec.record_success(step);
                save_record(&self.dir, &staff_id, &rec)?;
                let info = self.issue_ticket(sess, &mid, &staff_id, &rec.generation);
                reply(Response { totp: Some(info), ..Response::ok() })
            }
            // Már felhasznált jó kód (dupla beküldés, másik eszköz ugyanabban a lépésben): nem ad
            // belépést, és nem is hibás próba, mert a kód ismerete nélkül ide nem lehet jutni.
            t::CodeCheck::AlreadyUsed => reply(Response::err(E_TOTP_USED)),
            t::CodeCheck::Wrong => {
                rec.record_failure(now);
                save_record(&self.dir, &staff_id, &rec)?;
                self.fail(sess.peer);
                reply(Response::err(E_UNAUTHORIZED))
            }
        }
    }

    /// Munkamenet-jegy beváltása egy új kapcsolaton (a MAK-belépés után).
    pub(super) fn op_auth_ticket(&self, sess: &mut Session, ticket_b64: &str) -> Result<Reply> {
        let mid = require_owner(sess)?;
        let ok = (|| {
            let raw = decode_token_b64url(ticket_b64).ok()?;
            let h = ticket_hash(&raw);
            let now = now_unix();
            let (staff_id, generation) = {
                let map = self.tickets.lock().unwrap_or_else(|e| e.into_inner());
                let tk = map.get(&h)?;
                if tk.mid != mid || tk.expires_unix <= now {
                    return None;
                }
                (tk.staff_id.clone(), tk.generation.clone())
            };
            // A dolgozó még aktív, ugyanaz, és a titka azóta nem lett visszaállítva.
            let (sid, _) = staff::active_member(&self.dir, &mid)?;
            let rec = load_record(&self.dir, &staff_id).ok()??;
            (sid == staff_id && rec.confirmed && rec.generation == generation).then_some((staff_id, generation))
        })();
        if let Some(who) = ok {
            sess.step_up = true;
            sess.step_up_staff = Some(who);
            reply(Response::ok())
        } else {
            self.fail(sess.peer);
            reply(Response::err(E_UNAUTHORIZED))
        }
    }
}
