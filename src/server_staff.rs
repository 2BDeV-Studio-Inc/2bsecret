//! Dolgozói nyilvántartás a postaláda-szerverhez (vállalati üzemmód, 1. fázis).
//!
//! A `server.rs` gyermekmodulja (`#[path = "server_staff.rs"] pub mod staff;`), ezért eléri
//! a szülő privát elemeit (EnrollFile, token_hash, write_file_atomic, ...).
//!
//! Elv: a rendszergazda **névvel** vesz fel egy dolgozót, és egy egyszer használatos
//! csatlakozási kódot kap hozzá (ugyanazt a `2bsrv1:` kódot, amit a kliens ma is ismer).
//! A kód csak hash-ként tárolódik, a megjelenítés után nem kérdezhető le újra. A dolgozó
//! eszközén helyben jön létre a kulcspár; a szerver továbbra sem lát tartalmat.
//!
//! A letiltás nem módosítja a `mailbox.json`-t (a futó szerver is írja): egy `disabled`
//! jelzőfájlt tesz a postaláda mappájába, a szerver ezt nézi.

use super::*;

/// Legfeljebb ennyi dolgozó vehető fel.
pub const MAX_STAFF: usize = 500;
/// Egy dolgozó legfeljebb ennyi eszközt (postaládát) használhat.
pub const MAX_DEVICES: usize = 5;
/// A nyitott (fel nem használt) dolgozói kódok felső korlátja.
pub(crate) const MAX_OPEN_STAFF_CODES: usize = 256;
const STAFF_FILE: &str = "staff.json";
const DISABLED_MARK: &str = "disabled";
const LOCK_FILE: &str = "admin.lock";

/// 3f-1: dolgozók felvétele CSV-fájlból (helyben, hálózat nélkül).
#[path = "server_staff_import.rs"]
pub mod csv_import;

// ───────────────────────── Könyvtárzár ─────────────────────────

/// Egyszerű, folyamatok közötti zár (`create_new` jelzőfájl). Az `enroll.json` és a
/// `staff.json` módosítóit (szerver, admin parancsok, admin felület) sorba rendezi, hogy
/// egy egyszer használatos kód ne éledhessen újra egy párhuzamos íráson.
pub struct DirLock(PathBuf);

impl DirLock {
    pub fn acquire(dir: &Path) -> Result<DirLock> {
        let path = dir.join(LOCK_FILE);
        let mut denied = 0;
        for _ in 0..400 {
            match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut f) => {
                    let _ = writeln!(f, "{}", std::process::id());
                    return Ok(DirLock(path));
                }
                Err(e) if lock_just_released(e.kind(), cfg!(windows)) && denied < MAX_DENIED_RETRIES => {
                    // Windows: az előző tulajdonos épp törölte a zárfájlt, de egy másik nyitott
                    // leíró miatt a név még „törlésre vár”: rövid várakozás után újra próbáljuk.
                    denied += 1;
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Megragadt zár (összeomlott folyamat): 20 mp után eltávolítjuk.
                    let stale = fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .map(|d| d.as_secs() > 20)
                        .unwrap_or(false);
                    if stale {
                        let _ = fs::remove_file(&path);
                    } else {
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                }
                Err(e) => return Err(anyhow!("Cannot lock the data directory: {e}")),
            }
        }
        Err(anyhow!("The data directory is busy; try again"))
    }
}

/// Windowson ennyiszer (25 ms-onként, összesen 2 mp) próbálja újra a „hozzáférés megtagadva” hibát,
/// utána valódi hibaként jelenti.
const MAX_DENIED_RETRIES: u32 = 80;

/// Egy épp elengedett zár-e a `create_new` „hozzáférés megtagadva” hibája. Windowson a törölt, de
/// még nyitva tartott (például a víruskereső vagy egy párhuzamos `metadata` hívás által) fájl neve
/// „törlésre vár” (delete pending), és arra a `CREATE_NEW` `ERROR_ACCESS_DENIED`-et ad. Unixon a
/// `PermissionDenied` valódi jogosultsági hiba: azonnal jelentjük.
fn lock_just_released(kind: std::io::ErrorKind, windows: bool) -> bool {
    windows && kind == std::io::ErrorKind::PermissionDenied
}

impl Drop for DirLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

// ───────────────────────── Adatmodell ─────────────────────────

#[derive(Serialize, Deserialize, Clone, Debug)]
struct StaffRec {
    id: String,
    name: String,
    created_unix: u64,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    mailboxes: Vec<String>,
    /// A cégkönyvtárba jóváhagyott eszközök (2. fázis): postaláda → identitás-ujjlenyomat.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    approved: Vec<ApprovedDevice>,
    /// 3d: szerepkör (`member` / `admin`). Admin csak akkor, ha az eszköz tanúsítványa is `admin`
    /// (azt a cégkulcs írja alá); a lefokozás itt azonnal hat.
    #[serde(default = "member_role", skip_serializing_if = "is_member_role")]
    role: String,
}

fn member_role() -> String {
    ROLE_MEMBER.to_string()
}

fn is_member_role(r: &String) -> bool {
    r == ROLE_MEMBER
}

use crate::org::{ROLE_ADMIN, ROLE_MEMBER};

#[derive(Serialize, Deserialize, Clone, Debug)]
struct ApprovedDevice {
    mailbox_id: String,
    fingerprint: String,
    approved_unix: u64,
}

#[derive(Serialize, Deserialize, Default)]
struct StaffFile {
    #[serde(default)]
    staff: Vec<StaffRec>,
}

/// Egy dolgozó a felület és a parancssor számára.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaffView {
    pub id: String,
    pub name: String,
    pub created_unix: u64,
    pub disabled: bool,
    /// Működő eszközök (létező postaládák) száma.
    pub devices: usize,
    /// Ha van még fel nem használt, érvényes kód: lejárata.
    pub pending_until: Option<u64>,
    /// 3d: admin szerepkör a `staff.json`-ban (a távoli admin műveletekhez az eszköz
    /// tanúsítványának is `admin`-nak kell lennie).
    pub admin: bool,
}

impl StaffView {
    pub fn status(&self) -> &'static str {
        if self.disabled {
            "disabled"
        } else if self.devices > 0 {
            "active"
        } else if self.pending_until.is_some() {
            "waiting for enrolment"
        } else {
            "no valid code"
        }
    }
}

fn load_staff(dir: &Path) -> StaffFile {
    fs::read(dir.join(STAFF_FILE))
        .ok()
        .and_then(|d| serde_json::from_slice(&d).ok())
        .unwrap_or_default()
}

fn save_staff(dir: &Path, sf: &StaffFile) -> Result<()> {
    write_file_atomic(&dir.join(STAFF_FILE), &serde_json::to_vec_pretty(sf)?)
}

fn load_enroll(dir: &Path) -> EnrollFile {
    fs::read(dir.join("enroll.json"))
        .ok()
        .and_then(|d| serde_json::from_slice(&d).ok())
        .unwrap_or_default()
}

fn save_enroll(dir: &Path, ef: &EnrollFile) -> Result<()> {
    write_file_atomic(&dir.join("enroll.json"), &serde_json::to_vec_pretty(ef)?)
}

fn mailbox_exists(dir: &Path, mid: &str) -> bool {
    is_hex_id(mid) && dir.join("mailboxes").join(mid).join("mailbox.json").is_file()
}

/// Igaz, ha a postaláda le van tiltva (a szerver úgy kezeli, mintha nem létezne).
pub(super) fn mailbox_is_disabled(dir: &Path, mid: &str) -> bool {
    dir.join("mailboxes").join(mid).join(DISABLED_MARK).exists()
}

/// A név ellenőrzése és tisztítása: 1–64 karakter, nincs vezérlőkarakter.
pub fn clean_name(raw: &str) -> Result<String> {
    let name = raw.trim();
    let n = name.chars().count();
    if n == 0 || n > 64 {
        return Err(anyhow!("The name must be 1-64 characters"));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(anyhow!("The name must not contain control characters"));
    }
    Ok(name.to_string())
}

// ───────────────────────── Nyilvános műveletek ─────────────────────────

/// A dolgozók listája (név szerint rendezve).
pub fn list_staff(dir: &Path) -> Result<Vec<StaffView>> {
    let sf = load_staff(dir);
    let ef = load_enroll(dir);
    let now = now_unix();
    let mut v: Vec<StaffView> = sf
        .staff
        .iter()
        .map(|s| StaffView {
            id: s.id.clone(),
            name: s.name.clone(),
            created_unix: s.created_unix,
            disabled: s.disabled,
            admin: s.role == ROLE_ADMIN,
            devices: s.mailboxes.iter().filter(|m| mailbox_exists(dir, m)).count(),
            pending_until: ef
                .tokens
                .iter()
                .filter(|t| t.staff_id.as_deref() == Some(s.id.as_str()) && t.expires_unix > now)
                .map(|t| t.expires_unix)
                .max(),
        })
        .collect();
    v.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(v)
}

/// Új dolgozó felvétele és az első csatlakozási kód kiadása. A kód csak most látható.
pub fn add_staff(dir: &Path, name: &str, ttl_secs: u64) -> Result<(StaffView, String)> {
    let name = clean_name(name)?;
    let _l = DirLock::acquire(dir)?;
    let (id, code) = match add_staff_locked(dir, &name, ttl_secs)? {
        Ok(v) => v,
        Err(AddRefused::Full) => return Err(anyhow!("Too many employees (limit {MAX_STAFF})")),
        Err(AddRefused::Exists) => return Err(anyhow!("An employee with this name already exists")),
    };
    drop(_l);
    let view = list_staff(dir)?
        .into_iter()
        .find(|s| s.id == id)
        .ok_or_else(|| anyhow!("Internal error: the new employee is missing"))?;
    Ok((view, code))
}

/// Miért nem vehető fel a dolgozó.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AddRefused {
    /// Elérte a `MAX_STAFF` korlátot.
    Full,
    /// Ilyen nevű dolgozó már van (kis- és nagybetű nem számít).
    Exists,
}

/// Felvétel a zár alatt (a név már tisztított). Vissza: (azonosító, kód).
pub(super) fn add_staff_locked(
    dir: &Path,
    name: &str,
    ttl_secs: u64,
) -> Result<std::result::Result<(String, String), AddRefused>> {
    let mut sf = load_staff(dir);
    if sf.staff.len() >= MAX_STAFF {
        return Ok(Err(AddRefused::Full));
    }
    if sf.staff.iter().any(|s| s.name.to_lowercase() == name.to_lowercase()) {
        return Ok(Err(AddRefused::Exists));
    }
    let id = random_hex_id();
    let code = create_enroll_code_locked(dir, ttl_secs, Some(&id))?;
    sf.staff.push(StaffRec {
        id: id.clone(),
        name: name.to_string(),
        created_unix: now_unix(),
        disabled: false,
        mailboxes: Vec::new(),
        approved: Vec::new(),
        role: member_role(),
    });
    save_staff(dir, &sf)?;
    Ok(Ok((id, code)))
}

/// Új kód egy meglévő dolgozónak (új eszköz vagy elveszett eszköz pótlása).
pub fn issue_code(dir: &Path, staff_id: &str, ttl_secs: u64) -> Result<String> {
    let _l = DirLock::acquire(dir)?;
    let sf = load_staff(dir);
    let s = sf
        .staff
        .iter()
        .find(|s| s.id == staff_id)
        .ok_or_else(|| anyhow!("No such employee"))?;
    if s.disabled {
        return Err(anyhow!("The employee is disabled; enable them first"));
    }
    let devices = s.mailboxes.iter().filter(|m| mailbox_exists(dir, m)).count();
    if devices >= MAX_DEVICES {
        return Err(anyhow!("The employee already has {MAX_DEVICES} devices; remove one first"));
    }
    create_enroll_code_locked(dir, ttl_secs, Some(staff_id))
}

/// Letiltás / engedélyezés. Letiltva az összes eszköze úgy viselkedik, mintha nem létezne
/// (belépés, listázás, feltöltés is elutasított); az adatok a lejáratig megmaradnak.
pub fn set_disabled(dir: &Path, staff_id: &str, disabled: bool) -> Result<()> {
    let _l = DirLock::acquire(dir)?;
    set_disabled_locked(dir, staff_id, disabled)
}

fn set_disabled_locked(dir: &Path, staff_id: &str, disabled: bool) -> Result<()> {
    let mut sf = load_staff(dir);
    let s = sf
        .staff
        .iter_mut()
        .find(|s| s.id == staff_id)
        .ok_or_else(|| anyhow!("No such employee"))?;
    s.disabled = disabled;
    for mid in &s.mailboxes {
        if !mailbox_exists(dir, mid) {
            continue;
        }
        let mark = dir.join("mailboxes").join(mid).join(DISABLED_MARK);
        if disabled {
            fs::write(&mark, b"1")?;
        } else if mark.exists() {
            fs::remove_file(&mark)?;
        }
    }
    if disabled {
        // A még fel nem használt kódjai is érvénytelenek.
        let mut ef = load_enroll(dir);
        let before = ef.tokens.len();
        ef.tokens.retain(|t| t.staff_id.as_deref() != Some(staff_id));
        if ef.tokens.len() != before {
            save_enroll(dir, &ef)?;
        }
    }
    save_staff(dir, &sf)
}

/// 3d: szerepkör beállítása (helyben: parancssor, helyi panel). Az előléptetés a könyvtár
/// következő aláírásával hat (új, `admin` szerepű tanúsítvány); a lefokozás azonnal, mert a
/// távoli kapu a `staff.json`-t ÉS a tanúsítványt is nézi.
pub fn set_role(dir: &Path, staff_id: &str, admin: bool) -> Result<()> {
    let _l = DirLock::acquire(dir)?;
    set_role_locked(dir, staff_id, admin)
}

fn set_role_locked(dir: &Path, staff_id: &str, admin: bool) -> Result<()> {
    let mut sf = load_staff(dir);
    let s = sf
        .staff
        .iter_mut()
        .find(|s| s.id == staff_id)
        .ok_or_else(|| anyhow!("No such employee"))?;
    s.role = if admin { ROLE_ADMIN } else { ROLE_MEMBER }.to_string();
    save_staff(dir, &sf)
}

/// 3d: admin-e a dolgozó a `staff.json` szerint (aktív is kell legyen).
pub(super) fn is_admin(dir: &Path, staff_id: &str) -> bool {
    load_staff(dir).staff.iter().any(|s| s.id == staff_id && !s.disabled && s.role == ROLE_ADMIN)
}

/// Dolgozó végleges törlése: a kódjai és a postaládái is törlődnek.
pub fn remove_staff(dir: &Path, staff_id: &str) -> Result<()> {
    let _l = DirLock::acquire(dir)?;
    remove_staff_locked(dir, staff_id)
}

fn remove_staff_locked(dir: &Path, staff_id: &str) -> Result<()> {
    let mut sf = load_staff(dir);
    let pos = sf
        .staff
        .iter()
        .position(|s| s.id == staff_id)
        .ok_or_else(|| anyhow!("No such employee"))?;
    let rec = sf.staff.remove(pos);
    let mut ef = load_enroll(dir);
    ef.tokens.retain(|t| t.staff_id.as_deref() != Some(staff_id));
    save_enroll(dir, &ef)?;
    for mid in &rec.mailboxes {
        if is_hex_id(mid) {
            let _ = fs::remove_dir_all(dir.join("mailboxes").join(mid));
        }
    }
    // 3a: a dolgozó TOTP-titka is megy (a zárat már tartjuk).
    if is_hex_id(staff_id) {
        let _ = fs::remove_file(dir.join("totp").join(format!("{staff_id}.json")));
    }
    save_staff(dir, &sf)
}

// ───────────────────────── 3d-2: távoli módosítások ─────────────────────────

/// Egy dolgozón végzett távoli (admin) módosítás.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RemoteChange {
    SetDisabled(bool),
    Remove,
    SetRole(bool),
    TwoFaReset,
}

/// 3d-2: távoli módosítás a mátrix feltételeivel, egyetlen zár alatt (a helyi panellel párhuzamosan
/// is). A hívó (`actor`) még mindig aktív admin kell legyen; önmagán nem; az utolsó aktív admint nem
/// tilthatja le, nem törölheti, nem fokozhatja le; törölni csak letiltott dolgozót lehet.
/// Vissza: `Ok(Err(kód))` elutasításnál (semmi nem változott).
pub(super) fn remote_change(
    dir: &Path,
    actor: &str,
    target: &str,
    change: RemoteChange,
) -> Result<std::result::Result<(), &'static str>> {
    if !is_hex_id(target) {
        return Ok(Err(E_BAD_REQUEST));
    }
    let _l = DirLock::acquire(dir)?;
    let sf = load_staff(dir);
    let active_admin = |s: &StaffRec| !s.disabled && s.role == ROLE_ADMIN;
    if !sf.staff.iter().any(|s| s.id == actor && active_admin(s)) {
        return Ok(Err(E_UNAUTHORIZED));
    }
    let Some(t) = sf.staff.iter().find(|s| s.id == target) else {
        return Ok(Err(E_NOT_FOUND));
    };
    if target == actor {
        return Ok(Err(E_ADMIN_SELF));
    }
    // Mélységi védelem: mivel a hívó maga is aktív admin és önmagán nem módosíthat, a cél ide érve
    // nem lehet az utolsó; ha mégis (pl. párhuzamos helyi módosítás), elutasítjuk.
    if removes_last_admin(&sf.staff, target, change) {
        return Ok(Err(E_ADMIN_LAST));
    }
    match change {
        RemoteChange::SetDisabled(d) => set_disabled_locked(dir, target, d)?,
        RemoteChange::Remove => {
            if !t.disabled {
                return Ok(Err(E_ADMIN_NOT_DISABLED));
            }
            remove_staff_locked(dir, target)?
        }
        RemoteChange::SetRole(a) => set_role_locked(dir, target, a)?,
        RemoteChange::TwoFaReset => {
            super::twofa::reset_locked(dir, target)?;
        }
    }
    Ok(Ok(()))
}

/// Az utolsó aktív admint venné-e el a módosítás (letiltás, törlés, lefokozás).
fn removes_last_admin(staff: &[StaffRec], target: &str, change: RemoteChange) -> bool {
    let active_admin = |s: &StaffRec| !s.disabled && s.role == ROLE_ADMIN;
    let takes = matches!(change, RemoteChange::SetDisabled(true) | RemoteChange::Remove | RemoteChange::SetRole(false));
    takes
        && staff.iter().any(|s| s.id == target && active_admin(s))
        && !staff.iter().any(|s| s.id != target && active_admin(s))
}

/// 3d-2: új kód távolról. Az aktív dolgozó korábbi, fel nem használt kódjai érvénytelenek lesznek
/// (egyszerre egy él). Vissza: (név, kód, lejárat).
pub(super) fn remote_issue_code(
    dir: &Path,
    staff_id: &str,
    ttl_secs: u64,
) -> Result<std::result::Result<(String, String, u64), &'static str>> {
    if !is_hex_id(staff_id) {
        return Ok(Err(E_BAD_REQUEST));
    }
    let _l = DirLock::acquire(dir)?;
    let sf = load_staff(dir);
    let Some(s) = sf.staff.iter().find(|s| s.id == staff_id) else {
        return Ok(Err(E_NOT_FOUND));
    };
    if s.disabled {
        return Ok(Err(E_ADMIN_TARGET_DISABLED));
    }
    if s.mailboxes.iter().filter(|m| mailbox_exists(dir, m)).count() >= MAX_DEVICES {
        return Ok(Err(E_QUOTA));
    }
    let mut ef = load_enroll(dir);
    let before = ef.tokens.len();
    ef.tokens.retain(|t| t.staff_id.as_deref() != Some(staff_id));
    if ef.tokens.len() != before {
        save_enroll(dir, &ef)?;
    }
    let code = create_enroll_code_locked(dir, ttl_secs, Some(staff_id))?;
    Ok(Ok((s.name.clone(), code, code_expires(ttl_secs))))
}

/// Egy `ttl_secs` élettartamú kód lejárata (ugyanaz a korlát, mint a kiadásnál).
pub(super) fn code_expires(ttl_secs: u64) -> u64 {
    now_unix() + ttl_secs.clamp(60, 30 * DAY_SECS)
}

/// Dolgozó keresése azonosító (vagy annak egyértelmű előtagja) vagy pontos név alapján.
pub fn find_staff(dir: &Path, key: &str) -> Result<StaffView> {
    let key = key.trim();
    let all = list_staff(dir)?;
    if let Some(s) = all.iter().find(|s| s.name.to_lowercase() == key.to_lowercase()) {
        return Ok(s.clone());
    }
    if key.is_empty() {
        return Err(anyhow!("employee name or id required"));
    }
    let by_id: Vec<&StaffView> = all.iter().filter(|s| s.id.starts_with(key)).collect();
    if by_id.len() == 1 {
        return Ok(by_id[0].clone());
    }
    if by_id.len() > 1 {
        return Err(anyhow!("\"{key}\" is ambiguous; give a longer id"));
    }
    // Egyértelmű névrészlet (kis/nagybetű nélkül), pl. "anna".
    let kl = key.to_lowercase();
    let by_name: Vec<&StaffView> = all.iter().filter(|s| s.name.to_lowercase().contains(&kl)).collect();
    match by_name.len() {
        1 => Ok(by_name[0].clone()),
        0 => Err(anyhow!("No employee matches \"{key}\"")),
        _ => Err(anyhow!("\"{key}\" matches several employees; give the full name or the id")),
    }
}

// ───────────────────────── Belső segédek (szerver és admin) ─────────────────────────

/// Kódkiadás a zár megtartásával (a hívó már megszerezte a `DirLock`-ot).
pub(super) fn create_enroll_code_locked(dir: &Path, ttl_secs: u64, staff_id: Option<&str>) -> Result<String> {
    let ctx = CodeCtx::load(dir, staff_id.is_some())?;
    let mut ef = load_enroll(dir);
    ef.tokens.retain(|t| t.expires_unix > now_unix());
    let limit = if staff_id.is_some() { MAX_OPEN_STAFF_CODES } else { 32 };
    if ef.tokens.len() >= limit {
        return Err(anyhow!("Too many unused enrollment codes; wait for them to expire"));
    }
    let (rec, code) = ctx.make(ttl_secs, staff_id)?;
    ef.tokens.push(rec);
    save_enroll(dir, &ef)?;
    Ok(code)
}

/// A kódokhoz kellő szerveradatok, egyszer betöltve (a 3f-1 import kötegenként egyszer tölti be).
pub(super) struct CodeCtx {
    addr: String,
    pins: Vec<String>,
    org_fp: Option<String>,
}

impl CodeCtx {
    /// Dolgozói kód vállalati szerveren: a cégkulcs ujjlenyomata is belekerül (a kliens ezt
    /// rögzíti). Sérült cégkulcs-fájlnál nem adunk ki kódot (fail closed).
    pub(super) fn load(dir: &Path, staff: bool) -> Result<CodeCtx> {
        let settings = load_settings(dir)?;
        let pins = server_pins(dir)?;
        let org_fp = if staff { super::org::org_fingerprint(dir)? } else { None };
        Ok(CodeCtx { addr: settings.public_addr, pins, org_fp })
    }

    /// Egy új kód és a hozzá tartozó `enroll.json`-rekord (a kód csak hash-ként kerül a lemezre).
    pub(super) fn make(&self, ttl_secs: u64, staff_id: Option<&str>) -> Result<(EnrollRec, String)> {
        let token = new_token();
        let expires = code_expires(ttl_secs);
        let org_fp = if staff_id.is_some() { self.org_fp.clone() } else { None };
        let code = ServerCode {
            v: if org_fp.is_some() { 2 } else { 1 },
            addr: self.addr.clone(),
            pins: self.pins.clone(),
            enroll_token_b64: encode_b64url(&token),
            expires_unix: expires,
            org_fp,
        }
        .encode()?;
        let rec = EnrollRec {
            hash_hex: hex_encode(&token_hash(&token)),
            expires_unix: expires,
            staff_id: staff_id.map(str::to_string),
        };
        Ok((rec, code))
    }
}

/// A szerver hívja a beléptetéskor (a `DirLock` megvan): szabad-e ehhez a dolgozóhoz újabb
/// postaládát létrehozni?
pub(super) fn may_enroll(dir: &Path, staff_id: &str) -> bool {
    let sf = load_staff(dir);
    match sf.staff.iter().find(|s| s.id == staff_id) {
        Some(s) => {
            !s.disabled && s.mailboxes.iter().filter(|m| mailbox_exists(dir, m)).count() < MAX_DEVICES
        }
        None => false,
    }
}

/// A szerver hívja a sikeres beléptetés után (a `DirLock` megvan).
pub(super) fn link_mailbox(dir: &Path, staff_id: &str, mid: &str) -> Result<()> {
    let mut sf = load_staff(dir);
    if let Some(s) = sf.staff.iter_mut().find(|s| s.id == staff_id) {
        s.mailboxes.push(mid.to_string());
        save_staff(dir, &sf)?;
    }
    Ok(())
}

// ───────────────────────── Vállalati mód, 2. fázis (a `server::org` modulnak) ─────────────────────────

/// Egy dolgozó egy eszköze (postaládája) a cégkönyvtár szempontjából.
#[derive(Clone, Debug)]
pub(super) struct StaffDevice {
    pub staff_id: String,
    pub name: String,
    pub staff_disabled: bool,
    pub mailbox_id: String,
    /// A jóváhagyott identitás ujjlenyomata és ideje, ha van.
    pub approved: Option<(String, u64)>,
    /// 3d: admin szerepkör a `staff.json`-ban.
    pub admin: bool,
}

/// Az összes dolgozó összes létező postaládája.
pub(super) fn staff_devices(dir: &Path) -> Vec<StaffDevice> {
    let sf = load_staff(dir);
    let mut v = Vec::new();
    for s in &sf.staff {
        for mid in s.mailboxes.iter().filter(|m| mailbox_exists(dir, m)) {
            v.push(StaffDevice {
                staff_id: s.id.clone(),
                name: s.name.clone(),
                staff_disabled: s.disabled || mailbox_is_disabled(dir, mid),
                admin: s.role == ROLE_ADMIN,
                mailbox_id: mid.clone(),
                approved: s
                    .approved
                    .iter()
                    .find(|a| &a.mailbox_id == mid)
                    .map(|a| (a.fingerprint.clone(), a.approved_unix)),
            });
        }
    }
    v
}

/// Aktív (nem letiltott) dolgozó postaládája-e? Vissza: (dolgozó azonosító, név).
pub(super) fn active_member(dir: &Path, mid: &str) -> Option<(String, String)> {
    if !mailbox_exists(dir, mid) || mailbox_is_disabled(dir, mid) {
        return None;
    }
    let sf = load_staff(dir);
    sf.staff
        .iter()
        .find(|s| !s.disabled && s.mailboxes.iter().any(|m| m == mid))
        .map(|s| (s.id.clone(), s.name.clone()))
}

/// Egy eszköz identitásának jóváhagyása (a hívó tartja a `DirLock`-ot).
pub(super) fn set_approval_locked(dir: &Path, mid: &str, fingerprint: &str) -> Result<()> {
    let mut sf = load_staff(dir);
    let s = sf
        .staff
        .iter_mut()
        .find(|s| s.mailboxes.iter().any(|m| m == mid))
        .ok_or_else(|| anyhow!("This device does not belong to an employee"))?;
    if s.disabled {
        return Err(anyhow!("The employee is disabled; enable them first"));
    }
    s.approved.retain(|a| a.mailbox_id != mid);
    s.approved.push(ApprovedDevice {
        mailbox_id: mid.to_string(),
        fingerprint: fingerprint.to_string(),
        approved_unix: now_unix(),
    });
    // A már nem létező postaládák jóváhagyásai feleslegesek.
    let live: Vec<String> = s.mailboxes.iter().filter(|m| mailbox_exists(dir, m)).cloned().collect();
    s.approved.retain(|a| live.contains(&a.mailbox_id));
    save_staff(dir, &sf)
}

/// Egy eszköz jóváhagyásának visszavonása (a tanúsítványa a következő aláíráskor a
/// visszavonási listára kerül). A dolgozó többi eszköze érintetlen.
pub(super) fn remove_approval_locked(dir: &Path, mid: &str) -> Result<()> {
    let mut sf = load_staff(dir);
    let s = sf
        .staff
        .iter_mut()
        .find(|s| s.mailboxes.iter().any(|m| m == mid))
        .ok_or_else(|| anyhow!("This device does not belong to an employee"))?;
    let before = s.approved.len();
    s.approved.retain(|a| a.mailbox_id != mid);
    if s.approved.len() == before {
        return Err(anyhow!("This device is not approved"));
    }
    save_staff(dir, &sf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("2bs-staff-{tag}-{}", random_hex_id()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn names_are_validated() {
        assert_eq!(clean_name("  Kiss Anna ").unwrap(), "Kiss Anna");
        assert!(clean_name("").is_err());
        assert!(clean_name("   ").is_err());
        assert!(clean_name(&"x".repeat(65)).is_err());
        assert!(clean_name("a\nb").is_err());
        assert!(clean_name("Élő Ödön").is_ok());
    }

    #[test]
    fn remote_change_guards_self_last_admin_and_actor() {
        let rec = |id: &str, role: &str, disabled: bool| StaffRec {
            id: id.repeat(32),
            name: id.to_uppercase(),
            created_unix: 1,
            disabled,
            mailboxes: Vec::new(),
            approved: Vec::new(),
            role: role.to_string(),
        };
        let (a, b, c) = ("a".repeat(32), "b".repeat(32), "c".repeat(32));
        // egyetlen aktív admin: letiltás, törlés, lefokozás elvenné; előléptetés, 2FA, visszaengedés nem
        let one = vec![rec("a", ROLE_ADMIN, false), rec("b", ROLE_MEMBER, false), rec("c", ROLE_ADMIN, true)];
        for ch in [RemoteChange::SetDisabled(true), RemoteChange::Remove, RemoteChange::SetRole(false)] {
            assert!(removes_last_admin(&one, &a, ch), "{ch:?}");
            assert!(!removes_last_admin(&one, &b, ch), "a member is never the last admin: {ch:?}");
            assert!(!removes_last_admin(&one, &c, ch), "a disabled admin is not active: {ch:?}");
        }
        for ch in [RemoteChange::SetDisabled(false), RemoteChange::SetRole(true), RemoteChange::TwoFaReset] {
            assert!(!removes_last_admin(&one, &a, ch), "{ch:?}");
        }
        // két aktív admin: egyik sem az utolsó
        let two = vec![rec("a", ROLE_ADMIN, false), rec("b", ROLE_ADMIN, false)];
        assert!(!removes_last_admin(&two, &a, RemoteChange::Remove));

        // a teljes út a fájlokkal: önmagán nem, nem-admin hívó nem, ismeretlen cél nem
        let d = tmp("remote");
        save_staff(&d, &StaffFile { staff: two.clone() }).unwrap();
        assert_eq!(remote_change(&d, &a, &a, RemoteChange::SetDisabled(true)).unwrap(), Err(E_ADMIN_SELF));
        assert_eq!(remote_change(&d, &c, &a, RemoteChange::SetDisabled(true)).unwrap(), Err(E_UNAUTHORIZED));
        assert_eq!(remote_change(&d, &a, &c, RemoteChange::SetDisabled(true)).unwrap(), Err(E_NOT_FOUND));
        assert_eq!(remote_change(&d, &a, "x", RemoteChange::Remove).unwrap(), Err(E_BAD_REQUEST));
        assert_eq!(remote_change(&d, &a, &b, RemoteChange::Remove).unwrap(), Err(E_ADMIN_NOT_DISABLED));
        assert_eq!(remote_change(&d, &a, &b, RemoteChange::SetRole(false)).unwrap(), Ok(()));
        // b most member: a lefokozott b már nem hívhat
        assert_eq!(remote_change(&d, &b, &a, RemoteChange::SetRole(false)).unwrap(), Err(E_UNAUTHORIZED));
        assert!(load_staff(&d).staff.iter().any(|s| s.id == a && s.role == ROLE_ADMIN));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn lock_is_exclusive_and_released() {
        let d = tmp("lock");
        let a = DirLock::acquire(&d).unwrap();
        assert!(d.join(LOCK_FILE).exists());
        drop(a);
        assert!(!d.join(LOCK_FILE).exists());
        let _b = DirLock::acquire(&d).unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn access_denied_counts_as_a_just_released_lock_only_on_windows() {
        use std::io::ErrorKind::*;
        assert!(lock_just_released(PermissionDenied, true));
        assert!(!lock_just_released(PermissionDenied, false), "unix: a real permission error");
        for k in [AlreadyExists, NotFound, Other] {
            assert!(!lock_just_released(k, true) && !lock_just_released(k, false), "{k:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn unwritable_directory_fails_at_once_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("ro");
        fs::create_dir(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o500)).unwrap();
        // root mindenhova írhat: akkor a helyzet nem állítható elő.
        if fs::write(d.join("probe"), b"x").is_ok() {
            return;
        }
        // Azonnali, valódi hiba („busy” lenne, ha a 400 körös várakozás futott volna végig).
        let e = format!("{:#}", DirLock::acquire(&d).err().unwrap());
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(e.contains("Cannot lock the data directory") && e.contains("denied"), "{e}");
    }

    #[test]
    fn stale_lock_is_broken() {
        let d = tmp("stale");
        fs::write(d.join(LOCK_FILE), "999").unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        let f = fs::OpenOptions::new().write(true).open(d.join(LOCK_FILE)).unwrap();
        f.set_modified(old).ok();
        drop(f);
        // Ha a platform nem engedi az idő átállítását, a teszt csak a zár nélküli utat nézi.
        if fs::metadata(d.join(LOCK_FILE)).unwrap().modified().unwrap().elapsed().unwrap().as_secs() > 20 {
            let _l = DirLock::acquire(&d).unwrap();
        }
        let _ = fs::remove_dir_all(&d);
    }

    fn init_dir(tag: &str) -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let data = d.path().join(tag);
        init(&data, "127.0.0.1:0", "127.0.0.1:7443", None).unwrap();
        (d, data)
    }

    #[test]
    fn registry_rules_without_network() {
        let (_d, data) = init_dir("srv");
        assert!(list_staff(&data).unwrap().is_empty());
        let (a, code) = add_staff(&data, " Kiss Anna ", 3600).unwrap();
        assert_eq!(a.name, "Kiss Anna");
        assert_eq!(a.status(), "waiting for enrolment");
        assert!(code.starts_with("2bsrv1:"));
        // a kód csak hash-ként van a lemezen
        let raw = fs::read_to_string(data.join("enroll.json")).unwrap();
        let tok = ServerCode::decode(&code).unwrap().enroll_token_b64;
        assert!(!raw.contains(&tok));
        assert!(raw.contains(&a.id));
        // név ismétlődés (kis/nagybetű nélkül) és érvénytelen nevek
        assert!(add_staff(&data, "kiss anna", 3600).is_err());
        assert!(add_staff(&data, "", 3600).is_err());
        // keresés névvel, azonosítóval és előtaggal
        assert_eq!(find_staff(&data, "KISS ANNA").unwrap().id, a.id);
        assert_eq!(find_staff(&data, &a.id[..6]).unwrap().id, a.id);
        assert!(find_staff(&data, "nincs ilyen").is_err());
        assert_eq!(find_staff(&data, "anna").unwrap().id, a.id);
        assert!(find_staff(&data, "").is_err());
        // letiltás: a nyitott kódok is érvénytelenek, új kód nem adható
        set_disabled(&data, &a.id, true).unwrap();
        assert!(!fs::read_to_string(data.join("enroll.json")).unwrap().contains(&a.id));
        assert!(issue_code(&data, &a.id, 3600).is_err());
        assert!(!may_enroll(&data, &a.id));
        set_disabled(&data, &a.id, false).unwrap();
        assert!(issue_code(&data, &a.id, 3600).is_ok());
        assert!(may_enroll(&data, &a.id));
        assert!(!may_enroll(&data, &"0".repeat(32)));
        // törlés
        remove_staff(&data, &a.id).unwrap();
        assert!(list_staff(&data).unwrap().is_empty());
        assert!(remove_staff(&data, &a.id).is_err());
        // a sima (dolgozó nélküli) kódkiadás továbbra is működik
        assert!(create_enroll_code(&data, 3600).is_ok());
    }

    #[test]
    fn device_limit_is_enforced() {
        let (_d, data) = init_dir("srv");
        let (a, _) = add_staff(&data, "Nagy Béla", 3600).unwrap();
        // 5 létező postaláda hozzákötve
        for _ in 0..MAX_DEVICES {
            let mid = random_hex_id();
            fs::create_dir_all(data.join("mailboxes").join(&mid)).unwrap();
            fs::write(data.join("mailboxes").join(&mid).join("mailbox.json"), b"{}").unwrap();
            let _l = DirLock::acquire(&data).unwrap();
            link_mailbox(&data, &a.id, &mid).unwrap();
        }
        assert_eq!(list_staff(&data).unwrap()[0].devices, MAX_DEVICES);
        assert!(issue_code(&data, &a.id, 3600).is_err());
        assert!(!may_enroll(&data, &a.id));
    }

    #[test]
    fn staff_lifecycle_through_a_real_server() {
        use crate::mailbox::{connect_with_server_code, Inbox};
        use crate::phase0_tests::{keystore_available, KEYSTORE_LOCK};
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let (_d, data) = init_dir("srv");
        let srv = start(&data, Some("127.0.0.1:0")).unwrap();
        let real = |code: &str| -> String {
            let c = ServerCode::decode(code).unwrap();
            ServerCode {
                v: 1,
                addr: format!("127.0.0.1:{}", srv.addr.port()),
                pins: srv.pins.clone(),
                enroll_token_b64: c.enroll_token_b64,
                expires_unix: c.expires_unix,
                org_fp: None,
            }
            .encode()
            .unwrap()
        };
        let (anna, code) = add_staff(&data, "Kiss Anna", 3600).unwrap();
        let dev = tempfile::tempdir().unwrap();
        connect_with_server_code(dev.path(), &real(&code)).unwrap();
        // egyszer használatos
        let dev_b = tempfile::tempdir().unwrap();
        assert!(connect_with_server_code(dev_b.path(), &real(&code)).is_err());
        let v = list_staff(&data).unwrap();
        assert_eq!((v[0].status(), v[0].devices), ("active", 1));
        assert!(Inbox::open(dev.path()).and_then(|mut i| i.list()).is_ok());

        // letiltva: a postaláda úgy viselkedik, mintha nem lenne
        set_disabled(&data, &anna.id, true).unwrap();
        assert!(Inbox::open(dev.path()).and_then(|mut i| i.list()).is_err());
        set_disabled(&data, &anna.id, false).unwrap();
        assert!(Inbox::open(dev.path()).and_then(|mut i| i.list()).is_ok());

        // második eszköz új kóddal; letiltott dolgozóhoz kiadott kód nem használható
        let code2 = issue_code(&data, &anna.id, 3600).unwrap();
        set_disabled(&data, &anna.id, true).unwrap();
        assert!(connect_with_server_code(dev_b.path(), &real(&code2)).is_err());
        set_disabled(&data, &anna.id, false).unwrap();
        let code3 = issue_code(&data, &anna.id, 3600).unwrap();
        connect_with_server_code(dev_b.path(), &real(&code3)).unwrap();
        assert_eq!(list_staff(&data).unwrap()[0].devices, 2);

        // törlés: mindkét postaláda megszűnik
        remove_staff(&data, &anna.id).unwrap();
        assert!(Inbox::open(dev.path()).and_then(|mut i| i.list()).is_err());
        assert!(Inbox::open(dev_b.path()).and_then(|mut i| i.list()).is_err());
        assert!(list_staff(&data).unwrap().is_empty());
        srv.stop();
    }
}
