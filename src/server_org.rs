//! Vállalati mód, 2. fázis, szerveroldal: gyökérkulcs, identitás-igénylések, jóváhagyás,
//! tanúsítványkiadás és az aláírt címtár-pillanatkép.
//!
//! A `server.rs` gyermekmodulja (`#[path = "server_org.rs"] pub mod org;`).
//!
//! * `org.key.json`: a gyökérkulcs, admin jelszóval titkosítva. A futó szerver soha nem oldja
//!   fel; csak az admin műveletek (jóváhagyás, visszavonás, újraaláírás) kérik a jelszót.
//! * `mailboxes/<id>/identity.json`: a dolgozó eszközéről beküldött, aláírt igénylés.
//! * `staff.json` → `approved`: melyik postaládához melyik identitást hagyta jóvá az admin.
//! * `directory.json`: az aláírt pillanatkép (tanúsítványok + visszavonási lista); a szerver
//!   csak kiszolgálja, nem módosítja.
//!
//! Az admin műveletek a jóváhagyásokból számolják ki a kívánt állapotot, és a meglévő
//! pillanatképhez képest tervet készítenek: mely tanúsítvány marad, mely új (új eszköz,
//! megújítás, névváltozás), és mely kerül a visszavonási listára (okkal). A letiltás a
//! jelszó nélkül is azonnal hat a szerveren; a visszavonás a következő aláíráskor kerül a
//! pillanatképbe („aláírásra vár”).
//!
//! 3c: `policy.json`, az aláírt házirend (`org::policy`). Az admin írja alá (`org policy set`,
//! admin felület); a könyvtár minden újraaláírása a házirendet is újraaláírja (új változat, friss
//! kiadási idő), így a kliensek elavulás-jelzése a házirend visszatartása ellen is véd. A futó
//! szerver csak beolvassa, a saját gyökerével ellenőrzi ([`PolicyCache`]).

use super::*;
use crate::org::{
    self as o, IdentityClaim, OrgCert, OrgKeyFile, OrgPublicKey, OrgSigner, RevokedCert, SignedCert,
    TrustAnchor, VerifiedSnapshot, CERT_RENEW_BEFORE_SECS, DEFAULT_MAX_DIRECTORY_AGE_SECS,
    MAX_CLAIM_BYTES, MAX_DIRECTORY_BYTES, ROLE_ADMIN, ROLE_MEMBER,
};
use crate::org::policy::{self as pol, PolicySettings, VerifiedPolicy};
use std::collections::HashMap;
use std::time::SystemTime;

const ORG_KEY_FILE: &str = "org.key.json";
/// 3d: a gyökérkulcs nyilvános fele külön fájlban. Ebből ellenőriz a szerver, ha a titkos kulcs
/// (`org.key.json`) már csak az admin gépén van (távoli mód).
const ORG_PUB_FILE: &str = "org.pub.json";
const POLICY_FILE: &str = "policy.json";
/// A valaha kiadott legnagyobb házirend-változat (decimális szám). Ha a `policy.json` eltűnik vagy
/// sérül, a változatszám akkor sem eshet vissza (a kliensek visszagörgetésnek vennék).
const POLICY_HWM_FILE: &str = "policy.version";
const DIRECTORY_FILE: &str = "directory.json";
const CLAIM_FILE: &str = "identity.json";

fn read_limited(path: &Path, max: u64) -> Result<Option<Vec<u8>>> {
    match fs::metadata(path) {
        Ok(m) if m.len() > max => Err(anyhow!("{} is too large", path.display())),
        Ok(_) => Ok(Some(fs::read(path)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!("Cannot read {}: {e}", path.display())),
    }
}

fn load_key_file(dir: &Path) -> Result<Option<OrgKeyFile>> {
    let Some(data) = read_limited(&dir.join(ORG_KEY_FILE), 64 * 1024)? else {
        return Ok(None);
    };
    let f: OrgKeyFile = serde_json::from_slice(&data)
        .map_err(|_| anyhow!("{ORG_KEY_FILE} is damaged; refusing to continue"))?;
    f.public.fingerprint()?;
    Ok(Some(f))
}

fn load_pub_file(dir: &Path) -> Result<Option<OrgPublicKey>> {
    let Some(data) = read_limited(&dir.join(ORG_PUB_FILE), 64 * 1024)? else {
        return Ok(None);
    };
    let p: OrgPublicKey = serde_json::from_slice(&data)
        .map_err(|_| anyhow!("{ORG_PUB_FILE} is damaged; refusing to continue"))?;
    p.fingerprint()?;
    Ok(Some(p))
}

fn write_pub_file(dir: &Path, public: &OrgPublicKey) -> Result<()> {
    write_file_atomic(&dir.join(ORG_PUB_FILE), &serde_json::to_vec_pretty(public)?)
}

/// A gyökérkulcs publikus fele, ha a szerver vállalati módban van: a titkos kulcsfájlból, vagy
/// (ha az már nincs a szerveren) az `org.pub.json`-ból. Ha mindkettő megvan, egyezniük kell
/// (különben hiba: fail closed).
pub fn org_public(dir: &Path) -> Result<Option<OrgPublicKey>> {
    match (load_key_file(dir)?, load_pub_file(dir)?) {
        (Some(k), Some(p)) if k.public != p => {
            Err(anyhow!("{ORG_KEY_FILE} and {ORG_PUB_FILE} name different keys; refusing to continue"))
        }
        (Some(k), _) => Ok(Some(k.public)),
        (None, p) => Ok(p),
    }
}

/// 3d: a titkos gyökérkulcs a szerver adatkönyvtárában van-e (távoli módban nem lehet).
pub fn key_on_server(dir: &Path) -> bool {
    dir.join(ORG_KEY_FILE).exists()
}

/// Honnan jön a titkos gyökérkulcs egy aláíráshoz.
#[derive(Clone, Copy, Debug)]
pub enum OrgKeySource<'a> {
    /// A szerver adatkönyvtárából (`org.key.json`, helyi panel).
    Server,
    /// Egy kiexportált kulcsfájlból (az admin gépén; `--org-key FÁJL`).
    File(&'a Path),
}

fn load_key_at(path: &Path) -> Result<OrgKeyFile> {
    let data = read_limited(path, 64 * 1024)?
        .ok_or_else(|| anyhow!("The organisation key file {} does not exist", path.display()))?;
    let f: OrgKeyFile = serde_json::from_slice(&data)
        .map_err(|_| anyhow!("{} is not an organisation key file", path.display()))?;
    f.public.fingerprint()?;
    Ok(f)
}

/// A kulcsfájl a forrásból; külső fájlnál ellenőrzi, hogy ennek a szervernek a kulcsa.
fn key_from(dir: &Path, src: OrgKeySource) -> Result<OrgKeyFile> {
    match src {
        OrgKeySource::Server => load_key_file(dir)?.ok_or_else(|| {
            if load_pub_file(dir).ok().flatten().is_some() {
                anyhow!("The organisation key is not on this server; give the exported key file (--org-key FILE)")
            } else {
                anyhow!("This server has no organisation key yet (run `org init` first)")
            }
        }),
        OrgKeySource::File(path) => {
            let f = load_key_at(path)?;
            let own = org_public(dir)?.ok_or_else(|| anyhow!("This server has no organisation key yet"))?;
            if f.public != own {
                return Err(anyhow!("{} is not this organisation's key", path.display()));
            }
            Ok(f)
        }
    }
}

/// A gyökérkulcs ujjlenyomata (ez kerül a dolgozói csatlakozási kódokba).
pub fn org_fingerprint(dir: &Path) -> Result<Option<String>> {
    org_public(dir)?.map(|p| p.fingerprint()).transpose()
}

/// Gyökérkulcs létrehozása. Meglévőt soha nem ír felül. A jelszó erősségét a hívó ellenőrzi.
/// Vissza: a gyökérkulcs ujjlenyomata.
pub fn init_org(dir: &Path, password: &[u8]) -> Result<String> {
    load_settings(dir)?;
    let _l = staff::DirLock::acquire(dir)?;
    if dir.join(ORG_KEY_FILE).exists() {
        return Err(anyhow!("This server already has an organisation key"));
    }
    if load_pub_file(dir)?.is_some() {
        return Err(anyhow!("This server already has an organisation key (kept on the admin's computer)"));
    }
    let f = o::create_org_key(password)?;
    let fp = f.public.fingerprint()?;
    write_file_atomic_new(&dir.join(ORG_KEY_FILE), &serde_json::to_vec_pretty(&f)?)?;
    write_pub_file(dir, &f.public)?;
    Ok(fp)
}

fn unlock(dir: &Path, password: &[u8]) -> Result<OrgSigner> {
    unlock_from(dir, OrgKeySource::Server, password)
}

fn unlock_from(dir: &Path, src: OrgKeySource, password: &[u8]) -> Result<OrgSigner> {
    o::unlock_org_key(&key_from(dir, src)?, password)
}

/// Ellenőrzi az admin jelszót (pl. a felület a feloldás előtt).
pub fn check_password(dir: &Path, password: &[u8]) -> Result<()> {
    unlock(dir, password).map(|_| ())
}

/// Ellenőrzi az admin jelszót egy adott kulcsforrással.
pub fn check_password_with(dir: &Path, src: OrgKeySource, password: &[u8]) -> Result<()> {
    unlock_from(dir, src, password).map(|_| ())
}

// ───────────────────────── 3d: a kulcs helye (export, eltávolítás, jelszócsere) ─────────────────────────

fn write_new_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("Cannot create {} (it must not exist yet)", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

/// A (jelszóval titkosított) kulcsfájl másolata az admin gépére. A jelszót ellenőrzi (a másolat
/// biztosan feloldható); az erősségét a hívó ellenőrzi ([`crate::check_admin_password_strength`]).
/// Meglévő fájlt nem ír felül. Közben megírja az `org.pub.json`-t is (a kulcs eltávolítása után
/// ebből ellenőriz a szerver). Vissza: az ujjlenyomat.
pub fn export_key(dir: &Path, password: &[u8], out: &Path) -> Result<String> {
    let _l = staff::DirLock::acquire(dir)?;
    let f = load_key_file(dir)?.ok_or_else(|| anyhow!("The organisation key is not on this server"))?;
    let signer = o::unlock_org_key(&f, password)?;
    write_pub_file(dir, &f.public)?;
    write_new_private(out, &serde_json::to_vec_pretty(&f)?)?;
    // Visszaolvasás: a kiírt fájl ugyanaz a kulcs, és ugyanazzal a jelszóval nyílik.
    let back = load_key_at(out)?;
    o::unlock_org_key(&back, password).context("Self-check of the exported key failed")?;
    Ok(signer.fingerprint)
}

/// A titkos kulcs eltávolítása a szerverről (távoli mód előfeltétele). Csak ha az `exported`
/// fájl ugyanez a kulcs, és a jelszóval feloldható: így nem lehet véletlenül elveszíteni. A
/// nyilvános fél (`org.pub.json`) marad. Vissza: az ujjlenyomat.
pub fn remove_key_from_server(dir: &Path, exported: &Path, password: &[u8]) -> Result<String> {
    let _l = staff::DirLock::acquire(dir)?;
    let f = load_key_file(dir)?.ok_or_else(|| anyhow!("The organisation key is not on this server"))?;
    let copy = load_key_at(exported)?;
    if copy.public != f.public {
        return Err(anyhow!("{} is a different key; refusing to remove this server's key", exported.display()));
    }
    let signer = o::unlock_org_key(&copy, password).context("The exported copy cannot be opened with this password")?;
    write_pub_file(dir, &f.public)?;
    fs::remove_file(dir.join(ORG_KEY_FILE)).context("Cannot remove the organisation key")?;
    Ok(signer.fingerprint)
}

/// A kulcsfájl jelszavának cseréje (a szerveren vagy egy kiexportált fájlban). Az új jelszó
/// erősségét a hívó ellenőrzi.
pub fn change_key_password(dir: &Path, src: OrgKeySource, old: &[u8], new: &[u8]) -> Result<()> {
    let _l = staff::DirLock::acquire(dir)?;
    let f = key_from(dir, src)?;
    let next = o::rewrap_org_key(&f, old, new)?;
    let bytes = serde_json::to_vec_pretty(&next)?;
    match src {
        OrgKeySource::Server => write_file_atomic(&dir.join(ORG_KEY_FILE), &bytes),
        OrgKeySource::File(path) => write_file_atomic(path, &bytes),
    }
}

// ───────────────────────── Igénylések ─────────────────────────

fn claim_path(dir: &Path, mid: &str) -> PathBuf {
    dir.join("mailboxes").join(mid).join(CLAIM_FILE)
}

/// A postaláda ellenőrzött igénylése és az identitás ujjlenyomata.
fn load_claim(dir: &Path, mid: &str) -> Option<(IdentityClaim, String)> {
    if !is_hex_id(mid) {
        return None;
    }
    let data = read_limited(&claim_path(dir, mid), MAX_CLAIM_BYTES).ok()??;
    let claim = IdentityClaim::parse(&data).ok()?;
    if claim.mailbox_id != mid {
        return None;
    }
    let fp = claim.verify().ok()?;
    Some((claim, fp))
}

/// A szerver hívja (`SubmitIdentity`): az igénylés eltárolása. Vissza: hibakód, ha elutasítva.
pub(super) fn store_claim(dir: &Path, mid: &str, body: &[u8]) -> Result<Option<&'static str>> {
    if org_public(dir)?.is_none() {
        return Ok(Some(E_NOT_FOUND));
    }
    if staff::active_member(dir, mid).is_none() {
        return Ok(Some(E_UNAUTHORIZED));
    }
    let Ok(claim) = IdentityClaim::parse(body) else {
        return Ok(Some(E_BAD_REQUEST));
    };
    if claim.mailbox_id != mid || claim.verify().is_err() {
        return Ok(Some(E_BAD_REQUEST));
    }
    write_file_atomic(&claim_path(dir, mid), body)?;
    Ok(None)
}

// ───────────────────────── Kiszolgálás ─────────────────────────

/// Az aláírt pillanatkép bájtjai (a szerver így adja ki).
pub(super) fn directory_bytes(dir: &Path) -> Result<Option<Vec<u8>>> {
    read_limited(&dir.join(DIRECTORY_FILE), MAX_DIRECTORY_BYTES)
}

/// A kiadott pillanatkép változatszáma (ellenőrzés nélkül, a `since` összevetéséhez).
pub(super) fn snapshot_version(bytes: &[u8]) -> Option<u64> {
    o::peek_snapshot(bytes).ok().map(|b| b.version)
}

/// Egy dolgozó tanúsítványai a kiadott pillanatképből (`DirGet`). A kliens ellenőrzi őket.
pub(super) fn staff_certs(dir: &Path, staff_id: &str) -> Result<Vec<SignedCert>> {
    let Some(bytes) = directory_bytes(dir)? else { return Ok(Vec::new()) };
    let body = o::peek_snapshot(&bytes)?;
    Ok(body
        .certs
        .into_iter()
        .filter(|sc| {
            serde_json::from_str::<OrgCert>(&sc.cert)
                .map(|c| c.staff_id == staff_id)
                .unwrap_or(false)
        })
        .collect())
}

// ───────────────────────── Tervezés: mi kerül a pillanatképbe ─────────────────────────

/// Egy jóváhagyott, aktív eszköz, aminek tanúsítvány jár.
struct Desired {
    staff_id: String,
    name: String,
    /// 3d: a tanúsítvány szerepköre a `staff.json` szerint (`member` / `admin`).
    role: &'static str,
    mailbox_id: String,
    fingerprint: String,
    claim: IdentityClaim,
}

fn desired(dir: &Path) -> Vec<Desired> {
    staff::staff_devices(dir)
        .into_iter()
        .filter(|d| !d.staff_disabled)
        .filter_map(|d| {
            let (afp, _) = d.approved.clone()?;
            let (claim, fp) = load_claim(dir, &d.mailbox_id)?;
            (fp == afp).then_some(Desired {
                role: if d.admin { ROLE_ADMIN } else { ROLE_MEMBER },
                staff_id: d.staff_id,
                name: d.name,
                mailbox_id: d.mailbox_id,
                fingerprint: fp,
                claim,
            })
        })
        .collect()
}

/// A következő aláíráskor bekövetkező változás (a felület „aláírásra vár” listája).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingChange {
    pub name: String,
    pub device: String,
    /// `add`, `renew`, `rename`, `key-changed`, `role: admin|member`, vagy `revoke: <ok>`.
    pub kind: String,
}

struct Plan {
    keep: Vec<SignedCert>,
    issue: Vec<Desired>,
    revoke: Vec<(OrgCert, &'static str)>,
    changes: Vec<PendingChange>,
}

fn revoke_reason(devices: &[staff::StaffDevice], dir: &Path, c: &OrgCert) -> &'static str {
    match devices.iter().find(|d| d.mailbox_id == c.device_id) {
        None => "removed",
        Some(d) if d.staff_disabled => "disabled",
        Some(d) => match &d.approved {
            None => "revoked",
            Some((afp, _)) if *afp != c.fingerprint => "key-changed",
            Some((afp, _)) => match load_claim(dir, &d.mailbox_id) {
                Some((_, fp)) if fp == *afp => "revoked",
                _ => "key-changed",
            },
        },
    }
}

/// A kiadott pillanatkép tanúsítványai aláírt formában, eszköz szerint (csak az érvényesek).
fn prev_signed(prev: &VerifiedSnapshot) -> HashMap<String, (OrgCert, SignedCert)> {
    let valid: HashMap<u64, &OrgCert> = prev.certs.iter().map(|c| (c.serial, c)).collect();
    let mut m = HashMap::new();
    for sc in &prev.body.certs {
        if let Ok(c) = serde_json::from_str::<OrgCert>(&sc.cert) {
            if valid.contains_key(&c.serial) {
                m.insert(c.device_id.clone(), (c, sc.clone()));
            }
        }
    }
    m
}

fn plan(dir: &Path, prev: Option<&VerifiedSnapshot>, now: u64) -> Plan {
    let devices = staff::staff_devices(dir);
    let mut prev_by_device = prev.map(prev_signed).unwrap_or_default();
    let mut p = Plan { keep: Vec::new(), issue: Vec::new(), revoke: Vec::new(), changes: Vec::new() };
    let short = |mid: &str| mid[..8.min(mid.len())].to_string();
    for d in desired(dir) {
        match prev_by_device.remove(&d.mailbox_id) {
            Some((c, sc)) => {
                let same_key = c.fingerprint == d.fingerprint;
                let same_name = c.display_name == d.name;
                let same_role = c.role == d.role;
                let fresh = c.not_after > now + CERT_RENEW_BEFORE_SECS;
                if same_key && same_name && same_role && fresh {
                    p.keep.push(sc);
                    continue;
                }
                let kind = if !same_key {
                    "key-changed"
                } else if !same_role {
                    if d.role == ROLE_ADMIN { "role: admin" } else { "role: member" }
                } else if !same_name {
                    "rename"
                } else {
                    "renew"
                };
                p.revoke.push((c, if same_key { "superseded" } else { "key-changed" }));
                p.changes.push(PendingChange { name: d.name.clone(), device: short(&d.mailbox_id), kind: kind.into() });
                p.issue.push(d);
            }
            None => {
                p.changes.push(PendingChange { name: d.name.clone(), device: short(&d.mailbox_id), kind: "add".into() });
                p.issue.push(d);
            }
        }
    }
    let mut rest: Vec<_> = prev_by_device.into_values().collect();
    rest.sort_by_key(|(c, _)| c.serial);
    for (c, _) in rest {
        let reason = revoke_reason(&devices, dir, &c);
        p.changes.push(PendingChange {
            name: c.display_name.clone(),
            device: short(&c.device_id),
            kind: format!("revoke: {reason}"),
        });
        p.revoke.push((c, reason));
    }
    p
}

fn own_anchor(signer_fp: &str) -> TrustAnchor {
    TrustAnchor { org_id: None, roots: vec![signer_fp.to_string()] }
}

/// A kiadott pillanatkép, a saját gyökérrel ellenőrizve. Sérült fájl: hiba.
fn load_published(dir: &Path, now: u64) -> Result<Option<VerifiedSnapshot>> {
    let Some(fp) = org_fingerprint(dir)? else { return Ok(None) };
    let Some(bytes) = directory_bytes(dir)? else { return Ok(None) };
    o::verify_snapshot(&bytes, &own_anchor(&fp), now)
        .map(Some)
        .context("The published organisation directory is invalid; re-sign it")
}

// ───────────────────────── Admin nézet ─────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceState {
    /// A dolgozó le van tiltva: nem kerül a könyvtárba.
    Disabled,
    /// Az eszköz még nem küldött identitást.
    NoIdentity,
    /// Beküldve, jóváhagyásra vár.
    Pending,
    /// Jóváhagyva.
    Approved,
    /// A jóváhagyás után más identitás érkezett: újra jóvá kell hagyni (addig kimarad).
    KeyChanged,
}

impl DeviceState {
    pub fn label(&self) -> &'static str {
        match self {
            DeviceState::Disabled => "disabled",
            DeviceState::NoIdentity => "no identity sent yet",
            DeviceState::Pending => "waiting for approval",
            DeviceState::Approved => "approved",
            DeviceState::KeyChanged => "KEY CHANGED: compare and approve again",
        }
    }
}

/// Egy dolgozói eszköz a jóváhagyó felületen.
#[derive(Clone, Debug)]
pub struct DeviceView {
    pub staff_id: String,
    pub name: String,
    pub mailbox_id: String,
    /// A beküldött identitás ujjlenyomata (ezt kell a dolgozóval összevetni).
    pub fingerprint: Option<String>,
    pub submitted_unix: Option<u64>,
    pub approved_unix: Option<u64>,
    pub state: DeviceState,
    /// A kiadott, érvényes tanúsítvány (sorszám, lejárat), ha van.
    pub cert: Option<(u64, u64)>,
    /// 3d: a kiadott tanúsítvány szerepköre (`member` / `admin`).
    pub cert_role: Option<String>,
}

/// Az összes dolgozói eszköz, név szerint.
pub fn list_devices(dir: &Path) -> Result<Vec<DeviceView>> {
    let published = load_published(dir, now_unix()).ok().flatten();
    let certs: HashMap<String, (u64, u64, String, String)> = published
        .map(|p| {
            p.certs
                .into_iter()
                .map(|c| (c.device_id, (c.serial, c.not_after, c.fingerprint, c.role)))
                .collect()
        })
        .unwrap_or_default();
    let mut v: Vec<DeviceView> = staff::staff_devices(dir)
        .into_iter()
        .map(|d| {
            let claim = load_claim(dir, &d.mailbox_id);
            let fingerprint = claim.as_ref().map(|(_, fp)| fp.clone());
            let state = if d.staff_disabled {
                DeviceState::Disabled
            } else {
                match (&fingerprint, &d.approved) {
                    (None, _) => DeviceState::NoIdentity,
                    (Some(_), None) => DeviceState::Pending,
                    (Some(fp), Some((afp, _))) if fp == afp => DeviceState::Approved,
                    (Some(_), Some(_)) => DeviceState::KeyChanged,
                }
            };
            let issued = certs.get(&d.mailbox_id).filter(|(_, _, fp, _)| Some(fp) == fingerprint.as_ref());
            let cert = issued.map(|(s, na, _, _)| (*s, *na));
            let cert_role = issued.map(|(_, _, _, r)| r.clone());
            DeviceView {
                staff_id: d.staff_id,
                name: d.name,
                mailbox_id: d.mailbox_id,
                submitted_unix: claim.map(|(c, _)| c.created_unix),
                approved_unix: d.approved.map(|(_, t)| t),
                fingerprint,
                state,
                cert,
                cert_role,
            }
        })
        .collect();
    v.sort_by(|a, b| (a.name.to_lowercase(), &a.mailbox_id).cmp(&(b.name.to_lowercase(), &b.mailbox_id)));
    Ok(v)
}

/// A kiadott pillanatkép állapota.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryInfo {
    pub version: u64,
    pub issued_unix: u64,
    pub max_age_secs: u64,
    /// Érvényes tanúsítványok (eszközök) száma.
    pub entries: usize,
    pub revocations: usize,
    /// A következő aláíráskor bekövetkező változások („aláírásra vár”).
    pub pending: Vec<PendingChange>,
    /// A legkorábbi tanúsítvány-lejárat (figyelmeztetéshez).
    pub earliest_cert_expiry: Option<u64>,
}

impl DirectoryInfo {
    /// Elavult-e (a kliensek figyelmeztetnek): az adminnak újra alá kell írnia.
    pub fn stale(&self) -> bool {
        now_unix().saturating_sub(self.issued_unix) > self.max_age_secs
    }
    pub fn up_to_date(&self) -> bool {
        self.pending.is_empty()
    }
}

fn info_of(dir: &Path, v: &VerifiedSnapshot, now: u64) -> DirectoryInfo {
    DirectoryInfo {
        version: v.body.version,
        issued_unix: v.body.issued_unix,
        max_age_secs: v.body.max_age_secs,
        entries: v.certs.len(),
        revocations: v.body.revocations.len(),
        pending: plan(dir, Some(v), now).changes,
        earliest_cert_expiry: v.certs.iter().map(|c| c.not_after).min(),
    }
}

/// A kiadott pillanatkép állapota (aláírás-ellenőrzéssel). `None`: még nincs kiadva.
pub fn directory_info(dir: &Path) -> Result<Option<DirectoryInfo>> {
    let now = now_unix();
    Ok(load_published(dir, now)?.map(|v| info_of(dir, &v, now)))
}

/// A kiadott, érvényes tanúsítványok.
pub fn list_certs(dir: &Path) -> Result<Vec<OrgCert>> {
    Ok(load_published(dir, now_unix())?.map(|v| v.certs).unwrap_or_default())
}

/// A kiadott visszavonási lista.
pub fn list_revocations(dir: &Path) -> Result<Vec<RevokedCert>> {
    Ok(load_published(dir, now_unix())?
        .map(|v| v.body.revocations)
        .unwrap_or_default())
}

// ───────────────────────── Aláírás ─────────────────────────

fn publish_locked(dir: &Path, signer: &OrgSigner) -> Result<DirectoryInfo> {
    let info = publish_directory_locked(dir, signer)?;
    // A házirend is friss aláírást kap (elavulás-jelzés a visszatartás ellen). Érvénytelen
    // `policy.json` mellett kimarad: a könyvtár (visszavonások!) kiadását nem akaszthatja meg;
    // a hibát a `policy_info` mutatja.
    resign_policy_locked(dir, signer, None)?;
    Ok(info)
}

fn publish_directory_locked(dir: &Path, signer: &OrgSigner) -> Result<DirectoryInfo> {
    let now = now_unix();
    // Sérült korábbi pillanatkép: tiszta lappal kezdünk (a jóváhagyások a forrás); a
    // változatszám az időből jön, így nem esik vissza.
    let prev = load_published(dir, now).ok().flatten();
    let org_id = prev
        .as_ref()
        .map(|p| p.body.org_id.clone())
        .unwrap_or_else(|| signer.fingerprint.clone());
    let p = plan(dir, prev.as_ref(), now);
    let mut next_serial = prev
        .as_ref()
        .map(|v| {
            let certs = v
                .body
                .certs
                .iter()
                .filter_map(|sc| serde_json::from_str::<OrgCert>(&sc.cert).ok())
                .map(|c| c.serial);
            let revs = v.body.revocations.iter().map(|r| r.serial);
            certs.chain(revs).max().unwrap_or(0)
        })
        .unwrap_or(0)
        .saturating_add(1)
        .max(now.saturating_mul(1000));
    let mut certs = p.keep;
    for d in p.issue {
        let c = o::new_cert(&org_id, &d.staff_id, &d.name, &d.mailbox_id, next_serial, now, d.role, d.claim.bundle)?;
        debug_assert_eq!(c.fingerprint, d.fingerprint);
        next_serial += 1;
        certs.push(o::sign_cert(signer, &c)?);
    }
    let mut revocations: Vec<RevokedCert> = prev
        .as_ref()
        .map(|v| v.body.revocations.iter().filter(|r| r.not_after > now).cloned().collect())
        .unwrap_or_default();
    for (c, reason) in p.revoke {
        revocations.push(RevokedCert {
            serial: c.serial,
            staff_id: c.staff_id,
            device_id: c.device_id,
            fingerprint: c.fingerprint,
            reason: reason.to_string(),
            revoked_unix: now,
            not_after: c.not_after,
        });
    }
    let version = prev
        .as_ref()
        .map(|v| v.body.version.saturating_add(1))
        .unwrap_or(1)
        .max(now);
    // A házirend `max_directory_age_days` értéke a pillanatképbe is bekerül, így a házirendet
    // nem ismerő (0.8.5-ös) kliensek is ugyanakkor jeleznek elavultat.
    let max_age = match load_policy(dir) {
        Ok(Some(p)) => p.body.settings.max_directory_age_secs(),
        _ => prev
            .as_ref()
            .map(|v| v.body.max_age_secs)
            .unwrap_or(DEFAULT_MAX_DIRECTORY_AGE_SECS),
    };
    let body = o::new_snapshot_body(signer, &org_id, version, now, max_age, certs, revocations);
    let bytes = o::sign_snapshot(signer, &body)?;
    write_file_atomic(&dir.join(DIRECTORY_FILE), &bytes)?;
    let v = o::verify_snapshot(&bytes, &own_anchor(&signer.fingerprint), now)
        .context("Self-check of the new directory failed")?;
    Ok(info_of(dir, &v, now))
}

/// A pillanatkép újraaláírása a jelenlegi jóváhagyásokkal (letiltás, törlés, visszavonás után,
/// vagy hogy ne legyen elavult). Admin jelszó kell.
pub fn publish_directory(dir: &Path, password: &[u8]) -> Result<DirectoryInfo> {
    publish_directory_with(dir, OrgKeySource::Server, password)
}

/// Mint a [`publish_directory`], megadott kulcsforrással (3d: `--org-key FÁJL`).
pub fn publish_directory_with(dir: &Path, src: OrgKeySource, password: &[u8]) -> Result<DirectoryInfo> {
    let signer = unlock_from(dir, src, password)?;
    let _l = staff::DirLock::acquire(dir)?;
    publish_locked(dir, &signer)
}

/// Egy eszköz identitásának jóváhagyása és a pillanatkép újraaláírása. Az `expected_fp` az az
/// ujjlenyomat, amit az admin látott (és a dolgozóval összevetett): ha közben más identitás
/// érkezett, a jóváhagyás elmarad.
pub fn approve_device(
    dir: &Path,
    password: &[u8],
    mailbox_id: &str,
    expected_fp: &str,
) -> Result<DirectoryInfo> {
    approve_device_with(dir, OrgKeySource::Server, password, mailbox_id, expected_fp)
}

/// Mint az [`approve_device`], megadott kulcsforrással.
pub fn approve_device_with(
    dir: &Path,
    src: OrgKeySource,
    password: &[u8],
    mailbox_id: &str,
    expected_fp: &str,
) -> Result<DirectoryInfo> {
    let signer = unlock_from(dir, src, password)?;
    let _l = staff::DirLock::acquire(dir)?;
    let (_, fp) = load_claim(dir, mailbox_id)
        .ok_or_else(|| anyhow!("No valid identity was submitted from this device"))?;
    if fp != expected_fp {
        return Err(anyhow!(
            "The device's identity changed since it was shown; refresh and compare the fingerprint again"
        ));
    }
    staff::set_approval_locked(dir, mailbox_id, &fp)?;
    publish_locked(dir, &signer)
}

/// Egy eszköz visszavonása (pl. elveszett): a jóváhagyás törlődik, a tanúsítványa a
/// visszavonási listára kerül. A dolgozó többi eszköze érintetlen.
pub fn revoke_device(dir: &Path, password: &[u8], mailbox_id: &str) -> Result<DirectoryInfo> {
    revoke_device_with(dir, OrgKeySource::Server, password, mailbox_id)
}

/// Mint a [`revoke_device`], megadott kulcsforrással.
pub fn revoke_device_with(dir: &Path, src: OrgKeySource, password: &[u8], mailbox_id: &str) -> Result<DirectoryInfo> {
    let signer = unlock_from(dir, src, password)?;
    let _l = staff::DirLock::acquire(dir)?;
    staff::remove_approval_locked(dir, mailbox_id)?;
    publish_locked(dir, &signer)
}

// ───────────────────────── 3c: aláírt házirend ─────────────────────────

/// Az aláírt házirend bájtjai (a szerver így adja ki).
pub(super) fn policy_bytes(dir: &Path) -> Result<Option<Vec<u8>>> {
    read_limited(&dir.join(POLICY_FILE), pol::MAX_POLICY_BYTES)
}

/// A szerver saját horgonya a házirendhez: a gyökérkulcs, és a kiadott könyvtár szervezete (ha
/// nincs, a gyökér ujjlenyomata, ahogy az első aláírás is választja).
fn policy_anchor(dir: &Path) -> Result<Option<TrustAnchor>> {
    let Some(fp) = org_fingerprint(dir)? else { return Ok(None) };
    let org_id = directory_bytes(dir)
        .ok()
        .flatten()
        .and_then(|b| o::peek_snapshot(&b).ok())
        .map(|b| b.org_id)
        .unwrap_or_else(|| fp.clone());
    Ok(Some(TrustAnchor { org_id: Some(org_id), roots: vec![fp] }))
}

/// A kiadott házirend, a saját gyökérrel ellenőrizve. Nincs: `None`; érvénytelen: hiba.
pub fn load_policy(dir: &Path) -> Result<Option<VerifiedPolicy>> {
    let Some(anchor) = policy_anchor(dir)? else { return Ok(None) };
    let Some(bytes) = policy_bytes(dir)? else { return Ok(None) };
    pol::verify_policy(&bytes, &anchor, now_unix())
        .map(Some)
        .context("The published organisation policy is invalid; sign it again")
}

/// A valaha kiadott legnagyobb házirend-változat (a kiadott fájl és a `policy.version` közül a
/// nagyobb). Egy távol aláírt új házirendnek ennél nagyobbnak kell lennie (3d).
pub fn policy_high_water(dir: &Path) -> u64 {
    let current = policy_bytes(dir).ok().flatten().and_then(|b| pol::peek_policy_version(&b)).unwrap_or(0);
    let hwm = fs::read_to_string(dir.join(POLICY_HWM_FILE))
        .ok()
        .and_then(|t| t.trim().parse::<u64>().ok())
        .unwrap_or(0);
    current.max(hwm)
}

/// A kiadott házirend állapota (admin nézet).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyInfo {
    pub version: u64,
    pub issued_unix: u64,
    pub settings: PolicySettings,
    /// A kliensek elavultnak látják: újra kell aláírni (`org publish` is megteszi).
    pub stale: bool,
}

impl PolicyInfo {
    fn of(v: VerifiedPolicy) -> Self {
        PolicyInfo { version: v.body.version, issued_unix: v.body.issued_unix, settings: v.body.settings, stale: v.stale }
    }
}

/// A kiadott házirend. `None`: még nincs; hiba: a fájl érvénytelen.
pub fn policy_info(dir: &Path) -> Result<Option<PolicyInfo>> {
    Ok(load_policy(dir)?.map(PolicyInfo::of))
}

/// Új házirend-változat aláírása. `settings`: `None` = a meglévő újraaláírása (ha nincs, vagy
/// érvénytelen, semmi nem történik). A változatszám szigorúan nő, a sérült fájlénál is.
fn resign_policy_locked(dir: &Path, signer: &OrgSigner, settings: Option<PolicySettings>) -> Result<Option<PolicyInfo>> {
    let current = load_policy(dir).ok().flatten();
    let settings = match (settings, &current) {
        (Some(s), _) => s,
        (None, Some(c)) => c.body.settings.clone(),
        (None, None) => return Ok(None),
    };
    let now = now_unix();
    let prev_version = policy_bytes(dir)?.and_then(|b| pol::peek_policy_version(&b)).unwrap_or(0);
    let hwm = fs::read_to_string(dir.join(POLICY_HWM_FILE))
        .ok()
        .and_then(|t| t.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let version = prev_version.max(hwm).saturating_add(1).max(now);
    let anchor = policy_anchor(dir)?.ok_or_else(|| anyhow!("This server has no organisation key"))?;
    let org_id = anchor.org_id.clone().unwrap_or_else(|| signer.fingerprint.clone());
    let bytes = pol::sign_policy(signer, &pol::new_policy_body(&org_id, version, now, settings))?;
    write_file_atomic(&dir.join(POLICY_HWM_FILE), version.to_string().as_bytes())?;
    write_file_atomic(&dir.join(POLICY_FILE), &bytes)?;
    let v = pol::verify_policy(&bytes, &anchor, now).context("Self-check of the new policy failed")?;
    Ok(Some(PolicyInfo::of(v)))
}

/// Új házirend kiadása (admin jelszó kell). A könyvtárat is újraaláírja, ha már ki van adva, hogy
/// a pillanatkép elavulási ideje is a házirendé legyen.
pub fn publish_policy(dir: &Path, password: &[u8], settings: PolicySettings) -> Result<PolicyInfo> {
    publish_policy_with(dir, OrgKeySource::Server, password, settings)
}

/// Mint a [`publish_policy`], megadott kulcsforrással.
pub fn publish_policy_with(dir: &Path, src: OrgKeySource, password: &[u8], settings: PolicySettings) -> Result<PolicyInfo> {
    settings.validate()?;
    let signer = unlock_from(dir, src, password)?;
    let _l = staff::DirLock::acquire(dir)?;
    let info = resign_policy_locked(dir, &signer, Some(settings))?
        .ok_or_else(|| anyhow!("The policy could not be signed"))?;
    if directory_bytes(dir)?.is_some() {
        publish_directory_locked(dir, &signer)?;
    }
    Ok(info)
}

/// A futó szerver nézete a házirendről. Csak akkor olvas újra, ha a `policy.json` megváltozott.
///
/// Fail closed, de nem kizáró: érvénytelen, visszagörgetett (kisebb változatú) vagy eltűnt fájl
/// mellett az utolsó érvényes házirend marad; ha még nem volt, a szigorú alapérték
/// ([`PolicySettings::strict`]). Hiba miatt soha nem lazul.
#[derive(Default)]
pub struct PolicyCache {
    inner: std::sync::Mutex<CacheInner>,
}

#[derive(Default)]
struct CacheInner {
    /// A legutóbb látott fájl (módosítási idő, méret); `None`: nem volt fájl.
    stamp: Option<(SystemTime, u64)>,
    loaded: bool,
    last_good: Option<(u64, PolicySettings)>,
    /// Volt már érvénytelen fájl, és azóta nem jött érvényes: a „nincs fájl” sem lazíthat.
    faulted: bool,
    current: Option<PolicySettings>,
}

impl PolicyCache {
    /// Az érvényes házirend (`None`: nincs, a `config.json` és a beépített értékek érvényesek),
    /// és ha most változott a helyzet, egy naplósor.
    pub fn effective(&self, dir: &Path) -> (Option<PolicySettings>, Option<String>) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let stamp = fs::metadata(dir.join(POLICY_FILE)).ok().and_then(|m| Some((m.modified().ok()?, m.len())));
        if g.loaded && stamp == g.stamp {
            return (g.current.clone(), None);
        }
        g.loaded = true;
        g.stamp = stamp;
        let fallback = |g: &CacheInner| g.last_good.as_ref().map(|(_, s)| s.clone()).unwrap_or_else(PolicySettings::strict);
        let (current, msg) = match load_policy(dir) {
            Ok(None) if g.last_good.is_none() && !g.faulted => (None, None),
            Ok(None) => (Some(fallback(&g)), Some("policy.json disappeared; keeping the last valid (or strict) policy".to_string())),
            Ok(Some(v)) => match &g.last_good {
                Some((lv, _)) if v.body.version < *lv => (
                    Some(fallback(&g)),
                    Some(format!("policy.json version {} is older than {lv} (rollback); ignored", v.body.version)),
                ),
                _ => {
                    let msg = format!("organisation policy version {} loaded", v.body.version);
                    g.last_good = Some((v.body.version, v.body.settings.clone()));
                    g.faulted = false;
                    (Some(v.body.settings), Some(msg))
                }
            },
            Err(e) => {
                g.faulted = true;
                (
                Some(fallback(&g)),
                Some(format!(
                    "{e:#}; using the {} policy",
                    if g.last_good.is_some() { "last valid" } else { "strict default" }
                )),
                )
            }
        };
        g.current = current;
        (g.current.clone(), msg)
    }
}
