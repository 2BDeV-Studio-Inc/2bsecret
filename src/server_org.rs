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

use super::*;
use crate::org::{
    self as o, IdentityClaim, OrgCert, OrgKeyFile, OrgPublicKey, OrgSigner, RevokedCert, SignedCert,
    TrustAnchor, VerifiedSnapshot, CERT_RENEW_BEFORE_SECS, DEFAULT_MAX_DIRECTORY_AGE_SECS,
    MAX_CLAIM_BYTES, MAX_DIRECTORY_BYTES, ROLE_MEMBER,
};
use std::collections::HashMap;

const ORG_KEY_FILE: &str = "org.key.json";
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

/// A gyökérkulcs publikus fele, ha a szerver vállalati módban van.
pub fn org_public(dir: &Path) -> Result<Option<OrgPublicKey>> {
    Ok(load_key_file(dir)?.map(|f| f.public))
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
    let f = o::create_org_key(password)?;
    let fp = f.public.fingerprint()?;
    write_file_atomic_new(&dir.join(ORG_KEY_FILE), &serde_json::to_vec_pretty(&f)?)?;
    Ok(fp)
}

fn unlock(dir: &Path, password: &[u8]) -> Result<OrgSigner> {
    let f = load_key_file(dir)?
        .ok_or_else(|| anyhow!("This server has no organisation key yet (run `org init` first)"))?;
    o::unlock_org_key(&f, password)
}

/// Ellenőrzi az admin jelszót (pl. a felület a feloldás előtt).
pub fn check_password(dir: &Path, password: &[u8]) -> Result<()> {
    unlock(dir, password).map(|_| ())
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
    /// `add`, `renew`, `rename`, `key-changed`, vagy `revoke: <ok>`.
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
                let fresh = c.not_after > now + CERT_RENEW_BEFORE_SECS;
                if same_key && same_name && fresh {
                    p.keep.push(sc);
                    continue;
                }
                let kind = if !same_key {
                    "key-changed"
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
}

/// Az összes dolgozói eszköz, név szerint.
pub fn list_devices(dir: &Path) -> Result<Vec<DeviceView>> {
    let published = load_published(dir, now_unix()).ok().flatten();
    let certs: HashMap<String, (u64, u64, String)> = published
        .map(|p| {
            p.certs
                .into_iter()
                .map(|c| (c.device_id, (c.serial, c.not_after, c.fingerprint)))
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
            let cert = certs
                .get(&d.mailbox_id)
                .filter(|(_, _, fp)| Some(fp) == fingerprint.as_ref())
                .map(|(s, na, _)| (*s, *na));
            DeviceView {
                staff_id: d.staff_id,
                name: d.name,
                mailbox_id: d.mailbox_id,
                submitted_unix: claim.map(|(c, _)| c.created_unix),
                approved_unix: d.approved.map(|(_, t)| t),
                fingerprint,
                state,
                cert,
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
        let c = o::new_cert(&org_id, &d.staff_id, &d.name, &d.mailbox_id, next_serial, now, ROLE_MEMBER, d.claim.bundle)?;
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
    let max_age = prev
        .as_ref()
        .map(|v| v.body.max_age_secs)
        .unwrap_or(DEFAULT_MAX_DIRECTORY_AGE_SECS);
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
    let signer = unlock(dir, password)?;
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
    let signer = unlock(dir, password)?;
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
    let signer = unlock(dir, password)?;
    let _l = staff::DirLock::acquire(dir)?;
    staff::remove_approval_locked(dir, mailbox_id)?;
    publish_locked(dir, &signer)
}
