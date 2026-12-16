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
//!
//! 3e-2: `groups.json`, az aláírt csoportlista (`org::groups`), a házirend mintájára: a könyvtár
//! minden újraaláírása ezt is újraaláírja (a törölt dolgozók kimaradnak belőle), a `groups.version`
//! a visszagörgetés ellen véd. Közzétételkor minden tagnak léteznie kell a `staff.json`-ban.

use super::*;
use crate::org::{
    self as o, IdentityClaim, OrgCert, OrgKeyFile, OrgPublicKey, OrgSigner, RevokedCert, SignedCert,
    TrustAnchor, VerifiedSnapshot, CERT_RENEW_BEFORE_SECS, DEFAULT_MAX_DIRECTORY_AGE_SECS,
    MAX_CLAIM_BYTES, MAX_DIRECTORY_BYTES, ROLE_ADMIN, ROLE_MEMBER,
};
use crate::org::policy::{self as pol, PolicySettings, VerifiedPolicy};
use crate::org::groups::{self as gr, OrgGroup, VerifiedGroups};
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
/// 3e-2: az aláírt csoportlista.
const GROUPS_FILE: &str = "groups.json";
/// 3e-2: a valaha kiadott legnagyobb csoportlista-változat (mint a `policy.version`).
const GROUPS_HWM_FILE: &str = "groups.version";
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
//
// 3d-2: a tervezés tiszta függvény az `AdminPublishInputs`-ból. A helyi panel a fájlokból állítja
// elő ([`publish_inputs`]), a távoli panel a szervertől kapja (`AdminPublishInputs`), a szerver pedig
// ugyanebből ellenőrzi a feltöltött, aláírt könyvtárat ([`accept_remote`]). Így a három út nem térhet el.

/// Egy eszköz a tervezéshez (a bemenetből, ellenőrzött igényléssel).
struct DevIn {
    staff_id: String,
    name: String,
    role: &'static str,
    mailbox_id: String,
    disabled: bool,
    approved_fp: Option<String>,
    /// Az ellenőrzött igénylés és ujjlenyomata (ha érvénytelen vagy más postaládáé: `None`).
    claim: Option<(IdentityClaim, String)>,
}

/// A bemenet dekódolva.
struct Decoded {
    directory: Option<Vec<u8>>,
    policy: Option<Vec<u8>>,
    policy_high_water: u64,
    devices: Vec<DevIn>,
    groups: Option<Vec<u8>>,
    groups_high_water: u64,
    /// A `staff.json` dolgozóinak azonosítói (a csoporttagok ezek közül valók).
    staff_ids: std::collections::HashSet<String>,
}

/// A tervezés bemenete a szerver fájljaiból (helyben, és az `AdminPublishInputs` válasza).
pub fn publish_inputs(dir: &Path) -> Result<AdminPublishInputs> {
    let devices = staff::staff_devices(dir)
        .into_iter()
        .map(|d| AdminInputDevice {
            claim_b64: read_limited(&claim_path(dir, &d.mailbox_id), MAX_CLAIM_BYTES)
                .ok()
                .flatten()
                .map(|b| encode_b64url(&b)),
            role: if d.admin { ROLE_ADMIN } else { ROLE_MEMBER }.to_string(),
            staff_id: d.staff_id,
            name: d.name,
            mailbox_id: d.mailbox_id,
            disabled: d.staff_disabled,
            approved_fp: d.approved.map(|(fp, _)| fp),
        })
        .collect();
    let staff = staff::list_staff(dir)?
        .into_iter()
        .map(|s| AdminInputStaff { id: s.id, name: s.name, disabled: s.disabled })
        .collect();
    Ok(AdminPublishInputs {
        directory_b64: directory_bytes(dir)?.map(|b| encode_b64url(&b)),
        policy_b64: policy_bytes(dir)?.map(|b| encode_b64url(&b)),
        policy_high_water: policy_high_water(dir),
        devices,
        groups_b64: groups_bytes(dir)?.map(|b| encode_b64url(&b)),
        groups_high_water: groups_high_water(dir),
        staff,
    })
}

fn decode_inputs(i: &AdminPublishInputs) -> Result<Decoded> {
    if i.devices.len() > staff::MAX_STAFF * staff::MAX_DEVICES {
        return Err(anyhow!("Too many devices in the signing input"));
    }
    let mut devices = Vec::with_capacity(i.devices.len());
    for d in &i.devices {
        if !is_hex_id(&d.staff_id) || !is_hex_id(&d.mailbox_id) || staff::clean_name(&d.name).ok().as_deref() != Some(&d.name) {
            return Err(anyhow!("The signing input lists an invalid device"));
        }
        let role = match d.role.as_str() {
            ROLE_ADMIN => ROLE_ADMIN,
            ROLE_MEMBER => ROLE_MEMBER,
            _ => return Err(anyhow!("The signing input lists an invalid role")),
        };
        if d.approved_fp.as_deref().is_some_and(|fp| !o::is_fingerprint(fp)) {
            return Err(anyhow!("The signing input lists an invalid fingerprint"));
        }
        // Mint a `load_claim`: hibás, idegen vagy aláírásában rossz igénylés = nincs igénylés.
        let claim = d
            .claim_b64
            .as_deref()
            .and_then(|b| decode_b64url(b, MAX_CLAIM_BYTES).ok())
            .and_then(|b| IdentityClaim::parse(&b).ok())
            .filter(|c| c.mailbox_id == d.mailbox_id)
            .and_then(|c| c.verify().ok().map(|fp| (c, fp)));
        devices.push(DevIn {
            staff_id: d.staff_id.clone(),
            name: d.name.clone(),
            role,
            mailbox_id: d.mailbox_id.clone(),
            disabled: d.disabled,
            approved_fp: d.approved_fp.clone(),
            claim,
        });
    }
    if i.staff.len() > staff::MAX_STAFF
        || i.staff.iter().any(|s| !is_hex_id(&s.id) || staff::clean_name(&s.name).ok().as_deref() != Some(&s.name))
    {
        return Err(anyhow!("The signing input lists an invalid employee"));
    }
    Ok(Decoded {
        directory: i.directory_b64.as_deref().map(|b| decode_b64url(b, MAX_DIRECTORY_BYTES)).transpose()?,
        policy: i.policy_b64.as_deref().map(|b| decode_b64url(b, pol::MAX_POLICY_BYTES)).transpose()?,
        policy_high_water: i.policy_high_water,
        devices,
        groups: i.groups_b64.as_deref().map(|b| decode_b64url(b, gr::MAX_GROUPS_BYTES)).transpose()?,
        groups_high_water: i.groups_high_water,
        staff_ids: i.staff.iter().map(|s| s.id.clone()).collect(),
    })
}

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

fn desired(devices: &[DevIn]) -> Vec<Desired> {
    devices
        .iter()
        .filter(|d| !d.disabled)
        .filter_map(|d| {
            let afp = d.approved_fp.as_ref()?;
            let (claim, fp) = d.claim.as_ref()?;
            (fp == afp).then(|| Desired {
                role: d.role,
                staff_id: d.staff_id.clone(),
                name: d.name.clone(),
                mailbox_id: d.mailbox_id.clone(),
                fingerprint: fp.clone(),
                claim: claim.clone(),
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

fn revoke_reason(devices: &[DevIn], c: &OrgCert) -> &'static str {
    match devices.iter().find(|d| d.mailbox_id == c.device_id) {
        None => "removed",
        Some(d) if d.disabled => "disabled",
        Some(d) => match &d.approved_fp {
            None => "revoked",
            Some(afp) if *afp != c.fingerprint => "key-changed",
            Some(afp) => match &d.claim {
                Some((_, fp)) if fp == afp => "revoked",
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

fn plan(devices: &[DevIn], prev: Option<&VerifiedSnapshot>, now: u64) -> Plan {
    let mut prev_by_device = prev.map(prev_signed).unwrap_or_default();
    let mut p = Plan { keep: Vec::new(), issue: Vec::new(), revoke: Vec::new(), changes: Vec::new() };
    let short = |mid: &str| mid[..8.min(mid.len())].to_string();
    for d in desired(devices) {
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
        let reason = revoke_reason(devices, &c);
        p.changes.push(PendingChange {
            name: c.display_name.clone(),
            device: short(&c.device_id),
            kind: format!("revoke: {reason}"),
        });
        p.revoke.push((c, reason));
    }
    p
}

/// A tervezés a szerver fájljaiból (admin nézet).
fn plan_files(dir: &Path, prev: Option<&VerifiedSnapshot>, now: u64) -> Plan {
    let devices = publish_inputs(dir).and_then(|i| decode_inputs(&i)).map(|d| d.devices).unwrap_or_default();
    plan(&devices, prev, now)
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
        pending: plan_files(dir, Some(v), now).changes,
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

/// 3d-2: kell-e könyvtárat aláírni.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryMode {
    /// Mindig (közzététel, jóváhagyás, visszavonás).
    Always,
    /// Csak ha már van kiadott könyvtár (új házirend: a lejárati idő kövesse).
    IfPublished,
}

/// 3d-2: egy aláírt közzététel: az új könyvtár és/vagy házirend, még kiírás előtt.
#[derive(Clone, Debug)]
pub struct Publication {
    pub directory: Option<Vec<u8>>,
    pub directory_version: Option<u64>,
    pub policy: Option<Vec<u8>>,
    pub policy_version: Option<u64>,
    /// 3e-2: a csoportlista (a könyvtárral újraaláírva, vagy új lista).
    pub groups: Option<Vec<u8>>,
    pub groups_version: Option<u64>,
    /// Mi változott a könyvtárban (a megerősítő ablakhoz).
    pub changes: Vec<PendingChange>,
}

impl Publication {
    pub fn signed_docs(&self) -> AdminSignedDocs {
        AdminSignedDocs {
            directory_b64: self.directory.as_ref().map(|b| encode_b64url(b)),
            policy_b64: self.policy.as_ref().map(|b| encode_b64url(b)),
            groups_b64: self.groups.as_ref().map(|b| encode_b64url(b)),
        }
    }
}

/// 3e-2: a csoportlista aláírása a következő változatszámmal (a kiadott és a felső vízjel fölött).
fn sign_groups_doc(signer: &OrgSigner, d: &Decoded, org_id: &str, list: Vec<OrgGroup>, now: u64) -> Result<(Vec<u8>, u64)> {
    let prev = d.groups.as_deref().and_then(gr::peek_groups_version).unwrap_or(0);
    let version = prev.max(d.groups_high_water).saturating_add(1).max(now);
    let bytes = gr::sign_groups(signer, &gr::new_groups_body(org_id, version, now, list))?;
    Ok((bytes, version))
}

/// 3e-2: a kiadott csoportlista, ha a gyökérrel ellenőrizve érvényes.
fn current_groups(d: &Decoded, anchor: &TrustAnchor, now: u64) -> Option<VerifiedGroups> {
    d.groups.as_deref().and_then(|b| gr::verify_groups(b, anchor, now).ok())
}

/// 3e-2: azok a tagok, akik nincsenek a `staff.json`-ban (a hibaüzenethez).
fn unknown_members(groups: &[OrgGroup], staff_ids: &std::collections::HashSet<String>) -> Vec<String> {
    let mut out: Vec<String> = groups
        .iter()
        .flat_map(|g| g.members.iter())
        .filter(|m| !staff_ids.contains(*m))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

/// 3e-2: új csoportlista közzététele (tiszta függvény, mint a [`build_publication`]; a könyvtár és a
/// házirend nem változik). Minden tagnak léteznie kell a dolgozók között.
pub fn build_groups_publication(
    signer: &OrgSigner,
    inputs: &AdminPublishInputs,
    now: u64,
    groups: Vec<OrgGroup>,
) -> Result<Publication> {
    gr::validate_groups(&groups)?;
    let d = decode_inputs(inputs)?;
    let unknown = unknown_members(&groups, &d.staff_ids);
    if !unknown.is_empty() {
        return Err(anyhow!(
            "{} group member(s) are not employees of this server (removed meanwhile?); refresh and try again",
            unknown.len()
        ));
    }
    let fp = signer.fingerprint.clone();
    let org_id = d
        .directory
        .as_deref()
        .and_then(|b| o::verify_snapshot(b, &own_anchor(&fp), now).ok())
        .map(|v| v.body.org_id)
        .unwrap_or_else(|| fp.clone());
    let (bytes, version) = sign_groups_doc(signer, &d, &org_id, groups, now)?;
    let anchor = TrustAnchor { org_id: Some(org_id), roots: vec![fp] };
    gr::verify_groups(&bytes, &anchor, now).context("Self-check of the new group list failed")?;
    Ok(Publication {
        directory: None,
        directory_version: None,
        policy: None,
        policy_version: None,
        groups: Some(bytes),
        groups_version: Some(version),
        changes: Vec::new(),
    })
}

/// 3e-2: hány érvényes (jóváhagyott, nem letiltott) eszköze van a csoport tagjainak most. A
/// közzététel ezt mutatja, és [`gr::GROUP_DEVICE_WARN`] fölött figyelmeztet.
pub fn group_device_count(inputs: &AdminPublishInputs, group: &OrgGroup) -> usize {
    inputs
        .devices
        .iter()
        .filter(|d| !d.disabled && d.approved_fp.is_some() && group.members.contains(&d.staff_id))
        .count()
}

/// A házirend horgonya egy bemenethez: a gyökér, és a kiadott könyvtár szervezete (ha nincs, a
/// gyökér ujjlenyomata, ahogy az első aláírás is választja).
fn policy_anchor_for(fp: &str, directory: Option<&[u8]>) -> TrustAnchor {
    let org_id = directory
        .and_then(|b| o::peek_snapshot(b).ok())
        .map(|b| b.org_id)
        .unwrap_or_else(|| fp.to_string());
    TrustAnchor { org_id: Some(org_id), roots: vec![fp.to_string()] }
}

/// 3d-2: a közzététel összeállítása és aláírása (tiszta függvény: semmit nem ír ki).
///
/// * `new_policy`: új házirend; `None` esetén a meglévő érvényes házirendet írja alá újra (ha van),
///   hogy a kliensek elavulás-jelzése a visszatartás ellen is védjen.
/// * `strict_prev`: a kiadott könyvtárnak érvényesnek kell lennie (távoli panel: a szerver nem
///   adhat sérült fájlt, hogy a panel tiszta lappal, visszavonások nélkül kezdjen). Helyben `false`:
///   sérült fájl helyett tiszta lap, ahogy eddig.
pub fn build_publication(
    signer: &OrgSigner,
    inputs: &AdminPublishInputs,
    now: u64,
    mode: DirectoryMode,
    new_policy: Option<PolicySettings>,
    strict_prev: bool,
) -> Result<Publication> {
    let d = decode_inputs(inputs)?;
    let fp = signer.fingerprint.clone();
    let prev = match &d.directory {
        None => None,
        Some(b) => match o::verify_snapshot(b, &own_anchor(&fp), now) {
            Ok(v) => Some(v),
            Err(e) if strict_prev => {
                return Err(e.context("The published organisation directory does not verify with this organisation key"))
            }
            Err(_) => None,
        },
    };
    let want_directory = mode == DirectoryMode::Always || d.directory.is_some();
    // A szervezet: a kiadott (érvényes) könyvtáré, különben a gyökér ujjlenyomata. Az új házirend és
    // az új könyvtár ugyanezt kapja.
    let org_id = prev.as_ref().map(|p| p.body.org_id.clone()).unwrap_or_else(|| fp.clone());
    // Házirend: új, vagy a meglévő érvényes újraaláírva (érvénytelen mellett kimarad: a könyvtár,
    // vagyis a visszavonások kiadását nem akaszthatja meg).
    if let Some(s) = &new_policy {
        s.validate()?;
    }
    let current_anchor = policy_anchor_for(&fp, d.directory.as_deref());
    let settings = new_policy.or_else(|| {
        d.policy
            .as_deref()
            .and_then(|b| pol::verify_policy(b, &current_anchor, now).ok())
            .map(|v| v.body.settings)
    });
    let (policy, policy_version) = match &settings {
        Some(s) => {
            let prev_version = d.policy.as_deref().and_then(pol::peek_policy_version).unwrap_or(0);
            let version = prev_version.max(d.policy_high_water).saturating_add(1).max(now);
            let anchor = TrustAnchor { org_id: Some(org_id.clone()), roots: vec![fp.clone()] };
            let bytes = pol::sign_policy(signer, &pol::new_policy_body(&org_id, version, now, s.clone()))?;
            pol::verify_policy(&bytes, &anchor, now).context("Self-check of the new policy failed")?;
            (Some(bytes), Some(version))
        }
        None => (None, None),
    };
    if !want_directory {
        return Ok(Publication {
            directory: None,
            directory_version: None,
            policy,
            policy_version,
            groups: None,
            groups_version: None,
            changes: Vec::new(),
        });
    }
    // 3e-2: a könyvtárral a csoportlista is újraaláíródik (változatlan csoportokkal, a már nem
    // létező dolgozók nélkül). Érvénytelen lista kimarad: a visszavonásokat nem akaszthatja meg.
    let (groups, groups_version) = match current_groups(&d, &current_anchor, now) {
        Some(g) => {
            let list = gr::prune_members(&g.body.groups, &d.staff_ids);
            let (bytes, version) = sign_groups_doc(signer, &d, &org_id, list, now)?;
            (Some(bytes), Some(version))
        }
        None => (None, None),
    };
    // A házirend `max_directory_age_days` értéke a pillanatképbe is bekerül, így a házirendet
    // nem ismerő (0.8.5-ös) kliensek is ugyanakkor jeleznek elavultat.
    let max_age = match &settings {
        Some(s) => s.max_directory_age_secs(),
        None => prev.as_ref().map(|v| v.body.max_age_secs).unwrap_or(DEFAULT_MAX_DIRECTORY_AGE_SECS),
    };
    let p = plan(&d.devices, prev.as_ref(), now);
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
    for x in p.issue {
        let c = o::new_cert(&org_id, &x.staff_id, &x.name, &x.mailbox_id, next_serial, now, x.role, x.claim.bundle)?;
        debug_assert_eq!(c.fingerprint, x.fingerprint);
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
    let body = o::new_snapshot_body(signer, &org_id, version, now, max_age, certs, revocations);
    let bytes = o::sign_snapshot(signer, &body)?;
    o::verify_snapshot(&bytes, &own_anchor(&fp), now).context("Self-check of the new directory failed")?;
    Ok(Publication {
        directory: Some(bytes),
        directory_version: Some(version),
        policy,
        policy_version,
        groups,
        groups_version,
        changes: p.changes,
    })
}

/// A közzététel kiírása (a hívó tartja a `DirLock`-ot): előbb a házirend legmagasabb változata,
/// aztán a házirend, végül a könyvtár.
fn write_publication(dir: &Path, p: &Publication) -> Result<()> {
    if let (Some(bytes), Some(version)) = (&p.policy, p.policy_version) {
        write_file_atomic(&dir.join(POLICY_HWM_FILE), version.to_string().as_bytes())?;
        write_file_atomic(&dir.join(POLICY_FILE), bytes)?;
    }
    if let (Some(bytes), Some(version)) = (&p.groups, p.groups_version) {
        write_file_atomic(&dir.join(GROUPS_HWM_FILE), version.to_string().as_bytes())?;
        write_file_atomic(&dir.join(GROUPS_FILE), bytes)?;
    }
    if let Some(bytes) = &p.directory {
        write_file_atomic(&dir.join(DIRECTORY_FILE), bytes)?;
    }
    Ok(())
}

/// Helyi közzététel: könyvtár + a meglévő házirend újraaláírása (a hívó tartja a `DirLock`-ot).
fn publish_locked(dir: &Path, signer: &OrgSigner) -> Result<DirectoryInfo> {
    let now = now_unix();
    let p = build_publication(signer, &publish_inputs(dir)?, now, DirectoryMode::Always, None, false)?;
    write_publication(dir, &p)?;
    let bytes = p.directory.as_deref().ok_or_else(|| anyhow!("Internal error: no directory was signed"))?;
    let v = o::verify_snapshot(bytes, &own_anchor(&signer.fingerprint), now)?;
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
    let now = now_unix();
    let p = build_publication(&signer, &publish_inputs(dir)?, now, DirectoryMode::IfPublished, Some(settings), false)?;
    write_publication(dir, &p)?;
    let anchor = policy_anchor(dir)?.ok_or_else(|| anyhow!("This server has no organisation key"))?;
    let bytes = p.policy.as_deref().ok_or_else(|| anyhow!("The policy could not be signed"))?;
    Ok(PolicyInfo::of(pol::verify_policy(bytes, &anchor, now)?))
}

// ───────────────────────── 3e-2: aláírt csoportlista ─────────────────────────

/// Az aláírt csoportlista bájtjai (a szerver így adja ki).
pub(super) fn groups_bytes(dir: &Path) -> Result<Option<Vec<u8>>> {
    read_limited(&dir.join(GROUPS_FILE), gr::MAX_GROUPS_BYTES)
}

/// A kiadott csoportlista, a saját gyökérrel ellenőrizve. Nincs: `None`; érvénytelen: hiba.
pub fn load_groups(dir: &Path) -> Result<Option<VerifiedGroups>> {
    let Some(anchor) = policy_anchor(dir)? else { return Ok(None) };
    let Some(bytes) = groups_bytes(dir)? else { return Ok(None) };
    gr::verify_groups(&bytes, &anchor, now_unix())
        .map(Some)
        .context("The published group list is invalid; sign it again")
}

/// A valaha kiadott legnagyobb csoportlista-változat (a kiadott fájl és a `groups.version` közül a nagyobb).
pub fn groups_high_water(dir: &Path) -> u64 {
    let current = groups_bytes(dir).ok().flatten().and_then(|b| gr::peek_groups_version(&b)).unwrap_or(0);
    let hwm = fs::read_to_string(dir.join(GROUPS_HWM_FILE))
        .ok()
        .and_then(|t| t.trim().parse::<u64>().ok())
        .unwrap_or(0);
    current.max(hwm)
}

/// A kiadott csoportlista állapota (admin nézet).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupsInfo {
    pub version: u64,
    pub issued_unix: u64,
    pub groups: Vec<OrgGroup>,
    /// A kliensek elavultnak látják (`org publish` újraaláírja).
    pub stale: bool,
}

/// A kliensek által megengedett kor (a házirend `max_directory_age_days` értéke, különben a könyvtáré).
fn allowed_age_secs(dir: &Path) -> u64 {
    if let Ok(Some(p)) = load_policy(dir) {
        return p.body.settings.max_directory_age_secs();
    }
    directory_bytes(dir)
        .ok()
        .flatten()
        .and_then(|b| o::peek_snapshot(&b).ok())
        .map(|b| b.max_age_secs)
        .unwrap_or(DEFAULT_MAX_DIRECTORY_AGE_SECS)
}

/// A kiadott csoportlista. `None`: még nincs; hiba: a fájl érvénytelen.
pub fn groups_info(dir: &Path) -> Result<Option<GroupsInfo>> {
    let Some(v) = load_groups(dir)? else { return Ok(None) };
    let stale = v.stale(now_unix(), allowed_age_secs(dir));
    Ok(Some(GroupsInfo { version: v.body.version, issued_unix: v.body.issued_unix, groups: v.body.groups, stale }))
}

/// Új csoportlista kiadása (admin jelszó kell). Minden tagnak léteznie kell a `staff.json`-ban; a
/// változat nagyobb minden eddiginél. A könyvtár és a házirend nem változik.
pub fn publish_groups_with(dir: &Path, src: OrgKeySource, password: &[u8], groups: Vec<OrgGroup>) -> Result<GroupsInfo> {
    gr::validate_groups(&groups)?;
    let signer = unlock_from(dir, src, password)?;
    let _l = staff::DirLock::acquire(dir)?;
    let now = now_unix();
    let p = build_groups_publication(&signer, &publish_inputs(dir)?, now, groups)?;
    write_publication(dir, &p)?;
    groups_info(dir)?.ok_or_else(|| anyhow!("The group list could not be signed"))
}

// ───────────────────────── 3d-2: távolról aláírt dokumentumok fogadása ─────────────────────────

/// Egy távolról feltöltött aláírt dokumentum legfeljebb ennyi idős lehet (másodperc).
pub const MAX_REMOTE_DOC_AGE_SECS: u64 = 3600;

/// Melyik művelet tölt fel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RemoteDocKind {
    /// `AdminPublishDirectory`: könyvtár, és ha van érvényes házirend, annak VÁLTOZATLAN
    /// beállításokkal újraaláírt változata.
    Directory,
    /// `AdminPublishPolicy`: új házirend, és ha van kiadott könyvtár, az újraaláírt könyvtár.
    Policy { delete_expired: bool },
    /// 3e-2 `AdminPublishGroups`: csak új csoportlista.
    Groups,
}

/// 3d-2: jóváhagyás rögzítése távolról (`AdminApprove`). A tanúsítvány a következő aláírt
/// közzététellel jön; a szerver semmit nem ír alá.
pub(super) fn remote_approve(
    dir: &Path,
    mailbox_id: &str,
    expected_fp: &str,
) -> Result<std::result::Result<(), &'static str>> {
    if !is_hex_id(mailbox_id) || !o::is_fingerprint(expected_fp) {
        return Ok(Err(E_BAD_REQUEST));
    }
    let _l = staff::DirLock::acquire(dir)?;
    if staff::active_member(dir, mailbox_id).is_none() {
        return Ok(Err(E_NOT_FOUND));
    }
    let Some((_, fp)) = load_claim(dir, mailbox_id) else {
        return Ok(Err(E_NOT_FOUND));
    };
    if fp != expected_fp {
        return Ok(Err(E_ADMIN_STALE));
    }
    staff::set_approval_locked(dir, mailbox_id, &fp)?;
    Ok(Ok(()))
}

fn doc_bytes(b64: Option<&str>, max: u64) -> std::result::Result<Option<Vec<u8>>, &'static str> {
    b64.map(|b| decode_b64url(b, max).map_err(|_| E_BAD_REQUEST)).transpose()
}

/// 3d-2: a távoli panel által aláírt könyvtár és/vagy házirend fogadása. A szerver ugyanúgy
/// ellenőrzi, mint a kliens (gyökér, szervezet, változat), és a saját állapotával is:
///
/// * a házirend változata nagyobb a valaha kiadottnál (`policy.version`), friss (1 óra);
///   `Directory` esetén a beállításai a mostani érvényes házirendéi; ha üzenet törlődne miatta,
///   `delete_expired` kell;
/// * a könyvtár változata nagyobb a mostaninál, friss, egyetlen gyökér (ez a cégkulcs), lejárati
///   ideje a házirendé; minden tanúsítványa egy aktív dolgozó ismert, jóváhagyott eszközéé, a
///   `staff.json` szerinti névvel és szereppel; a megtartott tanúsítványok bájtra azonosak, az újak
///   sorszáma nagyobb minden eddiginél; a visszavonási lista nem rövidül (csak lejárt elem esik ki),
///   és minden kimaradó érvényes tanúsítvány rajta van.
///
/// Elutasításnál semmi nem íródik ki (`Ok(Err(kód))`).
pub(super) fn accept_remote(
    dir: &Path,
    docs: &AdminSignedDocs,
    kind: RemoteDocKind,
) -> Result<std::result::Result<AdminPublishedBody, &'static str>> {
    let now = now_unix();
    let Some(fp) = org_fingerprint(dir)? else { return Ok(Err(E_NOT_FOUND)) };
    let new_dir = match doc_bytes(docs.directory_b64.as_deref(), MAX_DIRECTORY_BYTES) {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };
    let new_pol = match doc_bytes(docs.policy_b64.as_deref(), pol::MAX_POLICY_BYTES) {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };
    let new_groups = match doc_bytes(docs.groups_b64.as_deref(), gr::MAX_GROUPS_BYTES) {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };
    let _l = staff::DirLock::acquire(dir)?;
    let current_dir = directory_bytes(dir)?;
    let current_body = current_dir.as_deref().and_then(|b| o::peek_snapshot(b).ok());
    let org_id = current_body.as_ref().map(|b| b.org_id.clone()).unwrap_or_else(|| fp.clone());
    let anchor = TrustAnchor { org_id: Some(org_id), roots: vec![fp.clone()] };
    let current_policy = load_policy(dir).ok().flatten();
    let current_groups = load_groups(dir).ok().flatten();

    // ── a dokumentumok jelenléte a művelet szerint ──
    match kind {
        // Csak a csoportlista változik.
        RemoteDocKind::Groups if new_groups.is_none() || new_dir.is_some() || new_pol.is_some() => {
            return Ok(Err(E_BAD_REQUEST))
        }
        // 3e-2: a könyvtár minden újraaláírása a (kiadott, érvényes) csoportlistát is újraaláírja;
        // könyvtár nélkül, vagy kiadott lista nélkül csoportlista nem jöhet.
        RemoteDocKind::Directory | RemoteDocKind::Policy { .. }
            if new_groups.is_some() != (new_dir.is_some() && current_groups.is_some()) =>
        {
            return Ok(Err(if new_groups.is_some() { E_BAD_REQUEST } else { E_ADMIN_DOC }))
        }
        RemoteDocKind::Directory if new_dir.is_none() => return Ok(Err(E_BAD_REQUEST)),
        // A könyvtár minden újraaláírása a házirendet is újraaláírja (elavulás a visszatartás ellen).
        RemoteDocKind::Directory if current_policy.is_some() && new_pol.is_none() => return Ok(Err(E_ADMIN_DOC)),
        RemoteDocKind::Policy { .. } if new_pol.is_none() => return Ok(Err(E_BAD_REQUEST)),
        // Új házirendnél a kiadott könyvtár is újraaláírandó (lejárati idő), nem kiadottnál nem jöhet.
        RemoteDocKind::Policy { .. } if new_dir.is_some() != current_dir.is_some() => return Ok(Err(E_BAD_REQUEST)),
        _ => {}
    }

    // ── házirend ──
    let mut policy_settings = current_policy.as_ref().map(|p| p.body.settings.clone());
    let mut policy_version = None;
    if let Some(bytes) = &new_pol {
        let Ok(v) = pol::verify_policy(bytes, &anchor, now) else { return Ok(Err(E_ADMIN_DOC)) };
        if v.body.version <= policy_high_water(dir) || v.body.issued_unix + MAX_REMOTE_DOC_AGE_SECS < now {
            return Ok(Err(E_ADMIN_DOC));
        }
        match kind {
            // Újraaláírás: a beállítások nem változhatnak (azt az `AdminPublishPolicy` teszi, megerősítéssel).
            RemoteDocKind::Directory => {
                if policy_settings.as_ref() != Some(&v.body.settings) {
                    return Ok(Err(E_ADMIN_DOC));
                }
            }
            RemoteDocKind::Policy { delete_expired } => {
                let (expiring, _) = files_expiring_with_retention(dir, v.body.settings.retention_days)?;
                if expiring > 0 && !delete_expired {
                    return Ok(Err(E_ADMIN_CONFIRM));
                }
            }
            RemoteDocKind::Groups => return Ok(Err(E_BAD_REQUEST)),
        }
        policy_version = Some(v.body.version);
        policy_settings = Some(v.body.settings);
    }

    // ── könyvtár ──
    let mut directory_version = None;
    if let Some(bytes) = &new_dir {
        let Ok(v) = o::verify_snapshot(bytes, &anchor, now) else { return Ok(Err(E_ADMIN_DOC)) };
        let single_root = v.body.roots.len() == 1 && v.root_fps.first() == Some(&fp);
        let fresh = v.body.issued_unix + MAX_REMOTE_DOC_AGE_SECS >= now;
        let newer = current_body.as_ref().map(|c| v.body.version > c.version).unwrap_or(true);
        let max_age = match &policy_settings {
            Some(s) => s.max_directory_age_secs(),
            None => current_body.as_ref().map(|c| c.max_age_secs).unwrap_or(DEFAULT_MAX_DIRECTORY_AGE_SECS),
        };
        if !single_root || !fresh || !newer || v.skipped_certs != 0 || v.body.max_age_secs != max_age {
            return Ok(Err(E_ADMIN_DOC));
        }
        if let Err(code) = check_against_state(dir, &v, current_body.as_ref(), now) {
            return Ok(Err(code));
        }
        directory_version = Some(v.body.version);
    }

    // ── csoportlista (3e-2) ──
    let mut groups_version = None;
    if let Some(bytes) = &new_groups {
        let Ok(v) = gr::verify_groups(bytes, &anchor, now) else { return Ok(Err(E_ADMIN_DOC)) };
        if v.body.version <= groups_high_water(dir) || v.body.issued_unix + MAX_REMOTE_DOC_AGE_SECS < now {
            return Ok(Err(E_ADMIN_DOC));
        }
        let staff_ids: std::collections::HashSet<String> =
            staff::list_staff(dir)?.into_iter().map(|s| s.id).collect();
        match kind {
            // Újraaláírás: a csoportok a mostaniak, csak a törölt dolgozók maradhatnak ki.
            RemoteDocKind::Directory | RemoteDocKind::Policy { .. } => {
                let want = current_groups.as_ref().map(|g| gr::prune_members(&g.body.groups, &staff_ids));
                if want.as_ref() != Some(&v.body.groups) {
                    return Ok(Err(E_ADMIN_DOC));
                }
            }
            // Új lista: minden tag létező dolgozó (közben törölték: a panel frissítsen).
            RemoteDocKind::Groups => {
                if !unknown_members(&v.body.groups, &staff_ids).is_empty() {
                    return Ok(Err(E_ADMIN_STALE));
                }
            }
        }
        groups_version = Some(v.body.version);
    }

    // ── kiírás (mint helyben: házirend-változat, házirend, csoportlista-változat, csoportlista, könyvtár) ──
    if let (Some(bytes), Some(version)) = (&new_pol, policy_version) {
        write_file_atomic(&dir.join(POLICY_HWM_FILE), version.to_string().as_bytes())?;
        write_file_atomic(&dir.join(POLICY_FILE), bytes)?;
    }
    if let (Some(bytes), Some(version)) = (&new_groups, groups_version) {
        write_file_atomic(&dir.join(GROUPS_HWM_FILE), version.to_string().as_bytes())?;
        write_file_atomic(&dir.join(GROUPS_FILE), bytes)?;
    }
    if let Some(bytes) = &new_dir {
        write_file_atomic(&dir.join(DIRECTORY_FILE), bytes)?;
    }
    Ok(Ok(AdminPublishedBody { directory_version, policy_version, groups_version }))
}

/// A feltöltött könyvtár tartalma a szerver állapotához mérve (a hívó tartja a `DirLock`-ot).
fn check_against_state(
    dir: &Path,
    new: &VerifiedSnapshot,
    current: Option<&o::SnapshotBody>,
    now: u64,
) -> std::result::Result<(), &'static str> {
    let devices = publish_inputs(dir).and_then(|i| decode_inputs(&i)).map_err(|_| E_INTERNAL)?;
    let want: HashMap<String, Desired> = desired(&devices.devices).into_iter().map(|d| (d.mailbox_id.clone(), d)).collect();
    // A mostani könyvtár (aláírás nélkül nézve: a sajátunk) tanúsítványai és visszavonásai.
    let cur_certs: HashMap<u64, (&SignedCert, OrgCert)> = current
        .map(|c| {
            c.certs
                .iter()
                .filter_map(|sc| serde_json::from_str::<OrgCert>(&sc.cert).ok().map(|oc| (oc.serial, (sc, oc))))
                .collect()
        })
        .unwrap_or_default();
    let cur_revoked: HashMap<u64, &RevokedCert> =
        current.map(|c| c.revocations.iter().map(|r| (r.serial, r)).collect()).unwrap_or_default();
    let max_serial = cur_certs.keys().chain(cur_revoked.keys()).copied().max().unwrap_or(0);

    // Minden tanúsítvány: a kívánt állapot, a megtartottak változatlanok, az újak sorszáma nagyobb.
    let mut new_serials = std::collections::HashSet::new();
    for sc in &new.body.certs {
        let Ok(c) = serde_json::from_str::<OrgCert>(&sc.cert) else { return Err(E_ADMIN_DOC) };
        match cur_certs.get(&c.serial) {
            Some((old, _)) if *old != sc => return Err(E_ADMIN_DOC),
            Some(_) => {}
            None if c.serial <= max_serial => return Err(E_ADMIN_DOC),
            None => {}
        }
        let Some(w) = want.get(&c.device_id) else { return Err(E_ADMIN_STALE) };
        if w.staff_id != c.staff_id || w.fingerprint != c.fingerprint || w.role != c.role || w.name != c.display_name {
            return Err(E_ADMIN_STALE);
        }
        new_serials.insert(c.serial);
    }
    // Visszavonások: csak ismert sorszám; a mostaniak (le nem jártak) maradnak; minden kimaradó
    // érvényes tanúsítvány visszavonva.
    let new_revoked: std::collections::HashSet<u64> = new.body.revocations.iter().map(|r| r.serial).collect();
    if new_revoked.iter().any(|s| !cur_certs.contains_key(s) && !cur_revoked.contains_key(s)) {
        return Err(E_ADMIN_DOC);
    }
    if cur_revoked.values().any(|r| r.not_after > now && !new_revoked.contains(&r.serial)) {
        return Err(E_ADMIN_DOC);
    }
    let dropped_valid = cur_certs.values().any(|(_, c)| {
        c.not_after > now && !cur_revoked.contains_key(&c.serial) && !new_serials.contains(&c.serial) && !new_revoked.contains(&c.serial)
    });
    if dropped_valid {
        return Err(E_ADMIN_DOC);
    }
    Ok(())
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
