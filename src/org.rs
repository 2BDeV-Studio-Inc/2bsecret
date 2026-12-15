//! Vállalati mód, 2. fázis: szervezeti gyökérkulcs, eszköztanúsítványok (`OrgCert v1`) és az
//! aláírt címtár-pillanatkép (Directory Snapshot). Lásd `docs/BUSINESS-ROADMAP.md`, 2.1–2.4.
//!
//! Bizalmi modell (a kliens és a szerver közös része):
//! * A **gyökérkulcs** hibrid (Ed25519 + ML-DSA-65). A titkos fele a szerver adatkönyvtárában
//!   van, de Argon2id + AES-256-GCM-SIV védi egy külön **admin jelszóval**: a futó szerver nem
//!   tudja használni, csak az admin (felület vagy parancssor) a jelszó megadása után.
//! * A kliens a gyökérkulcs ujjlenyomatát a csatlakozási kódból rögzíti (pin). A pillanatkép
//!   gyökérlistát hordoz: egy rögzített gyökérrel aláírt pillanatkép új gyökeret vehet fel
//!   (keresztaláírás, a 4. fázis gyökérváltásához), így a formátum eleve több gyökeret kezel.
//! * Minden eszköz saját, a gyökér által aláírt **tanúsítványt** kap (12 hónap), sorszámmal.
//!   A visszavont sorszámok a pillanatkép visszavonási listájában vannak.
//! * A **pillanatkép** teljes tartalmát a gyökér írja alá; a változatszáma szigorúan nő
//!   (visszajátszás ellen), és a `max_age_secs`-nél régebbi pillanatkép elavultnak számít
//!   (a kliens figyelmeztet). A szerver visszatarthat, de nem hamisíthat.
//! * Bármilyen hibánál a kliens semmit nem változtat (fail closed).

use super::*;
use crate::proto::{hex_decode, hex_encode, is_hex_id};
use crate::sharing::{verify_hybrid, HybridSigner, PublicBundle};
use std::collections::HashSet;

// 3c: aláírt házirend (`OrgPolicy v1`), külön dokumentum.
#[path = "org_policy.rs"]
pub mod policy;

// 3e-2: aláírt csoportlista (`OrgGroups v1`), külön dokumentum.
#[path = "org_groups.rs"]
pub mod groups;

const ORG_KEY_FORMAT: &str = "2bsecret-org-key";
const ORG_KEY_VERSION: u32 = 1;
const SNAPSHOT_FORMAT: &str = "2bsecret-org-snapshot";
const SNAPSHOT_VERSION: u32 = 1;
const CERT_VERSION: u32 = 1;
const ORG_FP_DOMAIN: &[u8] = b"2BSecret org key fingerprint v1\0";
const CLAIM_DOMAIN: &[u8] = b"2BSecret org identity claim v1\0";
const CERT_DOMAIN: &[u8] = b"2BSecret-OrgCert-v1\0";
const SNAPSHOT_DOMAIN: &[u8] = b"2BSecret-OrgSnapshot-v1\0";

/// Egy aláírt pillanatkép legnagyobb mérete (1000 tanúsítvány kb. 11 MiB).
pub const MAX_DIRECTORY_BYTES: u64 = 16 * 1024 * 1024;
/// A pillanatkép legfeljebb ennyi tanúsítványt tartalmazhat (a névjegylista korlátja is ennyi).
pub const MAX_DIRECTORY_ENTRIES: usize = 1000;
/// Egy identitás-igénylés legnagyobb mérete.
pub const MAX_CLAIM_BYTES: u64 = 64 * 1024;
/// Egy tanúsítvány érvényessége (roadmap: alapból 12 hónap).
pub const CERT_VALIDITY_SECS: u64 = 365 * 24 * 3600;
/// Ennyivel a lejárat előtt a következő újraaláírás új tanúsítványt ad ki.
pub const CERT_RENEW_BEFORE_SECS: u64 = 30 * 24 * 3600;
/// A pillanatkép alapértelmezett legnagyobb kora (roadmap: `max_directory_age`, 7 nap).
pub const DEFAULT_MAX_DIRECTORY_AGE_SECS: u64 = 7 * 24 * 3600;
/// Legfeljebb ennyi gyökérkulcs lehet egyszerre érvényes (gyökérváltáshoz).
pub const MAX_ROOTS: usize = 4;
const MAX_REVOCATIONS: usize = 20_000;
/// Óraeltérés, amit a kiadási időknél eltűrünk.
const CLOCK_SKEW_SECS: u64 = 24 * 3600;

const ED25519_PK_LEN: usize = 32;
const ML_DSA_65_PK_LEN: usize = 1952;

pub const ROLE_MEMBER: &str = "member";
pub const ROLE_ADMIN: &str = "admin";

fn push_lp(buf: &mut Vec<u8>, part: &[u8]) {
    buf.extend_from_slice(&(part.len() as u32).to_be_bytes());
    buf.extend_from_slice(part);
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Egy ujjlenyomat alakja: pontosan 64 kisbetűs hex karakter.
pub fn is_fingerprint(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Dolgozónév: 1–64 karakter, vezérlőkarakter nélkül, szélein szóköz nélkül.
fn name_is_clean(name: &str) -> bool {
    let n = name.chars().count();
    (1..=64).contains(&n) && name.trim() == name && !name.chars().any(|c| c.is_control())
}

// ───────────────────────── Gyökérkulcs (publikus fele) ─────────────────────────

/// A gyökérkulcs publikus fele (base64).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct OrgPublicKey {
    pub ed25519_b64: String,
    pub ml_dsa_b64: String,
}

impl OrgPublicKey {
    fn raw(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let ed = B64
            .decode(&self.ed25519_b64)
            .map_err(|_| anyhow!("Invalid organisation key encoding"))?;
        let dsa = B64
            .decode(&self.ml_dsa_b64)
            .map_err(|_| anyhow!("Invalid organisation key encoding"))?;
        if ed.len() != ED25519_PK_LEN || dsa.len() != ML_DSA_65_PK_LEN {
            return Err(anyhow!("Invalid organisation key length"));
        }
        Ok((ed, dsa))
    }

    /// 256 bites ujjlenyomat a két publikus kulcs fölött (ezt rögzíti a kliens).
    pub fn fingerprint(&self) -> Result<String> {
        let (ed, dsa) = self.raw()?;
        let mut buf = Vec::with_capacity(ORG_FP_DOMAIN.len() + 8 + ed.len() + dsa.len());
        buf.extend_from_slice(ORG_FP_DOMAIN);
        push_lp(&mut buf, &ed);
        push_lp(&mut buf, &dsa);
        Ok(hex_encode(&Sha256::digest(&buf)))
    }

    /// Mindkét aláírás kell (Ed25519 ÉS ML-DSA); egy „félig érvényes” aláírás hiba.
    fn verify(&self, msg: &[u8], ed_sig_b64: &str, dsa_sig_b64: &str) -> Result<()> {
        let (ed, dsa) = self.raw()?;
        let ed_sig = B64.decode(ed_sig_b64).map_err(|_| anyhow!("Invalid signature encoding"))?;
        let dsa_sig = B64.decode(dsa_sig_b64).map_err(|_| anyhow!("Invalid signature encoding"))?;
        verify_hybrid(&ed, &dsa, msg, &ed_sig, &dsa_sig)
    }
}

// ───────────────────────── Gyökérkulcs (titkos fele, jelszóval védve) ─────────────────────────

/// A szerver adatkönyvtárában tárolt, jelszóval titkosított gyökérkulcs.
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct OrgKeyFile {
    pub format: String,
    pub version: u32,
    pub public: OrgPublicKey,
    pub created_unix: u64,
    pub argon2_mem_kib: u32,
    pub argon2_time_cost: u32,
    pub argon2_lanes: u32,
    pub salt_b64: String,
    /// nonce(12) ‖ AES-256-GCM-SIV(aláíró magok), az Argon2id-kulccsal.
    pub wrapped_b64: String,
}

/// A feloldott gyökérkulcs (csak az admin művelet idejére él a memóriában).
pub struct OrgSigner {
    signer: HybridSigner,
    pub public: OrgPublicKey,
    pub fingerprint: String,
}

impl OrgSigner {
    fn sign(&self, msg: &[u8]) -> Result<(String, String)> {
        let (ed, dsa) = self.signer.sign(msg)?;
        Ok((B64.encode(ed), B64.encode(dsa)))
    }
}

fn org_argon2_params() -> (u32, u32, u32) {
    // A tesztekben gyors paraméterek; a fájl a paramétereket tárolja.
    if cfg!(test) {
        (8 * 1024, 1, 1)
    } else {
        (ARGON2_MEM_KIB, ARGON2_TIME_COST, ARGON2_LANES)
    }
}

/// Új gyökérkulcs a megadott admin jelszóval. A jelszó erősségét a hívó (admin felület,
/// parancssor) ellenőrzi, nem ez a függvény.
pub fn create_org_key(password: &[u8]) -> Result<OrgKeyFile> {
    if password.is_empty() {
        return Err(anyhow!("The organisation password cannot be empty"));
    }
    let seeds = crate::sharing::generate_signing_seeds();
    let pubs = crate::sharing::signing_public_from_seeds(seeds.as_ref())?;
    let public = OrgPublicKey {
        ed25519_b64: B64.encode(&pubs.ed25519),
        ml_dsa_b64: B64.encode(&pubs.ml_dsa),
    };
    let mut salt = [0u8; ARGON2_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let (mem, time, lanes) = org_argon2_params();
    let wrapped = wrap_with_password(seeds.as_ref(), password, &salt, mem, time, lanes)?;
    let file = OrgKeyFile {
        format: ORG_KEY_FORMAT.into(),
        version: ORG_KEY_VERSION,
        public,
        created_unix: now_unix(),
        argon2_mem_kib: mem,
        argon2_time_cost: time,
        argon2_lanes: lanes,
        salt_b64: B64.encode(salt),
        wrapped_b64: B64.encode(wrapped),
    };
    unlock_org_key(&file, password).context("Self-check of the new organisation key failed")?;
    Ok(file)
}

/// A gyökérkulcs jelszavának cseréje (3d): ugyanaz a kulcs, új só és új Argon2id-csomagolás. A
/// régi jelszóval kell feloldani; az új jelszó erősségét a hívó ellenőrzi
/// ([`crate::check_admin_password_strength`]).
pub fn rewrap_org_key(file: &OrgKeyFile, old_password: &[u8], new_password: &[u8]) -> Result<OrgKeyFile> {
    if new_password.is_empty() {
        return Err(anyhow!("The organisation password cannot be empty"));
    }
    let seeds = unwrap_org_seeds(file, old_password)?;
    let mut salt = [0u8; ARGON2_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let (mem, time, lanes) = org_argon2_params();
    let wrapped = wrap_with_password(seeds.as_ref(), new_password, &salt, mem, time, lanes)?;
    let next = OrgKeyFile {
        argon2_mem_kib: mem,
        argon2_time_cost: time,
        argon2_lanes: lanes,
        salt_b64: B64.encode(salt),
        wrapped_b64: B64.encode(wrapped),
        ..file.clone()
    };
    let check = unlock_org_key(&next, new_password).context("Self-check of the re-wrapped organisation key failed")?;
    if check.public != file.public {
        return Err(anyhow!("Internal error: the re-wrapped key differs"));
    }
    Ok(next)
}

fn unwrap_org_seeds(file: &OrgKeyFile, password: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if file.format != ORG_KEY_FORMAT || file.version != ORG_KEY_VERSION {
        return Err(anyhow!("Unsupported organisation key file"));
    }
    let salt: [u8; ARGON2_SALT_LEN] = B64
        .decode(&file.salt_b64)
        .ok()
        .and_then(|v| v.as_slice().try_into().ok())
        .ok_or_else(|| anyhow!("The organisation key file is damaged"))?;
    let wrapped = B64
        .decode(&file.wrapped_b64)
        .map_err(|_| anyhow!("The organisation key file is damaged"))?;
    let seeds = unwrap_with_password(
        &wrapped,
        password,
        &salt,
        file.argon2_mem_kib,
        file.argon2_time_cost,
        file.argon2_lanes,
    )
    .map_err(|_| anyhow!("Wrong organisation password (or the key file is damaged)"))?;
    Ok(Zeroizing::new(seeds.to_vec()))
}

/// A gyökérkulcs feloldása. Rossz jelszónál, sérült fájlnál vagy ha a titkos és a
/// publikus fél nem illik össze, hibát ad (fail closed).
pub fn unlock_org_key(file: &OrgKeyFile, password: &[u8]) -> Result<OrgSigner> {
    let seeds = unwrap_org_seeds(file, password)?;
    let pubs = crate::sharing::signing_public_from_seeds(&seeds)?;
    if B64.encode(&pubs.ed25519) != file.public.ed25519_b64
        || B64.encode(&pubs.ml_dsa) != file.public.ml_dsa_b64
    {
        return Err(anyhow!(
            "The organisation key file is inconsistent (the public key does not match the secret key)"
        ));
    }
    Ok(OrgSigner {
        signer: HybridSigner::from_seeds(&seeds)?,
        fingerprint: file.public.fingerprint()?,
        public: file.public.clone(),
    })
}

// ───────────────────────── Identitás-igénylés ─────────────────────────

/// A dolgozó eszközének igénylése: „ez a postaláda ehhez az identitáshoz tartozik”.
/// Az identitás saját hibrid kulcsa írja alá (birtoklás-bizonyítás).
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct IdentityClaim {
    pub mailbox_id: String,
    pub bundle: PublicBundle,
    pub created_unix: u64,
    pub sig_ed25519_b64: String,
    pub sig_ml_dsa_b64: String,
}

pub(crate) fn claim_message(mailbox_id: &str, bundle: &PublicBundle, created_unix: u64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(8192);
    msg.extend_from_slice(CLAIM_DOMAIN);
    push_lp(&mut msg, mailbox_id.as_bytes());
    for part in [
        &bundle.x25519_b64,
        &bundle.ml_kem_b64,
        &bundle.ed25519_b64,
        &bundle.ml_dsa_b64,
    ] {
        push_lp(&mut msg, part.as_bytes());
    }
    msg.extend_from_slice(&created_unix.to_be_bytes());
    msg
}

impl IdentityClaim {
    /// Teljes ellenőrzés (szerkezet, kulcsok, aláírás). Vissza: az identitás ujjlenyomata.
    pub fn verify(&self) -> Result<String> {
        if !is_hex_id(&self.mailbox_id) {
            return Err(anyhow!("The identity claim has an invalid mailbox id"));
        }
        let fingerprint = self.bundle.fingerprint()?;
        let ed = B64
            .decode(&self.bundle.ed25519_b64)
            .map_err(|_| anyhow!("Invalid Ed25519 public key encoding"))?;
        let dsa = B64
            .decode(&self.bundle.ml_dsa_b64)
            .map_err(|_| anyhow!("Invalid ML-DSA public key encoding"))?;
        let ed_sig = B64
            .decode(&self.sig_ed25519_b64)
            .map_err(|_| anyhow!("Invalid signature encoding"))?;
        let dsa_sig = B64
            .decode(&self.sig_ml_dsa_b64)
            .map_err(|_| anyhow!("Invalid signature encoding"))?;
        let msg = claim_message(&self.mailbox_id, &self.bundle, self.created_unix);
        verify_hybrid(&ed, &dsa, &msg, &ed_sig, &dsa_sig)
            .map_err(|_| anyhow!("The identity claim signature is invalid"))?;
        Ok(fingerprint)
    }

    pub fn parse(bytes: &[u8]) -> Result<IdentityClaim> {
        if bytes.len() as u64 > MAX_CLAIM_BYTES {
            return Err(anyhow!("The identity claim is too large"));
        }
        serde_json::from_slice(bytes).map_err(|_| anyhow!("Invalid identity claim"))
    }
}

// ───────────────────────── Tanúsítvány (OrgCert v1) ─────────────────────────

/// Egy eszköz tanúsítványa: a gyökér igazolja, hogy a kulcscsomag a dolgozó eszközéé.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct OrgCert {
    pub v: u32,
    pub org_id: String,
    pub staff_id: String,
    pub display_name: String,
    /// Az eszköz azonosítója: a postaládája.
    pub device_id: String,
    pub serial: u64,
    pub not_before: u64,
    pub not_after: u64,
    /// `member` vagy `admin` (a 3. fázis házirendjeihez).
    pub role: String,
    pub fingerprint: String,
    pub bundle: PublicBundle,
}

/// Aláírt tanúsítvány: a pontos JSON-bájtokat írja alá a gyökér (nincs szükség kanonikus JSON-ra).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct SignedCert {
    pub cert: String,
    /// Az aláíró gyökérkulcs ujjlenyomata.
    pub root_fp: String,
    pub sig_ed25519_b64: String,
    pub sig_ml_dsa_b64: String,
}

fn domain_msg(domain: &[u8], body: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(domain.len() + body.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(body.as_bytes());
    msg
}

fn check_cert_shape(c: &OrgCert) -> Result<()> {
    if c.v != CERT_VERSION {
        return Err(anyhow!("Unsupported certificate version"));
    }
    if !is_fingerprint(&c.org_id)
        || !is_hex_id(&c.staff_id)
        || !is_hex_id(&c.device_id)
        || !name_is_clean(&c.display_name)
        || !(c.role == ROLE_MEMBER || c.role == ROLE_ADMIN)
        || c.serial == 0
        || c.not_after <= c.not_before
        || c.not_after - c.not_before > 2 * CERT_VALIDITY_SECS
    {
        return Err(anyhow!("The certificate is malformed"));
    }
    if c.bundle.fingerprint()? != c.fingerprint {
        return Err(anyhow!("The certificate fingerprint does not match its keys"));
    }
    Ok(())
}

/// Tanúsítvány kiadása (aláírás a gyökérrel).
pub fn sign_cert(signer: &OrgSigner, cert: &OrgCert) -> Result<SignedCert> {
    check_cert_shape(cert)?;
    let json = serde_json::to_string(cert)?;
    let (ed, dsa) = signer.sign(&domain_msg(CERT_DOMAIN, &json))?;
    Ok(SignedCert {
        cert: json,
        root_fp: signer.fingerprint.clone(),
        sig_ed25519_b64: ed,
        sig_ml_dsa_b64: dsa,
    })
}

/// Egy (aláírásában hibátlan) tanúsítvány időbeli állapota.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertTime {
    Valid,
    NotYetValid,
    Expired,
}

/// A tanúsítvány aláírásának és szerkezetének ellenőrzése a megadott gyökerekkel.
/// Vissza: a tanúsítvány és az időbeli állapota (a hívó dönt róla).
pub fn verify_cert_signature(
    sc: &SignedCert,
    roots: &[OrgPublicKey],
    org_id: &str,
    now: u64,
) -> Result<(OrgCert, CertTime)> {
    let root = roots
        .iter()
        .find(|r| r.fingerprint().map(|f| f == sc.root_fp).unwrap_or(false))
        .ok_or_else(|| anyhow!("The certificate is signed by an unknown organisation key"))?;
    root.verify(&domain_msg(CERT_DOMAIN, &sc.cert), &sc.sig_ed25519_b64, &sc.sig_ml_dsa_b64)
        .map_err(|_| anyhow!("The certificate signature is invalid"))?;
    let c: OrgCert = serde_json::from_str(&sc.cert).map_err(|_| anyhow!("The certificate is malformed"))?;
    check_cert_shape(&c)?;
    if c.org_id != org_id {
        return Err(anyhow!("The certificate belongs to a different organisation"));
    }
    let t = if c.not_before > now + CLOCK_SKEW_SECS {
        CertTime::NotYetValid
    } else if c.not_after <= now {
        CertTime::Expired
    } else {
        CertTime::Valid
    };
    Ok((c, t))
}

/// Egy tanúsítvány teljes ellenőrzése: aláírás (mindkét algoritmus), szervezet, idő (tűréssel),
/// visszavonás, ujjlenyomat. Bármilyen hiba: elutasítás.
pub fn verify_cert(
    sc: &SignedCert,
    roots: &[OrgPublicKey],
    org_id: &str,
    now: u64,
    revoked: &HashSet<u64>,
) -> Result<OrgCert> {
    let (c, t) = verify_cert_signature(sc, roots, org_id, now)?;
    match t {
        CertTime::NotYetValid => return Err(anyhow!("The certificate is not valid yet")),
        CertTime::Expired => return Err(anyhow!("The certificate has expired")),
        CertTime::Valid => {}
    }
    if revoked.contains(&c.serial) {
        return Err(anyhow!("The certificate has been revoked"));
    }
    Ok(c)
}

// ───────────────────────── Címtár-pillanatkép ─────────────────────────

/// Egy visszavont tanúsítvány.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct RevokedCert {
    pub serial: u64,
    pub staff_id: String,
    pub device_id: String,
    pub fingerprint: String,
    /// `disabled`, `removed`, `revoked`, `key-changed` vagy `superseded`.
    pub reason: String,
    pub revoked_unix: u64,
    /// A visszavont tanúsítvány lejárata: utána a bejegyzés elhagyható.
    pub not_after: u64,
}

/// A pillanatkép aláírt tartalma.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct SnapshotBody {
    pub format: String,
    pub v: u32,
    pub org_id: String,
    /// Szigorúan növekvő változatszám: a kliens kisebbet nem fogad el.
    pub version: u64,
    pub issued_unix: u64,
    /// Ennél régebbi pillanatkép elavult (a kliens figyelmeztet; házirend, 3. fázis).
    pub max_age_secs: u64,
    /// Az érvényes gyökérkulcsok (legalább egy; gyökérváltáskor több).
    pub roots: Vec<OrgPublicKey>,
    pub certs: Vec<SignedCert>,
    pub revocations: Vec<RevokedCert>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct RootSig {
    pub root_fp: String,
    pub sig_ed25519_b64: String,
    pub sig_ml_dsa_b64: String,
}

/// A tárolt és kiadott alak: a törzs pontos bájtjait írják alá a gyökerek.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedSnapshot {
    body: String,
    sigs: Vec<RootSig>,
}

/// Amit a kliens a pillanatkép ellenőrzéséhez rögzít.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct TrustAnchor {
    /// A szervezet azonosítója (az első elfogadott pillanatképből); `None` az első szinkron előtt.
    pub org_id: Option<String>,
    /// A megbízható gyökérkulcsok ujjlenyomatai (kezdetben a csatlakozási kódból).
    pub roots: Vec<String>,
}

/// Egy ellenőrzött pillanatkép.
#[derive(Clone, Debug)]
pub struct VerifiedSnapshot {
    pub body: SnapshotBody,
    /// A most érvényes, nem visszavont tanúsítványok (eszközök).
    pub certs: Vec<OrgCert>,
    /// A kihagyott (lejárt vagy még nem érvényes) tanúsítványok száma.
    pub skipped_certs: usize,
    /// A pillanatkép által megnevezett gyökerek ujjlenyomatai (az új horgony).
    pub root_fps: Vec<String>,
    /// Régebbi, mint a `max_age_secs`.
    pub stale: bool,
}

impl VerifiedSnapshot {
    pub fn anchor(&self) -> TrustAnchor {
        TrustAnchor {
            org_id: Some(self.body.org_id.clone()),
            roots: self.root_fps.clone(),
        }
    }

    pub fn revoked_serials(&self) -> HashSet<u64> {
        self.body.revocations.iter().map(|r| r.serial).collect()
    }
}

/// Új pillanatkép aláírása. Az aláíró gyökérnek szerepelnie kell a `roots` listában.
pub fn sign_snapshot(signer: &OrgSigner, body: &SnapshotBody) -> Result<Vec<u8>> {
    if !body.roots.iter().any(|r| *r == signer.public) {
        return Err(anyhow!("The signing root is not listed in the snapshot"));
    }
    let json = serde_json::to_string(body)?;
    let (ed, dsa) = signer.sign(&domain_msg(SNAPSHOT_DOMAIN, &json))?;
    let out = serde_json::to_vec(&SignedSnapshot {
        body: json,
        sigs: vec![RootSig {
            root_fp: signer.fingerprint.clone(),
            sig_ed25519_b64: ed,
            sig_ml_dsa_b64: dsa,
        }],
    })?;
    if out.len() as u64 > MAX_DIRECTORY_BYTES {
        return Err(anyhow!("The organisation directory is too large"));
    }
    // Kör-ellenőrzés a saját gyökérrel.
    let anchor = TrustAnchor { org_id: Some(body.org_id.clone()), roots: vec![signer.fingerprint.clone()] };
    verify_snapshot(&out, &anchor, body.issued_unix).context("Self-check of the new snapshot failed")?;
    Ok(out)
}

/// A pillanatkép törzse ellenőrzés nélkül (a szerver így olvassa ki a változatszámot és a
/// tanúsítványokat a kiszolgáláshoz; a kliens SOHA ne ezt használja).
pub fn peek_snapshot(bytes: &[u8]) -> Result<SnapshotBody> {
    if bytes.len() as u64 > MAX_DIRECTORY_BYTES {
        return Err(anyhow!("The organisation directory is too large"));
    }
    let signed: SignedSnapshot =
        serde_json::from_slice(bytes).map_err(|_| anyhow!("The organisation directory is damaged"))?;
    serde_json::from_str(&signed.body).map_err(|_| anyhow!("The organisation directory is damaged"))
}

/// Egy aláírt pillanatkép teljes ellenőrzése a rögzített horgonnyal.
///
/// * legalább egy, a horgonyban rögzített gyökér hibrid aláírása kell (hibás aláírás bárhol,
///   vagy nem listázott gyökér aláírása: elutasítás);
/// * a szervezet azonosítója egyezik (ha már rögzített);
/// * minden tanúsítvány aláírása, szerkezete és ujjlenyomata hibátlan; a lejárt vagy még nem
///   érvényes tanúsítvány kimarad; visszavont tanúsítvány a listában: elutasítás;
/// * ismétlődő eszköz, ujjlenyomat vagy sorszám: elutasítás.
pub fn verify_snapshot(bytes: &[u8], anchor: &TrustAnchor, now: u64) -> Result<VerifiedSnapshot> {
    if bytes.len() as u64 > MAX_DIRECTORY_BYTES {
        return Err(anyhow!("The organisation directory is too large"));
    }
    let signed: SignedSnapshot =
        serde_json::from_slice(bytes).map_err(|_| anyhow!("The organisation directory is damaged"))?;
    let body: SnapshotBody =
        serde_json::from_str(&signed.body).map_err(|_| anyhow!("The organisation directory is damaged"))?;
    if body.format != SNAPSHOT_FORMAT || body.v != SNAPSHOT_VERSION {
        return Err(anyhow!("Unsupported organisation directory format"));
    }
    if body.roots.is_empty()
        || body.roots.len() > MAX_ROOTS
        || signed.sigs.is_empty()
        || signed.sigs.len() > MAX_ROOTS
    {
        return Err(anyhow!("The organisation directory has an invalid set of organisation keys"));
    }
    let mut root_fps = Vec::new();
    for r in &body.roots {
        let fp = r.fingerprint()?;
        if root_fps.contains(&fp) {
            return Err(anyhow!("The organisation directory lists a key twice"));
        }
        root_fps.push(fp);
    }
    let msg = domain_msg(SNAPSHOT_DOMAIN, &signed.body);
    let mut trusted_ok = false;
    for s in &signed.sigs {
        let idx = root_fps
            .iter()
            .position(|f| *f == s.root_fp)
            .ok_or_else(|| anyhow!("The organisation directory is signed by an unlisted key"))?;
        body.roots[idx]
            .verify(&msg, &s.sig_ed25519_b64, &s.sig_ml_dsa_b64)
            .map_err(|_| anyhow!("The organisation directory signature is invalid"))?;
        if anchor.roots.contains(&s.root_fp) {
            trusted_ok = true;
        }
    }
    if !trusted_ok {
        return Err(anyhow!(
            "The organisation directory is not signed by the organisation key in your enrolment \
             code. Do not trust it; ask your administrator."
        ));
    }
    if !is_fingerprint(&body.org_id) {
        return Err(anyhow!("The organisation directory has an invalid organisation id"));
    }
    if let Some(id) = &anchor.org_id {
        if *id != body.org_id {
            return Err(anyhow!("The organisation directory belongs to a different organisation"));
        }
    }
    if body.issued_unix > now + CLOCK_SKEW_SECS {
        return Err(anyhow!("The organisation directory is dated in the future (check the clock)"));
    }
    if body.max_age_secs < 3600 || body.max_age_secs > 365 * 24 * 3600 {
        return Err(anyhow!("The organisation directory has an invalid maximum age"));
    }
    if body.certs.len() > MAX_DIRECTORY_ENTRIES || body.revocations.len() > MAX_REVOCATIONS {
        return Err(anyhow!("The organisation directory is too large"));
    }
    let mut revoked = HashSet::new();
    for r in &body.revocations {
        if !is_hex_id(&r.staff_id)
            || !is_hex_id(&r.device_id)
            || !is_fingerprint(&r.fingerprint)
            || r.reason.is_empty()
            || r.reason.len() > 32
        {
            return Err(anyhow!("The organisation directory has an invalid revocation entry"));
        }
        revoked.insert(r.serial);
    }
    let mut certs = Vec::new();
    let mut skipped = 0usize;
    let (mut serials, mut devices, mut fps) = (HashSet::new(), HashSet::new(), HashSet::new());
    for sc in &body.certs {
        let (c, t) = verify_cert_signature(sc, &body.roots, &body.org_id, now)?;
        if revoked.contains(&c.serial) {
            return Err(anyhow!("The organisation directory lists a revoked certificate as valid"));
        }
        if !serials.insert(c.serial) {
            return Err(anyhow!("The organisation directory contains a duplicate certificate"));
        }
        if t != CertTime::Valid {
            skipped += 1;
            continue;
        }
        if !devices.insert(c.device_id.clone()) || !fps.insert(c.fingerprint.clone()) {
            return Err(anyhow!("The organisation directory contains a duplicate device"));
        }
        certs.push(c);
    }
    let stale = now.saturating_sub(body.issued_unix) > body.max_age_secs;
    Ok(VerifiedSnapshot { body, certs, skipped_certs: skipped, root_fps, stale })
}

/// Egy gyökérkulcs-ujjlenyomat ellenőrzése (a csatlakozási kódban).
pub fn validate_org_fp(fp: &str) -> Result<()> {
    if is_fingerprint(fp) && hex_decode(fp).is_some() {
        Ok(())
    } else {
        Err(anyhow!("Invalid organisation key fingerprint"))
    }
}

/// Pillanatkép-törzs összeállítása (a szerver használja).
pub fn new_snapshot_body(
    signer: &OrgSigner,
    org_id: &str,
    version: u64,
    issued_unix: u64,
    max_age_secs: u64,
    certs: Vec<SignedCert>,
    revocations: Vec<RevokedCert>,
) -> SnapshotBody {
    SnapshotBody {
        format: SNAPSHOT_FORMAT.into(),
        v: SNAPSHOT_VERSION,
        org_id: org_id.to_string(),
        version,
        issued_unix,
        max_age_secs,
        roots: vec![signer.public.clone()],
        certs,
        revocations,
    }
}

/// Új tanúsítvány-törzs (a szerver használja).
#[allow(clippy::too_many_arguments)]
pub fn new_cert(
    org_id: &str,
    staff_id: &str,
    display_name: &str,
    device_id: &str,
    serial: u64,
    now: u64,
    role: &str,
    bundle: PublicBundle,
) -> Result<OrgCert> {
    Ok(OrgCert {
        v: CERT_VERSION,
        org_id: org_id.to_string(),
        staff_id: staff_id.to_string(),
        display_name: display_name.to_string(),
        device_id: device_id.to_string(),
        serial,
        not_before: now.saturating_sub(300),
        not_after: now + CERT_VALIDITY_SECS,
        role: role.to_string(),
        fingerprint: bundle.fingerprint()?,
        bundle,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const PW: &[u8] = b"org admin password for tests 7";

    /// Érvényes kulcscsomag (kulcstár nélkül), a hozzá tartozó aláíróval.
    pub(crate) fn test_identity() -> (PublicBundle, HybridSigner) {
        let seeds = crate::sharing::generate_signing_seeds();
        let pubs = crate::sharing::signing_public_from_seeds(seeds.as_ref()).unwrap();
        let x = StaticSecret::random_from_rng(OsRng);
        let dk = DecapsulationKey768::generate();
        let ek = dk.encapsulation_key().clone();
        (
            PublicBundle {
                x25519_b64: B64.encode(PublicKey::from(&x).as_bytes()),
                ml_kem_b64: B64.encode(ek.to_bytes().as_slice()),
                ed25519_b64: B64.encode(&pubs.ed25519),
                ml_dsa_b64: B64.encode(&pubs.ml_dsa),
            },
            HybridSigner::from_seeds(seeds.as_ref()).unwrap(),
        )
    }

    fn rid() -> String {
        crate::proto::random_hex_id()
    }

    fn signer() -> OrgSigner {
        unlock_org_key(&create_org_key(PW).unwrap(), PW).unwrap()
    }

    fn cert(s: &OrgSigner, name: &str, serial: u64, now: u64) -> SignedCert {
        let c = new_cert(&s.fingerprint, &rid(), name, &rid(), serial, now, ROLE_MEMBER, test_identity().0).unwrap();
        sign_cert(s, &c).unwrap()
    }

    fn snapshot(s: &OrgSigner, version: u64, now: u64, certs: Vec<SignedCert>, rev: Vec<RevokedCert>) -> Vec<u8> {
        let body = new_snapshot_body(s, &s.fingerprint, version, now, DEFAULT_MAX_DIRECTORY_AGE_SECS, certs, rev);
        sign_snapshot(s, &body).unwrap()
    }

    fn anchor(s: &OrgSigner) -> TrustAnchor {
        TrustAnchor { org_id: None, roots: vec![s.fingerprint.clone()] }
    }

    #[test]
    fn org_key_roundtrip_and_wrong_password() {
        let f = create_org_key(PW).unwrap();
        let s = unlock_org_key(&f, PW).unwrap();
        assert_eq!(s.public, f.public);
        assert!(unlock_org_key(&f, b"wrong password entirely").is_err());
        assert!(create_org_key(b"").is_err());
        let other = create_org_key(PW).unwrap();
        let mut forged = f.clone();
        forged.public = other.public.clone();
        assert!(unlock_org_key(&forged, PW).is_err());
        assert!(validate_org_fp(&s.fingerprint).is_ok());
        assert!(validate_org_fp("abc").is_err());
    }

    #[test]
    fn cert_roundtrip_and_every_rejection() {
        let s = signer();
        let now = now_unix();
        let roots = vec![s.public.clone()];
        let none = HashSet::new();
        let sc = cert(&s, "Kiss Anna", 7, now);
        let c = verify_cert(&sc, &roots, &s.fingerprint, now, &none).unwrap();
        assert_eq!((c.serial, c.display_name.as_str(), c.role.as_str()), (7, "Kiss Anna", ROLE_MEMBER));
        // módosított tanúsítvány
        let mut t = sc.clone();
        t.cert = t.cert.replace("Kiss Anna", "Kiss Anba");
        assert!(verify_cert(&t, &roots, &s.fingerprint, now, &none).is_err());
        // lejárt, még nem érvényes
        assert!(verify_cert(&sc, &roots, &s.fingerprint, now + CERT_VALIDITY_SECS + 10, &none).is_err());
        assert!(verify_cert(&sc, &roots, &s.fingerprint, now - 3 * CLOCK_SKEW_SECS, &none).is_err());
        // rossz szervezet, idegen gyökér
        assert!(verify_cert(&sc, &roots, &"0".repeat(64), now, &none).is_err());
        let other = signer();
        assert!(verify_cert(&sc, &[other.public.clone()], &s.fingerprint, now, &none).is_err());
        // visszavont
        assert!(verify_cert(&sc, &roots, &s.fingerprint, now, &HashSet::from([7u64])).is_err());
        // félig érvényes: csak az egyik aláírás jó
        let mut half = sc.clone();
        half.sig_ml_dsa_b64 = cert(&s, "Kiss Anna", 7, now).sig_ml_dsa_b64;
        assert!(verify_cert(&half, &roots, &s.fingerprint, now, &none).is_err());
        let mut half2 = sc.clone();
        half2.sig_ed25519_b64 = B64.encode([0u8; 64]);
        assert!(verify_cert(&half2, &roots, &s.fingerprint, now, &none).is_err());
        // ujjlenyomat nem egyezik a kulcsokkal, ismeretlen szerepkör: már kiadni sem lehet
        let mut bad = new_cert(&s.fingerprint, &rid(), "X", &rid(), 1, now, ROLE_MEMBER, test_identity().0).unwrap();
        bad.fingerprint = "0".repeat(64);
        assert!(sign_cert(&s, &bad).is_err());
        let bad_role = new_cert(&s.fingerprint, &rid(), "X", &rid(), 1, now, "root", test_identity().0).unwrap();
        assert!(sign_cert(&s, &bad_role).is_err());
    }

    #[test]
    fn snapshot_verify_tamper_rollback_inputs_and_stale() {
        let s = signer();
        let now = now_unix();
        let bytes = snapshot(&s, 5, now, vec![cert(&s, "Kiss Anna", 1, now), cert(&s, "Nagy Béla", 2, now)], vec![]);
        let v = verify_snapshot(&bytes, &anchor(&s), now).unwrap();
        assert_eq!((v.body.version, v.certs.len(), v.stale), (5, 2, false));
        assert_eq!(v.anchor().org_id.as_deref(), Some(s.fingerprint.as_str()));
        // elavult (de érvényes): figyelmeztetés, nem hiba
        assert!(verify_snapshot(&bytes, &anchor(&s), now + DEFAULT_MAX_DIRECTORY_AGE_SECS + 10).unwrap().stale);
        // a tanúsítványok lejárta után kimaradnak
        let late = verify_snapshot(&bytes, &anchor(&s), now + CERT_VALIDITY_SECS + 10).unwrap();
        assert_eq!((late.certs.len(), late.skipped_certs), (0, 2));
        // jövőbeli
        assert!(verify_snapshot(&bytes, &anchor(&s), now - 3 * CLOCK_SKEW_SECS).is_err());
        // más szervezet rögzítve
        let mut a = anchor(&s);
        a.org_id = Some("1".repeat(64));
        assert!(verify_snapshot(&bytes, &a, now).is_err());
        // nem rögzített gyökér (a szerver saját gyökérrel írt alá)
        let evil = signer();
        let evil_bytes = snapshot(&evil, 6, now, vec![cert(&evil, "Mallory", 1, now)], vec![]);
        assert!(verify_snapshot(&evil_bytes, &anchor(&s), now).is_err());
        // módosított törzs
        let mut signed: SignedSnapshot = serde_json::from_slice(&bytes).unwrap();
        signed.body = signed.body.replace("\"version\":5", "\"version\":6");
        assert!(verify_snapshot(&serde_json::to_vec(&signed).unwrap(), &anchor(&s), now).is_err());
        // hiányzó aláírás
        let mut nosig: SignedSnapshot = serde_json::from_slice(&bytes).unwrap();
        nosig.sigs.clear();
        assert!(verify_snapshot(&serde_json::to_vec(&nosig).unwrap(), &anchor(&s), now).is_err());
        // a szerver egy tárolt tanúsítványt kicserél: elutasítva
        let mut swapped: SignedSnapshot = serde_json::from_slice(&bytes).unwrap();
        let mut body: SnapshotBody = serde_json::from_str(&swapped.body).unwrap();
        body.certs[0] = cert(&evil, "Kiss Anna", 1, now);
        swapped.body = serde_json::to_string(&body).unwrap();
        assert!(verify_snapshot(&serde_json::to_vec(&swapped).unwrap(), &anchor(&s), now).is_err());
        // szemét
        assert!(verify_snapshot(b"{}", &anchor(&s), now).is_err());
    }

    #[test]
    fn snapshot_rejects_revoked_and_duplicate_certs_and_supports_two_roots() {
        let s = signer();
        let now = now_unix();
        let c1 = cert(&s, "A", 1, now);
        let c1_body: OrgCert = serde_json::from_str(&c1.cert).unwrap();
        let rev = RevokedCert {
            serial: 1,
            staff_id: c1_body.staff_id.clone(),
            device_id: c1_body.device_id.clone(),
            fingerprint: c1_body.fingerprint.clone(),
            reason: "disabled".into(),
            revoked_unix: now,
            not_after: c1_body.not_after,
        };
        let body = new_snapshot_body(&s, &s.fingerprint, 1, now, DEFAULT_MAX_DIRECTORY_AGE_SECS, vec![c1.clone()], vec![rev.clone()]);
        assert!(sign_snapshot(&s, &body).is_err(), "a revoked cert listed as valid");
        let ok = snapshot(&s, 2, now, vec![], vec![rev]);
        assert!(verify_snapshot(&ok, &anchor(&s), now).unwrap().revoked_serials().contains(&1));
        let body = new_snapshot_body(&s, &s.fingerprint, 3, now, DEFAULT_MAX_DIRECTORY_AGE_SECS, vec![c1.clone(), c1], vec![]);
        assert!(sign_snapshot(&s, &body).is_err(), "duplicate");

        // Két gyökér (gyökérváltás): a régi gyökérrel aláírt pillanatkép felveszi az újat,
        // az új gyökér tanúsítványai érvényesek; a horgony bővül.
        let new_root = signer();
        let mut body = new_snapshot_body(&s, &s.fingerprint, 4, now, DEFAULT_MAX_DIRECTORY_AGE_SECS, vec![], vec![]);
        let nc = new_cert(&s.fingerprint, &rid(), "C", &rid(), 9, now, ROLE_MEMBER, test_identity().0).unwrap();
        body.certs.push(sign_cert(&new_root, &nc).unwrap());
        body.roots.push(new_root.public.clone());
        let bytes = sign_snapshot(&s, &body).unwrap();
        let v = verify_snapshot(&bytes, &anchor(&s), now).unwrap();
        assert_eq!(v.certs.len(), 1);
        assert!(v.anchor().roots.contains(&new_root.fingerprint));
    }

    #[test]
    fn identity_claim_is_bound_to_mailbox() {
        let (b, signer) = test_identity();
        let mid = rid();
        let created = now_unix();
        let (ed, dsa) = signer.sign(&claim_message(&mid, &b, created)).unwrap();
        let mut c = IdentityClaim {
            mailbox_id: mid,
            bundle: b.clone(),
            created_unix: created,
            sig_ed25519_b64: B64.encode(ed),
            sig_ml_dsa_b64: B64.encode(dsa),
        };
        assert_eq!(c.verify().unwrap(), b.fingerprint().unwrap());
        c.mailbox_id = rid();
        assert!(c.verify().is_err());
        assert!(IdentityClaim::parse(b"{").is_err());
    }
}
