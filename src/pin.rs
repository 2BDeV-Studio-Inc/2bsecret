//! 3b: helyi feloldás PIN-nel.
//!
//! A PIN egy **második burkolás** az identitás titka körül; a mesterjelszós burkolás változatlanul
//! megmarad mellette (az a tartalék út, és a PIN beállításához is az kell).
//!
//! ```text
//! K_pin = HKDF-SHA256(ikm = Argon2id(PIN, só) ‖ bors, info = "2BSecret PIN unlock v1")
//! pin_unlock.json: AES-256-GCM-SIV(K_pin, titok), AAD = tartomány ‖ ujjlenyomat ‖ wrap_id
//! ```
//!
//! A **bors** 32 véletlen bájt, ami csak az OS-kulcstárban (Linux/macOS) vagy DPAPI-val védve
//! (Windows) létezik. Bors nélkül a PIN-nek nincs értelme: hat számjegy offline gyorsan
//! végigpróbálható, ezért a PIN-burok csak a borssal együtt ad védelmet. Ha a bors nem érhető el,
//! a PIN nem használható (zárt hiba), a mesterjelszó igen.
//!
//! **Hibás-próba számláló:** `pin_state.json`, a borsból képzett HMAC-kal védve, és az
//! OS-kulcstárban is tükrözve (Linux: Secret Service, macOS: Keychain, Windows:
//! Hitelesítőadat-kezelő); a kettő közül a nagyobbik számít (a fájl egymagában visszaállítható).
//! Tükör nélkül (kulcstár nélküli build) a PIN nem használható.
//! A számlálót a próba ELŐTT növeljük, így a program megölése a próba közben sem nullázza. Sérült
//! vagy hamisított számláló: zárt hiba (kimerültnek számít). [`MAX_PIN_FAILS`] hibás PIN után a
//! PIN-burok és a bors törlődik; a mesterjelszóval tovább lehet lépni és új PIN-t beállítani.
//! A feloldott identitás egy kifejezett [`UnlockedIdentity`] objektum (nincs globális munkamenet).
//! A kulcstárhoz hozzáférő helyi támadó ellen a számláló nem véd (a fájlokat és a borsot is
//! lemásolhatja, és offline próbálgathat); ezt a SECURITY.md kimondja.

use crate::{
    check_key_material, derive_master_key, load_identity, unlock_identity_secret, write_file_atomic,
    UnlockedIdentity, ARGON2_LANES, ARGON2_MEM_KIB, ARGON2_SALT_LEN, ARGON2_TIME_COST, FULL_SK_LEN, NONCE_LEN,
};
use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv, Nonce,
};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Ennyi hibás PIN után a PIN-burok törlődik.
pub const MAX_PIN_FAILS: u32 = 10;
pub const MIN_PIN_DIGITS: usize = 6;
pub const MAX_PIN_DIGITS: usize = 12;

const FORMAT: &str = "2bsecret-pin";
const WRAP_AAD: &[u8] = b"2BSecret PIN wrap v1\0";
const KEY_INFO: &[u8] = b"2BSecret PIN unlock v1";
const MAC_INFO: &[u8] = b"2BSecret PIN counter MAC v1";
const MAC_DOMAIN: &[u8] = b"2BSecret PIN counter v1\0";
const MAX_FILE_BYTES: u64 = 16 * 1024;
const PEPPER_LEN: usize = 32;

fn pin_path(dir: &Path) -> PathBuf {
    dir.join("pin_unlock.json")
}
fn state_path(dir: &Path) -> PathBuf {
    dir.join("pin_state.json")
}

/// A PIN-burok (lemezen). Ismeretlen mezőt nem fogadunk el.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct PinFile {
    pub format: String,
    pub v: u32,
    pub fingerprint: String,
    /// Véletlen azonosító: a számláló és a kulcstár-tükör ehhez a beállításhoz tartozik.
    pub wrap_id: String,
    pub salt_b64: String,
    pub argon2_mem_kib: u32,
    pub argon2_time_cost: u32,
    pub argon2_lanes: u32,
    /// nonce(12) ‖ AES-256-GCM-SIV(K_pin, titok)
    pub wrapped_b64: String,
    pub created_unix: u64,
}

/// A hibás-próba számláló (lemezen), HMAC-kal.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct PinState {
    pub v: u32,
    pub wrap_id: String,
    pub fails: u32,
    pub mac_b64: String,
}

impl PinFile {
    /// Szigorú beolvasás (méret, formátum, mezők).
    pub fn parse(data: &[u8]) -> Result<PinFile> {
        if data.len() as u64 > MAX_FILE_BYTES {
            return Err(anyhow!("PIN file too large"));
        }
        let f: PinFile = serde_json::from_slice(data).context("PIN file is corrupted")?;
        if f.format != FORMAT || f.v != 1 {
            return Err(anyhow!("Unsupported PIN file format"));
        }
        if f.wrap_id.len() != 32 || !f.wrap_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(anyhow!("PIN file is corrupted (wrap id)"));
        }
        if f.fingerprint.is_empty() || f.fingerprint.len() > 64 {
            return Err(anyhow!("PIN file is corrupted (fingerprint)"));
        }
        Ok(f)
    }

    fn aad(&self) -> Vec<u8> {
        let mut a = WRAP_AAD.to_vec();
        a.extend_from_slice(self.fingerprint.as_bytes());
        a.push(0);
        a.extend_from_slice(self.wrap_id.as_bytes());
        a
    }
}

impl PinState {
    pub fn parse(data: &[u8]) -> Result<PinState> {
        if data.len() as u64 > MAX_FILE_BYTES {
            return Err(anyhow!("PIN counter file too large"));
        }
        let s: PinState = serde_json::from_slice(data).context("PIN counter file is corrupted")?;
        if s.v != 1 {
            return Err(anyhow!("Unsupported PIN counter format"));
        }
        Ok(s)
    }
}

// ───────────────────────── PIN-szabály ─────────────────────────

/// Legalább 6, legfeljebb 12 számjegy; a triviális minták (egy számjegy ismételve, növekvő vagy
/// csökkenő sorozat, rövid ismétlődő minta, pl. `121212`, `123123`) tiltva. A 3c házirendje
/// szigoríthat rajta.
pub fn check_pin_rules(pin: &str) -> Result<()> {
    let d: Vec<u8> = pin.bytes().collect();
    if !d.iter().all(|b| b.is_ascii_digit()) {
        return Err(anyhow!("The PIN may contain digits only"));
    }
    if d.len() < MIN_PIN_DIGITS {
        return Err(anyhow!("The PIN must be at least {MIN_PIN_DIGITS} digits long"));
    }
    if d.len() > MAX_PIN_DIGITS {
        return Err(anyhow!("The PIN must be at most {MAX_PIN_DIGITS} digits long"));
    }
    let steps: Vec<i16> = d.windows(2).map(|w| w[1] as i16 - w[0] as i16).collect();
    let sequence = steps.iter().all(|s| *s == steps[0]) && matches!(steps[0], -1..=1);
    // Rövid ismétlődő minta: legfeljebb fél hosszú periódussal (121212, 123123, 112112).
    // `%` szándékosan (a tulajdonos döntése): egyszerű, bármely toolchainen ugyanaz; a clippy
    // `is_multiple_of`-javaslatát nem követjük (az MSRV 1.88 mellett az is fordulna).
    #[allow(clippy::manual_is_multiple_of)]
    let repeating = (1..=d.len() / 2).any(|p| d.len() % p == 0 && d.chunks(p).all(|c| c == &d[..p]));
    if sequence || repeating {
        return Err(anyhow!("This PIN is too easy to guess (repeated or sequential digits)"));
    }
    Ok(())
}

// ───────────────────────── Bors és számláló-tükör (OS) ─────────────────────────

/// A számláló tükre az OS-kulcstárban, MINDEN platformon a `keyring` crate-tel: Linuxon a Secret
/// Service, macOS-en a Keychain, Windowson a Hitelesítőadat-kezelő (Credential Manager, általános
/// hitelesítő adat, `pin-fails-<ujjlenyomat>.2bsecret`). A tükör a készülékmappán kívül van, így a
/// mappa (vagy csak a `pin_state.json`) régebbi példányának visszamásolása nem ad vissza próbákat.
#[cfg(feature = "keystore")]
mod mirror {
    use super::*;
    use keyring::Entry;

    pub(super) fn entry(kind: &str, fp: &str) -> Result<Entry> {
        Entry::new("2bsecret", &format!("{kind}-{fp}")).map_err(|e| anyhow!("Keyring access error: {e}"))
    }

    /// A számláló kulcstárbeli tükre: `wrap_id:fails`.
    pub fn mirror_get(fp: &str) -> Result<Option<(String, u32)>> {
        match entry("pin-fails", fp)?.get_password() {
            Ok(s) => {
                let (id, n) = s.split_once(':').ok_or_else(|| anyhow!("Corrupt PIN counter in the keyring"))?;
                let n: u32 = n.parse().map_err(|_| anyhow!("Corrupt PIN counter in the keyring"))?;
                Ok(Some((id.to_string(), n)))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(anyhow!("The OS keyring is not available ({e})")),
        }
    }

    pub fn mirror_set(fp: &str, wrap_id: &str, fails: u32) -> Result<()> {
        entry("pin-fails", fp)?
            .set_password(&format!("{wrap_id}:{fails}"))
            .map_err(|e| anyhow!("Cannot store the PIN counter in the OS keyring: {e}"))
    }

    pub const HAS_MIRROR: bool = true;
}

/// Kulcstár nélküli build (GUI nélküli szerver): tükör nincs, ezért a PIN nem használható (zárt
/// hiba; tükör nélkül a számlálófájl visszamásolható lenne).
#[cfg(not(feature = "keystore"))]
mod mirror {
    use super::*;

    pub(super) fn unavailable() -> anyhow::Error {
        anyhow!("PIN unlock needs the OS key store; this build was made without it")
    }
    pub fn mirror_get(_fp: &str) -> Result<Option<(String, u32)>> {
        Err(unavailable())
    }
    pub fn mirror_set(_fp: &str, _wrap_id: &str, _fails: u32) -> Result<()> {
        Err(unavailable())
    }

    pub const HAS_MIRROR: bool = false;
}

/// Kulcstár nélküli build (GUI nélküli szerver): a PIN nem használható (zárt hiba).
#[cfg(all(not(target_os = "windows"), not(feature = "keystore")))]
mod os {
    use super::*;
    pub use super::mirror::{mirror_get, mirror_set, HAS_MIRROR};

    pub fn pepper_store(_dir: &Path, _fp: &str, _pepper: &[u8]) -> Result<()> {
        Err(super::mirror::unavailable())
    }
    pub fn pepper_load(_dir: &Path, _fp: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Err(super::mirror::unavailable())
    }
    pub fn pepper_delete(_dir: &Path, _fp: &str) {}
}

#[cfg(all(not(target_os = "windows"), feature = "keystore"))]
mod os {
    use super::mirror::entry;
    use super::*;
    pub use super::mirror::{mirror_get, mirror_set, HAS_MIRROR};

    pub fn pepper_store(_dir: &Path, fp: &str, pepper: &[u8]) -> Result<()> {
        let enc = Zeroizing::new(B64.encode(pepper));
        entry("pin-pepper", fp)?
            .set_password(&enc)
            .map_err(|e| anyhow!("Cannot store the PIN key in the OS keyring: {e}"))
    }

    pub fn pepper_load(_dir: &Path, fp: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match entry("pin-pepper", fp)?.get_password() {
            Ok(s) => {
                let s = Zeroizing::new(s);
                let raw = Zeroizing::new(B64.decode(s.as_bytes()).map_err(|_| anyhow!("Corrupt PIN key in the keyring"))?);
                if raw.len() != PEPPER_LEN {
                    return Err(anyhow!("Corrupt PIN key in the keyring"));
                }
                Ok(Some(raw))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(anyhow!("The OS keyring is not available ({e}); unlock it, or use the master password")),
        }
    }

    pub fn pepper_delete(_dir: &Path, fp: &str) {
        if let Ok(e) = entry("pin-pepper", fp) {
            let _ = e.delete_credential();
        }
    }
}

/// Windows: a bors DPAPI-val védett fájlban van a készülékmappában; a számláló tükre a
/// Hitelesítőadat-kezelőben (lásd `mirror`). 0.9.0 előtt itt nem volt tükör, és a számlálófájl
/// régebbi, érvényes példányának visszamásolása visszaadta a próbákat.
#[cfg(target_os = "windows")]
mod os {
    use super::*;
    pub use super::mirror::{mirror_get, mirror_set, HAS_MIRROR};
    use windows_dpapi::{decrypt_data, encrypt_data, Scope};

    fn pepper_path(dir: &Path) -> PathBuf {
        dir.join("pin_pepper.dpapi")
    }

    pub fn pepper_store(dir: &Path, _fp: &str, pepper: &[u8]) -> Result<()> {
        let blob = encrypt_data(pepper, Scope::User, None).map_err(|e| anyhow!("DPAPI protect failed: {e}"))?;
        write_file_atomic(&pepper_path(dir), &blob)
    }

    pub fn pepper_load(dir: &Path, _fp: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let blob = match fs::read(pepper_path(dir)) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let raw = Zeroizing::new(decrypt_data(&blob, Scope::User, None).map_err(|e| anyhow!("DPAPI unprotect failed: {e}"))?);
        if raw.len() != PEPPER_LEN {
            return Err(anyhow!("Corrupt PIN key"));
        }
        Ok(Some(raw))
    }

    pub fn pepper_delete(dir: &Path, _fp: &str) {
        let _ = fs::remove_file(pepper_path(dir));
    }
}

// ───────────────────────── Kulcsok ─────────────────────────

fn pin_key(pin: &str, f: &PinFile, pepper: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let salt: [u8; ARGON2_SALT_LEN] = B64
        .decode(&f.salt_b64)
        .ok()
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| anyhow!("PIN file is corrupted (salt)"))?;
    let stretched = derive_master_key(pin.as_bytes(), &salt, f.argon2_mem_kib, f.argon2_time_cost, f.argon2_lanes)?;
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + PEPPER_LEN));
    ikm.extend_from_slice(stretched.as_ref());
    ikm.extend_from_slice(pepper);
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, &ikm)
        .expand(KEY_INFO, out.as_mut())
        .map_err(|_| anyhow!("HKDF failed"))?;
    Ok(out)
}

fn state_mac(pepper: &[u8], fp: &str, wrap_id: &str, fails: u32) -> Result<Vec<u8>> {
    let mut k = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, pepper)
        .expand(MAC_INFO, k.as_mut())
        .map_err(|_| anyhow!("HKDF failed"))?;
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(k.as_ref()).map_err(|_| anyhow!("HMAC init"))?;
    m.update(MAC_DOMAIN);
    m.update(fp.as_bytes());
    m.update(&[0]);
    m.update(wrap_id.as_bytes());
    m.update(&fails.to_le_bytes());
    Ok(m.finalize().into_bytes().to_vec())
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_hex16() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ───────────────────────── Számláló ─────────────────────────

/// A lemezen és a kulcstárban tárolt hibaszám közül a nagyobbik. Sérült vagy hamisított fájl,
/// más beállításhoz tartozó állapot: kimerültnek számít (zárt hiba). Hiányzó fájl: a tükör értéke
/// (ha nincs tükör sem, 0: frissen beállított PIN).
fn read_fails(dir: &Path, f: &PinFile, pepper: &[u8]) -> Result<u32> {
    let from_file = match fs::read(state_path(dir)) {
        Ok(data) => match PinState::parse(&data) {
            Ok(s) => {
                let mac = B64.decode(&s.mac_b64).unwrap_or_default();
                let want = state_mac(pepper, &f.fingerprint, &f.wrap_id, s.fails)?;
                let ok: bool = subtle::ConstantTimeEq::ct_eq(mac.as_slice(), want.as_slice()).into();
                if ok && s.wrap_id == f.wrap_id {
                    s.fails
                } else {
                    MAX_PIN_FAILS
                }
            }
            Err(_) => MAX_PIN_FAILS,
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e.into()),
    };
    let from_mirror = match os::mirror_get(&f.fingerprint)? {
        Some((id, n)) if id == f.wrap_id => n,
        Some(_) => MAX_PIN_FAILS, // más beállítás tükre: valaki visszamásolt egy régi pin_unlock.json-t
        None => 0,
    };
    Ok(from_file.max(from_mirror))
}

fn write_fails(dir: &Path, f: &PinFile, pepper: &[u8], fails: u32) -> Result<()> {
    let st = PinState {
        v: 1,
        wrap_id: f.wrap_id.clone(),
        fails,
        mac_b64: B64.encode(state_mac(pepper, &f.fingerprint, &f.wrap_id, fails)?),
    };
    // Előbb a tükör: ha az nem írható, a próbát nem engedjük (zárt hiba).
    os::mirror_set(&f.fingerprint, &f.wrap_id, fails)?;
    write_file_atomic(&state_path(dir), &serde_json::to_vec_pretty(&st)?)
}

/// A PIN-burok és minden hozzá tartozó adat törlése (zárolás vagy kikapcsolás). A tükör NEM
/// törlődik: ennek a beállításnak a `wrap_id`-jére kimerült értéket kap (sírkő). Ha valaki a
/// készülékmappa régebbi példányát visszamásolja (Windowson a bors is ott van, DPAPI-fájlban), a
/// visszaállított burok kimerült számlálót lát, és nem kap új próbákat. Új PIN új `wrap_id`-t kap,
/// és felülírja a sírkövet.
fn wipe(dir: &Path, f: &PinFile) {
    let _ = os::mirror_set(&f.fingerprint, &f.wrap_id, MAX_PIN_FAILS);
    let _ = fs::remove_file(pin_path(dir));
    let _ = fs::remove_file(state_path(dir));
    os::pepper_delete(dir, &f.fingerprint);
}

fn load_pin_file(dir: &Path) -> Result<Option<PinFile>> {
    match fs::read(pin_path(dir)) {
        Ok(d) => PinFile::parse(&d).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

// ───────────────────────── Nyilvános műveletek ─────────────────────────

/// A PIN állapota a felületnek.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PinStatus {
    pub configured: bool,
    /// Hátralévő próbák (ha be van állítva, és a számláló olvasható).
    pub remaining: Option<u32>,
    /// Miért nem használható most (pl. hiányzik a bors a kulcstárból).
    pub problem: Option<String>,
}

pub fn pin_status(dir: &Path) -> PinStatus {
    let f = match load_pin_file(dir) {
        Ok(Some(f)) => f,
        Ok(None) => return PinStatus::default(),
        Err(e) => return PinStatus { configured: true, remaining: None, problem: Some(format!("{e:#}")) },
    };
    let r = (|| -> Result<u32> {
        let pepper = os::pepper_load(dir, &f.fingerprint)?.ok_or_else(missing_pepper)?;
        Ok(MAX_PIN_FAILS.saturating_sub(read_fails(dir, &f, &pepper)?))
    })();
    match r {
        Ok(n) => PinStatus { configured: true, remaining: Some(n), problem: None },
        Err(e) => PinStatus { configured: true, remaining: None, problem: Some(format!("{e:#}")) },
    }
}

fn missing_pepper() -> anyhow::Error {
    anyhow!(
        "PIN unlock is not available: its key is missing from the OS keyring (another user account, \
         a reinstalled system or a deleted keyring entry). Unlock with the master password and set a new PIN."
    )
}

/// PIN beállítása (vagy cseréje). A mesterjelszó kell hozzá; az identitásnak aláíró kulcsai is
/// legyenek (egyszeri feloldás után ez teljesül). Minden beállítás új borsot és új `wrap_id`-t kap.
pub fn set_pin(dir: &Path, master_password: &[u8], pin: &str) -> Result<()> {
    check_policy(dir)?;
    check_pin_rules(pin)?;
    let identity = load_identity(dir)?;
    let secret = unlock_identity_secret(&identity, master_password)?;
    if secret.len() != FULL_SK_LEN {
        return Err(anyhow!("Unlock once with the master password first (this adds the signing keys)"));
    }
    check_key_material(&secret, &identity.public_key_b64, &identity.ml_kem_public_key_b64)?;
    let fp = identity.fingerprint.clone();
    if let Ok(Some(old)) = load_pin_file(dir) {
        wipe(dir, &old);
    }

    let mut pepper = Zeroizing::new([0u8; PEPPER_LEN]);
    OsRng.fill_bytes(pepper.as_mut());
    let mut salt = [0u8; ARGON2_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let mut f = PinFile {
        format: FORMAT.into(),
        v: 1,
        fingerprint: fp.clone(),
        wrap_id: random_hex16(),
        salt_b64: B64.encode(salt),
        argon2_mem_kib: ARGON2_MEM_KIB,
        argon2_time_cost: ARGON2_TIME_COST,
        argon2_lanes: ARGON2_LANES,
        wrapped_b64: String::new(),
        created_unix: now_unix(),
    };
    let key = pin_key(pin, &f, pepper.as_ref())?;
    let cipher = Aes256GcmSiv::new_from_slice(key.as_ref()).map_err(|_| anyhow!("cipher init"))?;
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let aad = f.aad();
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &secret, aad: &aad })
        .map_err(|_| anyhow!("PIN wrap failed"))?;
    let mut blob = nonce.to_vec();
    blob.extend_from_slice(&ct);
    f.wrapped_b64 = B64.encode(blob);

    // Sorrend: bors, számláló (0), végül a burok. Félbeszakadt beállítás után nincs burok.
    os::pepper_store(dir, &fp, pepper.as_ref())?;
    write_fails(dir, &f, pepper.as_ref(), 0)?;
    write_file_atomic(&pin_path(dir), &serde_json::to_vec_pretty(&f)?)?;
    // Kör-ellenőrzés a számláló érintése nélkül.
    let back = open_wrap(&f, pin, pepper.as_ref())?;
    if back.as_slice() != secret.as_slice() {
        wipe(dir, &f);
        return Err(anyhow!("Self-check failed: the PIN wrap could not be opened again"));
    }
    Ok(())
}

fn open_wrap(f: &PinFile, pin: &str, pepper: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let blob = B64.decode(&f.wrapped_b64).map_err(|_| anyhow!("PIN file is corrupted"))?;
    if blob.len() <= NONCE_LEN {
        return Err(anyhow!("PIN file is corrupted"));
    }
    let key = pin_key(pin, f, pepper)?;
    let cipher = Aes256GcmSiv::new_from_slice(key.as_ref()).map_err(|_| anyhow!("cipher init"))?;
    let aad = f.aad();
    cipher
        .decrypt(Nonce::from_slice(&blob[..NONCE_LEN]), Payload { msg: &blob[NONCE_LEN..], aad: &aad })
        .map(Zeroizing::new)
        .map_err(|_| anyhow!("wrong PIN"))
}

/// A PIN kikapcsolása (a mesterjelszó marad).
pub fn remove_pin(dir: &Path) -> Result<()> {
    if let Some(f) = load_pin_file(dir).ok().flatten() {
        wipe(dir, &f);
    } else {
        let _ = fs::remove_file(pin_path(dir));
        let _ = fs::remove_file(state_path(dir));
    }
    Ok(())
}

/// 3c: a cég házirendje (`unlock_min`) engedi-e a PIN-t. A próbaszámláló nem változik (a PIN
/// nem törlődik: ha a házirend később újra engedi, a meglévő PIN működik).
fn check_policy(dir: &Path) -> Result<()> {
    if crate::mailbox::effective_policy(dir).pin_allowed() {
        Ok(())
    } else {
        Err(PinError::DisabledByPolicy.into())
    }
}

/// A PIN-es feloldás hibái (a felület ezekből mutatja a hátralévő próbákat).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinError {
    NotConfigured,
    /// Rossz PIN; ennyi próba maradt.
    Wrong { remaining: u32 },
    /// Elfogyott a próbák száma: a PIN-burok törölve, a mesterjelszó kell.
    LockedOut,
    /// 3c: a cég házirendje (`unlock_min = master_password`) tiltja a PIN-t.
    DisabledByPolicy,
}

impl std::fmt::Display for PinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PinError::NotConfigured => write!(f, "No PIN is set up on this device"),
            PinError::Wrong { remaining } => write!(f, "Wrong PIN ({remaining} attempts left before the PIN is erased)"),
            PinError::LockedOut => write!(
                f,
                "Too many wrong PINs: PIN unlock was erased on this device. Unlock with the master password, then set a new PIN."
            ),
            PinError::DisabledByPolicy => write!(
                f,
                "Your company's policy allows only the master password for unlocking; PIN unlock is disabled."
            ),
        }
    }
}
impl std::error::Error for PinError {}

/// Feloldás PIN-nel. Siker: a feloldott identitás, amit a hívó tart a kezében, és a `_with`
/// függvényeknek ad át ([`crate::Credential::Unlocked`]). Rejtett globális állapot nincs: a régi,
/// jelszót váró függvények üres jelszóval továbbra is hibát adnak.
pub fn unlock_with_pin(dir: &Path, pin: &str) -> Result<UnlockedIdentity> {
    check_policy(dir)?;
    let f = load_pin_file(dir)?.ok_or(PinError::NotConfigured)?;
    let identity = load_identity(dir)?;
    if identity.fingerprint != f.fingerprint {
        return Err(anyhow!("The PIN belongs to a different identity; set a new PIN with the master password"));
    }
    let pepper = os::pepper_load(dir, &f.fingerprint)?.ok_or_else(missing_pepper)?;
    let fails = read_fails(dir, &f, &pepper)?;
    if fails >= MAX_PIN_FAILS {
        wipe(dir, &f);
        return Err(PinError::LockedOut.into());
    }
    // A próba ELŐTT növelünk: a program megölése a próba közben sem ad ingyen próbát.
    write_fails(dir, &f, &pepper, fails + 1)?;
    match open_wrap(&f, pin, &pepper) {
        Ok(secret) => {
            let unlocked = UnlockedIdentity::new(&identity, secret)?;
            write_fails(dir, &f, &pepper, 0)?;
            Ok(unlocked)
        }
        Err(_) if fails + 1 >= MAX_PIN_FAILS => {
            wipe(dir, &f);
            Err(PinError::LockedOut.into())
        }
        Err(_) => Err(PinError::Wrong { remaining: MAX_PIN_FAILS - (fails + 1) }.into()),
    }
}

/// Van-e kulcstár-tükör ebben a buildben (kulcstár nélküli buildben nincs, ott a PIN sem megy).
pub fn has_counter_mirror() -> bool {
    os::HAS_MIRROR
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Valódi kulcstárral: a bors és a számláló-tükör ott van.
    mod keystore {
        use super::super::*;
        use crate::phase0_tests::{keystore_available, KEYSTORE_LOCK};
        use crate::{
            change_master_password, decrypt_on_this_device, decrypt_on_this_device_with, encrypt_for_recipient,
            generate_device_identity, Credential, RecipientPublic,
        };

        const PW: &[u8] = b"correct horse battery staple 42";
        const PIN: &str = "135790";

        /// A kulcstár-zár, és a végén a tesztidentitás kulcstár-bejegyzéseinek (bors, számláló-tükör
        /// vagy sírkő) törlése: a valódi kulcstárban ne maradjon szemét a tesztek után.
        struct Guard {
            fp: String,
            _lock: std::sync::MutexGuard<'static, ()>,
        }

        impl Drop for Guard {
            fn drop(&mut self) {
                #[cfg(feature = "keystore")]
                for kind in ["pin-pepper", "pin-fails"] {
                    if let Ok(e) = crate::pin::mirror::entry(kind, &self.fp) {
                        let _ = e.delete_credential();
                    }
                }
                #[cfg(not(feature = "keystore"))]
                let _ = &self.fp;
            }
        }

        fn setup() -> Option<(Guard, tempfile::TempDir, std::path::PathBuf)> {
            let g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            if !keystore_available() {
                return None;
            }
            let t = tempfile::tempdir().unwrap();
            let dev = t.path().join("dev");
            generate_device_identity(&dev, PW).unwrap();
            crate::ensure_signing_keys(&dev, PW).unwrap();
            let fp = load_identity(&dev).unwrap().fingerprint;
            Some((Guard { fp, _lock: g }, t, dev))
        }

        fn sample(dev: &Path) -> PathBuf {
            let id = load_identity(dev).unwrap();
            let rec = RecipientPublic {
                fingerprint: id.fingerprint.clone(),
                public_key_b64: id.public_key_b64.clone(),
                ml_kem_public_key_b64: id.ml_kem_public_key_b64.clone(),
            };
            let src = dev.parent().unwrap().join("note.txt");
            fs::write(&src, b"titkos").unwrap();
            encrypt_for_recipient(&src, &rec, false).unwrap()
        }

        fn remaining(e: anyhow::Error) -> Option<u32> {
            match e.downcast_ref::<PinError>() {
                Some(PinError::Wrong { remaining }) => Some(*remaining),
                _ => None,
            }
        }

        #[test]
        fn old_identity_without_pin_is_unchanged() {
            let Some((_g, _t, dev)) = setup() else { return };
            assert_eq!(pin_status(&dev), PinStatus::default());
            let enc = sample(&dev);
            let out = decrypt_on_this_device(&enc, &dev, PW).unwrap();
            assert_eq!(fs::read(out).unwrap(), b"titkos");
            // Üres jelszó munkamenet nélkül: hiba, mint eddig.
            assert!(decrypt_on_this_device(&enc, &dev, b"").is_err());
            assert!(!pin_path(&dev).exists() && !state_path(&dev).exists());
            assert!(matches!(unlock_with_pin(&dev, PIN).unwrap_err().downcast_ref::<PinError>(), Some(PinError::NotConfigured)));
        }

        #[test]
        fn right_and_wrong_pin_session_and_master_password_ops() {
            let Some((_g, _t, dev)) = setup() else { return };
            let before = fs::read(dev.join("identity.json")).unwrap();
            assert!(set_pin(&dev, b"wrong master password!!", PIN).is_err());
            assert!(set_pin(&dev, PW, "123456").is_err(), "trivial PIN accepted");
            set_pin(&dev, PW, PIN).unwrap();
            // A mesterjelszós burkolás érintetlen.
            assert_eq!(fs::read(dev.join("identity.json")).unwrap(), before);
            assert_eq!(pin_status(&dev).remaining, Some(MAX_PIN_FAILS));

            let enc = sample(&dev);
            assert_eq!(remaining(unlock_with_pin(&dev, "246813").unwrap_err()), Some(MAX_PIN_FAILS - 1));
            assert_eq!(pin_status(&dev).remaining, Some(MAX_PIN_FAILS - 1));
            let unlocked = unlock_with_pin(&dev, PIN).unwrap();
            assert_eq!(unlocked.fingerprint(), load_identity(&dev).unwrap().fingerprint);
            assert!(!format!("{unlocked:?}").contains(&B64.encode(&unlocked.secret[..8])), "Debug leaks the secret");
            assert_eq!(pin_status(&dev).remaining, Some(MAX_PIN_FAILS), "success resets the counter");
            // A feloldott identitással, kifejezetten átadva megy a visszafejtés és az aláírás…
            let out = decrypt_on_this_device_with(&enc, &dev, Credential::Unlocked(&unlocked)).unwrap();
            assert_eq!(fs::read(out).unwrap(), b"titkos");
            crate::ensure_signing_keys_with(&dev, Credential::Unlocked(&unlocked)).unwrap();
            // …de a nyilvános, jelszót váró API PIN-es feloldás után is ugyanúgy elutasítja az üres
            // jelszót: nincs rejtett globális állapot.
            assert!(decrypt_on_this_device(&enc, &dev, b"").is_err());
            assert!(crate::decrypt_v6(&enc, &dev, b"", crate::SenderPolicy::ContactsOnly).is_err());
            assert!(crate::ensure_signing_keys(&dev, b"").is_err());
            assert!(change_master_password(&dev, b"", b"new long password 12345!", b"new long password 12345!").is_err());
            // Másik identitás feloldott kulcsa nem használható.
            let other = tempfile::tempdir().unwrap();
            let odev = other.path().join("dev");
            generate_device_identity(&odev, PW).unwrap();
            assert!(decrypt_on_this_device_with(&sample(&odev), &odev, Credential::Unlocked(&unlocked)).is_err());
            drop(unlocked);
            // A mesterjelszó mellette is működik; jelszócsere után a PIN is.
            decrypt_on_this_device(&enc, &dev, PW).unwrap();
            change_master_password(&dev, PW, b"new long password 12345!", b"new long password 12345!").unwrap();
            unlock_with_pin(&dev, PIN).unwrap();
            remove_pin(&dev).unwrap();
            assert_eq!(pin_status(&dev), PinStatus::default());
            assert!(os::pepper_load(&dev, &load_identity(&dev).unwrap().fingerprint).unwrap().is_none());
        }

        #[test]
        fn counter_survives_file_restore_and_tampering_fails_closed() {
            let Some((_g, _t, dev)) = setup() else { return };
            set_pin(&dev, PW, PIN).unwrap();
            let fresh = fs::read(state_path(&dev)).unwrap();
            for _ in 0..3 {
                unlock_with_pin(&dev, "246813").unwrap_err();
            }
            // A régi (0 hibás) számlálófájl visszaállítása nem ad vissza próbákat: a tükör számít.
            fs::write(state_path(&dev), &fresh).unwrap();
            assert_eq!(pin_status(&dev).remaining, Some(MAX_PIN_FAILS - 3));
            assert_eq!(remaining(unlock_with_pin(&dev, "246813").unwrap_err()), Some(MAX_PIN_FAILS - 4));
            // A fájl törlése sem.
            fs::remove_file(state_path(&dev)).unwrap();
            assert_eq!(pin_status(&dev).remaining, Some(MAX_PIN_FAILS - 4));
            unlock_with_pin(&dev, PIN).unwrap();
            // Hamisított számláló (MAC nélkül átírt érték): zárt hiba, a PIN-burok törlődik.
            let mut st = PinState::parse(&fs::read(state_path(&dev)).unwrap()).unwrap();
            st.fails = 0;
            st.mac_b64 = B64.encode([0u8; 32]);
            fs::write(state_path(&dev), serde_json::to_vec(&st).unwrap()).unwrap();
            assert!(matches!(unlock_with_pin(&dev, PIN).unwrap_err().downcast_ref::<PinError>(), Some(PinError::LockedOut)));
            assert!(!pin_path(&dev).exists());
            // Módosított PIN-burok (más AAD): rossz PIN-nek számít, nem ad titkot.
            set_pin(&dev, PW, PIN).unwrap();
            let mut f = PinFile::parse(&fs::read(pin_path(&dev)).unwrap()).unwrap();
            f.created_unix += 1; // nem része az AAD-nek: továbbra is jó
            fs::write(pin_path(&dev), serde_json::to_vec(&f).unwrap()).unwrap();
            unlock_with_pin(&dev, PIN).unwrap();
            f.wrap_id = "f".repeat(32); // a tükörrel sem egyezik: zárt hiba
            fs::write(pin_path(&dev), serde_json::to_vec(&f).unwrap()).unwrap();
            assert!(unlock_with_pin(&dev, PIN).is_err());
            remove_pin(&dev).unwrap();
        }

        /// A készülékmappa PIN-hez tartozó fájljai (Windowson a DPAPI-s bors is itt van).
        fn pin_files(dev: &Path) -> Vec<(PathBuf, Vec<u8>)> {
            fs::read_dir(dev)
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with("pin_"))
                .map(|e| (e.path(), fs::read(e.path()).unwrap()))
                .collect()
        }

        fn restore(dev: &Path, snap: &[(PathBuf, Vec<u8>)]) {
            for (p, _) in pin_files(dev) {
                fs::remove_file(p).unwrap();
            }
            for (p, d) in snap {
                fs::write(p, d).unwrap();
            }
        }

        /// A támadás valódi kulcstáron (Windowson Hitelesítőadat-kezelő + DPAPI): a mappa régebbi
        /// példányának visszamásolása sem a hibás próbák, sem a kikapcsolás, sem a zárolás után
        /// nem ad vissza próbákat. Tükör nélkül (Windows 0.9.0 előtt) itt 10 próba jött vissza.
        #[test]
        fn restoring_an_old_copy_of_the_pin_files_gives_no_attempts_back() {
            let Some((_g, _t, dev)) = setup() else { return };
            set_pin(&dev, PW, PIN).unwrap();
            let snap = pin_files(&dev);
            assert!(snap.iter().any(|(p, _)| p == &pin_path(&dev)) && snap.iter().any(|(p, _)| p == &state_path(&dev)));
            if cfg!(target_os = "windows") {
                assert_eq!(snap.len(), 3, "the DPAPI pepper file is part of the snapshot");
            }
            for _ in 0..3 {
                unlock_with_pin(&dev, "246813").unwrap_err();
            }
            restore(&dev, &snap);
            assert_eq!(pin_status(&dev).remaining, Some(MAX_PIN_FAILS - 3));
            assert_eq!(remaining(unlock_with_pin(&dev, "246813").unwrap_err()), Some(MAX_PIN_FAILS - 4));

            // Kikapcsolás, majd a régi fájlok vissza: a jó PIN sem nyit (sírkő a tükörben, vagy
            // Linuxon/macOS-en a kulcstárból törölt bors).
            remove_pin(&dev).unwrap();
            restore(&dev, &snap);
            assert!(unlock_with_pin(&dev, PIN).is_err(), "restored PIN files opened after the PIN was turned off");
            assert_ne!(pin_status(&dev).remaining, Some(MAX_PIN_FAILS));

            // Zárolás, majd a régi fájlok vissza: ugyanígy.
            set_pin(&dev, PW, PIN).unwrap();
            let snap = pin_files(&dev);
            for _ in 1..MAX_PIN_FAILS {
                unlock_with_pin(&dev, "246813").unwrap_err();
            }
            let e = unlock_with_pin(&dev, "246813").unwrap_err();
            assert!(matches!(e.downcast_ref::<PinError>(), Some(PinError::LockedOut)), "{e:#}");
            restore(&dev, &snap);
            let e = unlock_with_pin(&dev, PIN).expect_err("restored PIN files opened after the lockout");
            if cfg!(target_os = "windows") {
                // A bors a visszamásolt mappában van: a tükör sírköve zár.
                assert!(matches!(e.downcast_ref::<PinError>(), Some(PinError::LockedOut)), "{e:#}");
            }
            // Új PIN új wrap_id-vel: a sírkő nem zavarja.
            set_pin(&dev, PW, PIN).unwrap();
            assert_eq!(pin_status(&dev).remaining, Some(MAX_PIN_FAILS));
            unlock_with_pin(&dev, PIN).unwrap();
            remove_pin(&dev).unwrap();
        }

        #[test]
        fn lockout_erases_pin_and_master_password_recovers() {
            let Some((_g, _t, dev)) = setup() else { return };
            set_pin(&dev, PW, PIN).unwrap();
            for i in 1..MAX_PIN_FAILS {
                assert_eq!(remaining(unlock_with_pin(&dev, "246813").unwrap_err()), Some(MAX_PIN_FAILS - i));
            }
            let e = unlock_with_pin(&dev, "246813").unwrap_err();
            assert!(matches!(e.downcast_ref::<PinError>(), Some(PinError::LockedOut)), "{e:#}");
            assert!(!pin_path(&dev).exists() && !state_path(&dev).exists());
            let fp = load_identity(&dev).unwrap().fingerprint;
            assert!(os::pepper_load(&dev, &fp).unwrap().is_none());
            // A jó PIN sem megy már.
            assert!(matches!(unlock_with_pin(&dev, PIN).unwrap_err().downcast_ref::<PinError>(), Some(PinError::NotConfigured)));
            // Helyreállítás a mesterjelszóval, új PIN.
            let enc = sample(&dev);
            decrypt_on_this_device(&enc, &dev, PW).unwrap();
            set_pin(&dev, PW, "246813").unwrap();
            assert_eq!(pin_status(&dev).remaining, Some(MAX_PIN_FAILS));
            unlock_with_pin(&dev, "246813").unwrap();
            remove_pin(&dev).unwrap();
        }

        #[test]
        fn missing_pepper_is_a_clear_error_and_not_an_attempt() {
            let Some((_g, _t, dev)) = setup() else { return };
            set_pin(&dev, PW, PIN).unwrap();
            let fp = load_identity(&dev).unwrap().fingerprint;
            os::pepper_delete(&dev, &fp);
            let e = format!("{:#}", unlock_with_pin(&dev, PIN).unwrap_err());
            assert!(e.contains("missing from the OS keyring") && e.contains("master password"), "{e}");
            let st = pin_status(&dev);
            assert!(st.configured && st.remaining.is_none() && st.problem.is_some());
            // A mesterjelszó megy, és egy új PIN új borsot kap.
            set_pin(&dev, PW, PIN).unwrap();
            unlock_with_pin(&dev, PIN).unwrap();
            remove_pin(&dev).unwrap();
        }
    }

    #[test]
    fn pin_rules() {
        for ok in ["135790", "246813", "9081726354", "102938", "112358"] {
            check_pin_rules(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "", "12345", "123456", "654321", "000000", "111111", "121212", "123123", "112112", "abcdef", "12345a",
            "1234567890123", "234567", "987654", " 13579",
        ] {
            assert!(check_pin_rules(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn parsers_are_strict() {
        assert!(PinFile::parse(b"{}").is_err());
        assert!(PinFile::parse(&vec![b' '; 20_000]).is_err());
        let f = PinFile {
            format: FORMAT.into(),
            v: 1,
            fingerprint: "ab".repeat(16),
            wrap_id: "0".repeat(32),
            salt_b64: String::new(),
            argon2_mem_kib: 8,
            argon2_time_cost: 1,
            argon2_lanes: 1,
            wrapped_b64: String::new(),
            created_unix: 0,
        };
        let mut j: serde_json::Value = serde_json::to_value(&f).unwrap();
        assert!(PinFile::parse(&serde_json::to_vec(&j).unwrap()).is_ok());
        j["extra"] = 1.into();
        assert!(PinFile::parse(&serde_json::to_vec(&j).unwrap()).is_err());
        let mut g = f.clone();
        g.wrap_id = "xyz".into();
        assert!(PinFile::parse(&serde_json::to_vec(&g).unwrap()).is_err());
        let mut g = f;
        g.v = 2;
        assert!(PinFile::parse(&serde_json::to_vec(&g).unwrap()).is_err());
        assert!(PinState::parse(br#"{"v":1,"wrap_id":"a","fails":3,"mac_b64":"","x":1}"#).is_err());
    }
}
