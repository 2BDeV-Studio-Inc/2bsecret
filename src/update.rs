//! Önfrissítés: aláírt jegyzék, ellenőrzött letöltés, a futó program cseréje.
//!
//! Biztonsági elvek:
//! * a jegyzék (`latest.json`) HIBRID aláírású (Ed25519 ÉS ML-DSA-65), a publikus
//!   kulcsok a programba vannak fordítva (`update_keys.rs`); a TLS csak mélységi
//!   védelem, a hitelességet az aláírás adja, ezért egy feltört CDN sem tud
//!   hamis frissítést betolni;
//! * csak a jelenleginél ÚJABB verzió fogadható el (visszaléptetés ellen), és a
//!   jegyzéknek lejárata van (befagyasztás ellen);
//! * a letöltött fájl mérete és SHA-256 értéke az aláírt jegyzékből jön; eltérésnél
//!   a fájl törlődik, a futó program érintetlen marad;
//! * minden kérés korlátozott (méret, idő), átirányítást nem követünk, és csak
//!   ugyanarról a gépről töltünk le, mint ahonnan a jegyzék jött;
//! * a hálózathoz csak kérésre (és egyszeri beleegyezés után) nyúlunk.

use super::*;
use crate::proto::random_hex_id;
use crate::sharing::{generate_signing_seeds, signing_public_from_seeds, verify_hybrid, HybridSigner};
use std::cmp::Ordering as CmpOrdering;
use std::sync::atomic::{AtomicBool, Ordering};

pub const MANIFEST_FORMAT: u32 = 1;
pub const PRODUCT: &str = "2bsecret";
const SIGN_DOMAIN: &[u8] = b"2BSecret update manifest v1\0";
const MAX_MANIFEST: usize = 256 * 1024;
const MAX_PAYLOAD: usize = 128 * 1024;
pub const MAX_ARTIFACT: u64 = 256 * 1024 * 1024;
const DOWNLOAD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// Fájlformátumok, amiket EZ a program ír és olvas (a jegyzék ezekhez képest figyelmeztet).
pub const APP_WRITES_FORMAT: u8 = 7;
pub const APP_READS_FORMAT_MIN: u8 = 3;
pub const APP_READS_FORMAT_MAX: u8 = 7;

// ───────────────────────── Jegyzék ─────────────────────────

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UpdateArtifact {
    /// pl. `linux-x86_64`, `windows-x86_64` (`OS-ARCH`)
    pub target: String,
    /// `binary` (közvetlenül cserélhető futtatható) vagy `deb`
    pub kind: String,
    pub url: String,
    pub sha256_hex: String,
    pub size: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UpdatePayload {
    pub format: u32,
    pub product: String,
    pub version: String,
    pub released_unix: u64,
    pub expires_unix: u64,
    /// „Újdonságok" (soronként egy pont).
    pub notes: Vec<String>,
    /// Kiemelt figyelmeztetések (pl. nem visszafelé kompatibilis változás).
    pub warnings: Vec<String>,
    /// Ezt a fájlformátumot írja az új verzió.
    pub writes_format: u8,
    /// Ezeket a formátumokat tudja megnyitni az új verzió.
    pub reads_format_min: u8,
    pub reads_format_max: u8,
    pub artifacts: Vec<UpdateArtifact>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload_b64: String,
    sig_ed25519_b64: String,
    sig_ml_dsa_b64: String,
}

#[derive(Clone)]
pub struct TrustedKey {
    pub ed25519: Vec<u8>,
    pub ml_dsa: Vec<u8>,
}

/// A programba fordított kiadási kulcsok. Üres lista esetén hiba: aláírás nélkül
/// semmit nem fogadunk el.
pub fn builtin_keys() -> Result<Vec<TrustedKey>> {
    let list = crate::update_keys::UPDATE_KEYS;
    if list.is_empty() {
        return Err(anyhow!(
            "Updates are not configured: this build has no release key (see src/update_keys.rs)"
        ));
    }
    list.iter()
        .map(|(e, d)| {
            Ok(TrustedKey {
                ed25519: B64.decode(e).map_err(|_| anyhow!("Invalid built-in update key"))?,
                ml_dsa: B64.decode(d).map_err(|_| anyhow!("Invalid built-in update key"))?,
            })
        })
        .collect()
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let mut it = s.split('.');
    let mut part = || -> Option<u64> {
        let p = it.next()?;
        if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse().ok()
    };
    let v = (part()?, part()?, part()?);
    if it.next().is_some() {
        return None;
    }
    Some(v)
}

pub fn compare_versions(a: &str, b: &str) -> Option<CmpOrdering> {
    Some(parse_version(a)?.cmp(&parse_version(b)?))
}

/// A program saját verziója.
pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// A jelenlegi platform neve a jegyzékben (`OS-ARCH`).
pub fn platform_target() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

/// (séma, host:port, útvonal) — szigorú, kézi értelmező: nincs felhasználónév,
/// szóköz, vezérlőkarakter vagy visszaper.
pub(crate) fn split_url(url: &str) -> Option<(&str, &str, &str)> {
    if url.is_empty() || url.len() > 400 || !url.is_ascii() {
        return None;
    }
    if url.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'\\' || b == b'@') {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if hostport.is_empty() {
        return None;
    }
    let host = if let Some(h) = hostport.strip_prefix('[') {
        h.split(']').next()?
    } else {
        hostport.rsplit_once(':').map(|(h, _)| h).unwrap_or(hostport)
    };
    if host.is_empty() {
        return None;
    }
    match scheme {
        "https" => {}
        "http" if is_loopback_host(host) => {}
        _ => return None,
    }
    Some((scheme, hostport, path))
}

impl UpdatePayload {
    fn validate(&self, now: u64) -> Result<()> {
        let bad = |m: &str| Err(anyhow!("The update information is not valid: {m}"));
        if self.format != MANIFEST_FORMAT {
            return bad("unsupported format");
        }
        if self.product != PRODUCT {
            return bad("wrong product");
        }
        if parse_version(&self.version).is_none() {
            return bad("bad version");
        }
        if self.expires_unix <= now {
            return Err(anyhow!(
                "The update information has expired (it is no longer trusted); try again later"
            ));
        }
        let line_ok = |s: &String| s.len() <= 400 && !s.chars().any(|c| c.is_control());
        if self.notes.len() > 40 || self.warnings.len() > 20 {
            return bad("too many lines");
        }
        if !self.notes.iter().all(line_ok) || !self.warnings.iter().all(line_ok) {
            return bad("bad text");
        }
        if self.artifacts.is_empty() || self.artifacts.len() > 12 {
            return bad("no usable files");
        }
        for a in &self.artifacts {
            let target_ok = !a.target.is_empty()
                && a.target.len() <= 40
                && a.target.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if !target_ok
                || !matches!(a.kind.as_str(), "binary" | "deb")
                || split_url(&a.url).is_none()
                || a.sha256_hex.len() != 64
                || !a.sha256_hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                || a.size == 0
                || a.size > MAX_ARTIFACT
            {
                return bad("bad file entry");
            }
        }
        Ok(())
    }
}

/// A jegyzék aláírásának és tartalmának ellenőrzése. Nem hívja a hálózatot.
pub fn verify_manifest(bytes: &[u8], keys: &[TrustedKey], now: u64) -> Result<UpdatePayload> {
    if bytes.len() > MAX_MANIFEST {
        return Err(anyhow!("The update information is too large"));
    }
    let env: Envelope =
        serde_json::from_slice(bytes).map_err(|_| anyhow!("The update information is damaged"))?;
    let payload = B64
        .decode(&env.payload_b64)
        .map_err(|_| anyhow!("The update information is damaged"))?;
    if payload.len() > MAX_PAYLOAD {
        return Err(anyhow!("The update information is too large"));
    }
    let ed = B64.decode(&env.sig_ed25519_b64).map_err(|_| anyhow!("The update information is damaged"))?;
    let dsa = B64.decode(&env.sig_ml_dsa_b64).map_err(|_| anyhow!("The update information is damaged"))?;
    let mut msg = Vec::with_capacity(SIGN_DOMAIN.len() + payload.len());
    msg.extend_from_slice(SIGN_DOMAIN);
    msg.extend_from_slice(&payload);
    if !keys.iter().any(|k| verify_hybrid(&k.ed25519, &k.ml_dsa, &msg, &ed, &dsa).is_ok()) {
        return Err(anyhow!(
            "The update information is NOT signed by the 2BSecret release key: ignoring it"
        ));
    }
    let p: UpdatePayload =
        serde_json::from_slice(&payload).map_err(|_| anyhow!("The update information is damaged"))?;
    p.validate(now)?;
    Ok(p)
}

// ───────────────────────── Aláírás (kiadó-eszköz) ─────────────────────────

pub struct ReleaseKeys {
    /// Titkos mag (Ed25519 seed ‖ ML-DSA seed), base64. SOHA ne kerüljön a repóba.
    pub seeds_b64: Zeroizing<String>,
    pub ed25519_pk_b64: String,
    pub ml_dsa_pk_b64: String,
}

pub fn release_keys_from_seeds(seeds_b64: &str) -> Result<ReleaseKeys> {
    let seeds = Zeroizing::new(
        B64.decode(seeds_b64.trim())
            .map_err(|_| anyhow!("The release key file is damaged"))?,
    );
    let pubs = signing_public_from_seeds(&seeds)?;
    Ok(ReleaseKeys {
        seeds_b64: Zeroizing::new(seeds_b64.trim().to_string()),
        ed25519_pk_b64: B64.encode(&pubs.ed25519),
        ml_dsa_pk_b64: B64.encode(&pubs.ml_dsa),
    })
}

pub fn generate_release_keys() -> Result<ReleaseKeys> {
    let seeds = generate_signing_seeds();
    release_keys_from_seeds(&B64.encode(seeds.as_slice()))
}

/// A kész, aláírt `latest.json` tartalma.
pub fn sign_payload(seeds_b64: &str, payload: &UpdatePayload) -> Result<String> {
    payload.validate(0)?; // a lejáratot a kiadó külön ellenőrzi; itt a szerkezet számít
    let seeds = Zeroizing::new(B64.decode(seeds_b64.trim()).map_err(|_| anyhow!("The release key file is damaged"))?);
    let signer = HybridSigner::from_seeds(&seeds)?;
    let bytes = serde_json::to_vec(payload)?;
    let mut msg = Vec::with_capacity(SIGN_DOMAIN.len() + bytes.len());
    msg.extend_from_slice(SIGN_DOMAIN);
    msg.extend_from_slice(&bytes);
    let (ed, dsa) = signer.sign(&msg)?;
    Ok(serde_json::to_string_pretty(&Envelope {
        payload_b64: B64.encode(&bytes),
        sig_ed25519_b64: B64.encode(ed),
        sig_ml_dsa_b64: B64.encode(dsa),
    })?)
}

pub fn trusted_key_from_b64(ed_b64: &str, dsa_b64: &str) -> Result<TrustedKey> {
    Ok(TrustedKey {
        ed25519: B64.decode(ed_b64).map_err(|_| anyhow!("Invalid key"))?,
        ml_dsa: B64.decode(dsa_b64).map_err(|_| anyhow!("Invalid key"))?,
    })
}

// ───────────────────────── Hálózat ─────────────────────────

fn agent_for(url: &str) -> ureq::Agent {
    let allow_http = split_url(url).map(|(s, _, _)| s == "http").unwrap_or(false);
    ureq::AgentBuilder::new()
        .redirects(0)
        .https_only(!allow_http)
        .timeout_connect(std::time::Duration::from_secs(10))
        .timeout_read(std::time::Duration::from_secs(30))
        .timeout_write(std::time::Duration::from_secs(30))
        .user_agent(&format!("2BSecret/{}", current_version()))
        .build()
}

fn http_get(url: &str) -> Result<Box<dyn Read + Send + Sync + 'static>> {
    if split_url(url).is_none() {
        return Err(anyhow!("Invalid update address"));
    }
    match agent_for(url).get(url).call() {
        Ok(resp) if resp.status() == 200 => Ok(resp.into_reader()),
        Ok(resp) => Err(anyhow!("The update server answered {}", resp.status())),
        Err(ureq::Error::Status(code, _)) => Err(anyhow!("The update server answered {code}")),
        Err(ureq::Error::Transport(t)) => Err(anyhow!("Could not reach the update server: {t}")),
    }
}

pub fn fetch_manifest_bytes(url: &str) -> Result<Vec<u8>> {
    let mut r = http_get(url)?.take(MAX_MANIFEST as u64 + 1);
    let mut buf = Vec::new();
    r.read_to_end(&mut buf)
        .map_err(|e| anyhow!("Could not read the update information: {e}"))?;
    if buf.len() > MAX_MANIFEST {
        return Err(anyhow!("The update information is too large"));
    }
    Ok(buf)
}

#[derive(Debug, Clone)]
pub enum UpdateStatus {
    UpToDate,
    Available(UpdatePayload),
}

/// Lekéri és ellenőrzi a jegyzéket. `Available`, ha újabb verzió van.
pub fn check_for_update(url: &str, keys: &[TrustedKey], current: &str, now: u64) -> Result<UpdateStatus> {
    let bytes = fetch_manifest_bytes(url)?;
    let p = verify_manifest(&bytes, keys, now)?;
    // Csak ugyanarról a gépről töltünk le, mint ahonnan a jegyzék jött.
    let host = split_url(url).map(|(_, h, _)| h.to_string()).ok_or_else(|| anyhow!("Invalid update address"))?;
    for a in &p.artifacts {
        let ah = split_url(&a.url).map(|(_, h, _)| h.to_string());
        if ah.as_deref() != Some(host.as_str()) {
            return Err(anyhow!(
                "The update information points to a different server than it came from: ignoring it"
            ));
        }
    }
    match compare_versions(&p.version, current) {
        Some(CmpOrdering::Greater) => Ok(UpdateStatus::Available(p)),
        Some(_) => Ok(UpdateStatus::UpToDate),
        None => Err(anyhow!("Invalid version number in the update information")),
    }
}

/// Letöltés a `dest` fájlba (létrehozás csak ha nem létezik), méret és SHA-256 ellenőrzéssel.
/// Hiba vagy megszakítás esetén a részleges fájl törlődik.
pub fn download_verified(
    url: &str,
    sha256_hex: &str,
    size: u64,
    dest: &Path,
    progress: &mut dyn FnMut(u64, u64),
    cancel: &AtomicBool,
) -> Result<()> {
    if size == 0 || size > MAX_ARTIFACT {
        return Err(anyhow!("Invalid file size in the update information"));
    }
    // Csak a SAJÁT magunk által létrehozott fájlt töröljük hiba esetén (egy már létező
    // célfájlhoz soha nem nyúlunk).
    let mut created = false;
    let result = (|| -> Result<()> {
        let mut reader = http_get(url)?;
        let mut out = private_new_file_options().open(dest)?;
        created = true;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut done = 0u64;
        let started = std::time::Instant::now();
        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err(anyhow!("Cancelled"));
            }
            if started.elapsed() > DOWNLOAD_DEADLINE {
                return Err(anyhow!("The download took too long"));
            }
            let n = reader
                .read(&mut buf)
                .map_err(|e| anyhow!("The download was interrupted: {e}"))?;
            if n == 0 {
                break;
            }
            done += n as u64;
            if done > size {
                return Err(anyhow!("The server sent more data than announced: ignoring the file"));
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])?;
            progress(done, size);
        }
        out.sync_all()?;
        if done != size {
            return Err(anyhow!("The download is incomplete"));
        }
        let got = hex_encode(&hasher.finalize());
        if got != sha256_hex {
            return Err(anyhow!(
                "The downloaded file does not match the signed checksum: it was deleted"
            ));
        }
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(dest);
    }
    result
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ───────────────────────── Figyelmeztetések, kiválasztás ─────────────────────────

/// A jegyzék saját figyelmeztetései + a fájlformátum-változásokból számított
/// figyelmeztetések ehhez a programhoz képest.
pub fn compat_warnings(p: &UpdatePayload) -> Vec<String> {
    let mut w: Vec<String> = p.warnings.clone();
    if p.writes_format > APP_WRITES_FORMAT {
        w.push(format!(
            "The new version writes files in format v{} (this version writes v{}). Older versions — including your contacts' — may not be able to open them until they update too.",
            p.writes_format, APP_WRITES_FORMAT
        ));
    }
    if p.writes_format < APP_WRITES_FORMAT {
        w.push(format!(
            "The new version writes the older format v{} (this version writes v{}).",
            p.writes_format, APP_WRITES_FORMAT
        ));
    }
    if p.reads_format_min > APP_READS_FORMAT_MIN {
        w.push(format!(
            "The new version can NO LONGER open files of format v{} to v{}. Decrypt such files before updating.",
            APP_READS_FORMAT_MIN,
            p.reads_format_min - 1
        ));
    }
    if p.reads_format_max < APP_READS_FORMAT_MAX {
        w.push(format!(
            "The new version cannot open files of format v{} to v{}. Decrypt such files before updating.",
            p.reads_format_max + 1,
            APP_READS_FORMAT_MAX
        ));
    }
    w
}

/// Melyik fájlt töltsük le? Írható telepítési helynél a futtatható cseréje; egyébként
/// (pl. /usr/bin) a `deb`, ha van, különben a futtatható mentése kézi telepítéshez.
pub fn pick_artifact<'a>(p: &'a UpdatePayload, target: &str, exe_dir_writable: bool) -> Option<&'a UpdateArtifact> {
    let find = |kind: &str| p.artifacts.iter().find(|a| a.target == target && a.kind == kind);
    if exe_dir_writable {
        find("binary")
    } else {
        find("deb").or_else(|| find("binary"))
    }
}

// ───────────────────────── Telepítés ─────────────────────────

const TMP_PREFIX: &str = ".2bsecret-update-";

/// A futó program útvonala (Linuxon a törölt-inode „ (deleted)" végződést levágjuk).
pub fn current_exe_path() -> Result<PathBuf> {
    let p = std::env::current_exe().map_err(|e| anyhow!("Cannot find the running program: {e}"))?;
    let s = p.to_string_lossy();
    Ok(match s.strip_suffix(" (deleted)") {
        Some(t) => PathBuf::from(t),
        None => p,
    })
}

/// Tudunk-e a program mappájába ideiglenes fájlt írni (ergo a binárist cserélni)?
pub fn dir_is_writable(dir: &Path) -> bool {
    let probe = dir.join(format!("{TMP_PREFIX}probe-{}.tmp", random_hex_id()));
    match private_new_file_options().open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

pub fn temp_path_next_to(exe: &Path) -> PathBuf {
    exe.parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!("{TMP_PREFIX}{}.tmp", random_hex_id()))
}

fn looks_like_executable(path: &Path) -> bool {
    let mut head = [0u8; 4];
    let Ok(mut f) = File::open(path) else { return false };
    if f.read_exact(&mut head).is_err() {
        return false;
    }
    if cfg!(target_os = "linux") {
        &head == b"\x7fELF"
    } else if cfg!(target_os = "windows") {
        &head[..2] == b"MZ"
    } else if cfg!(target_os = "macos") {
        matches!(
            head,
            [0xcf, 0xfa, 0xed, 0xfe] | [0xca, 0xfe, 0xba, 0xbe] | [0xfe, 0xed, 0xfa, 0xcf]
        )
    } else {
        true
    }
}

/// A futó program lecserélése a (már ellenőrzött) `new_file`-lal. A régi fájl
/// megszűnik: Unixon az átnevezés eltávolítja, Windowson `.old` marad a következő
/// indulásig (a futó exe nem törölhető), akkor `cleanup_leftovers` törli.
pub fn replace_executable(new_file: &Path, exe: &Path) -> Result<()> {
    if !looks_like_executable(new_file) {
        return Err(anyhow!("The downloaded file is not a program for this system: not installing it"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(exe).map(|m| m.permissions().mode() & 0o7777).unwrap_or(0o755);
        fs::set_permissions(new_file, fs::Permissions::from_mode(mode | 0o100))?;
        fs::rename(new_file, exe).map_err(|e| anyhow!("Could not replace the program: {e}"))?;
    }
    #[cfg(windows)]
    {
        let old = exe.with_extension("exe.old");
        let _ = fs::remove_file(&old);
        fs::rename(exe, &old).map_err(|e| anyhow!("Could not move the running program aside: {e}"))?;
        if let Err(e) = fs::rename(new_file, exe) {
            let _ = fs::rename(&old, exe);
            return Err(anyhow!("Could not put the new program in place: {e}"));
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::rename(new_file, exe).map_err(|e| anyhow!("Could not replace the program: {e}"))?;
    }
    Ok(())
}

/// Indításkor: a korábbi frissítés maradékainak törlése (régi exe, félbemaradt letöltés).
pub fn cleanup_leftovers() {
    let Ok(exe) = current_exe_path() else { return };
    #[cfg(windows)]
    {
        let _ = fs::remove_file(exe.with_extension("exe.old"));
    }
    if let Some(dir) = exe.parent() {
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                if let Some(n) = e.file_name().to_str() {
                    if n.starts_with(TMP_PREFIX) && n.ends_with(".tmp") {
                        let _ = fs::remove_file(e.path());
                    }
                }
            }
        }
    }
}

// ───────────────────────── Beállítások (beleegyezés, kihagyott verzió) ─────────────────────────

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct UpdaterConfig {
    /// Beleegyezett-e a felhasználó, hogy a program az update-szerverhez forduljon?
    pub consented: bool,
    pub skipped_version: String,
    pub last_check_unix: u64,
}

pub fn config_path() -> PathBuf {
    default_device_dir()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("updater.json")
}

pub fn load_config_from(path: &Path) -> UpdaterConfig {
    fs::metadata(path)
        .ok()
        .filter(|m| m.len() < 4096)
        .and_then(|_| fs::read(path).ok())
        .and_then(|d| serde_json::from_slice(&d).ok())
        .unwrap_or_default()
}

pub fn save_config_to(path: &Path, cfg: &UpdaterConfig) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    write_file_atomic(path, &serde_json::to_vec_pretty(cfg)?)
}

/// A jegyzék címe: alapból a beépített; kipróbáláshoz a `TWOBSECRET_UPDATE_URL`
/// környezeti változóval felülírható (a szabályok ugyanazok: HTTPS, vagy loopback HTTP).
pub fn update_url() -> String {
    std::env::var("TWOBSECRET_UPDATE_URL")
        .ok()
        .filter(|u| split_url(u).is_some())
        .unwrap_or_else(|| crate::update_keys::DEFAULT_UPDATE_URL.to_string())
}

pub fn default_save_dir_for_manual() -> PathBuf {
    dirs::download_dir().unwrap_or_else(|| PathBuf::from("."))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// A futó rendszer programfájljának fejléce a tesztek hamis „programjához”: Linuxon ELF,
    /// Windowson PE (`MZ`), macOS-en 64 bites Mach-O. A termék ellenőrzése ettől nem lazul:
    /// a többi rendszer fejlécét elutasítja (`only_this_systems_program_header_is_installed`).
    pub(crate) fn native_program_header() -> &'static [u8] {
        if cfg!(target_os = "windows") {
            b"MZ\x90\x00"
        } else if cfg!(target_os = "macos") {
            &[0xcf, 0xfa, 0xed, 0xfe]
        } else {
            b"\x7fELF"
        }
    }

    #[test]
    fn only_this_systems_program_header_is_installed() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, head: &[u8]| {
            let p = dir.path().join(name);
            let mut d = head.to_vec();
            d.extend_from_slice(&[0u8; 64]);
            fs::write(&p, d).unwrap();
            p
        };
        assert!(looks_like_executable(&write("native", native_program_header())));
        let known: [(&str, &[u8]); 4] = [
            ("linux", b"\x7fELF"),
            ("windows", b"MZ\x90\x00"),
            ("macos", &[0xcf, 0xfa, 0xed, 0xfe]),
            ("macos", &[0xca, 0xfe, 0xba, 0xbe]),
        ];
        let os = std::env::consts::OS;
        if ["linux", "windows", "macos"].contains(&os) {
            for (i, (for_os, head)) in known.iter().enumerate() {
                let p = write(&format!("h{i}"), head);
                assert_eq!(looks_like_executable(&p), *for_os == os, "{for_os} header on {os}");
            }
            assert!(!looks_like_executable(&write("script", b"#!/bin/sh\nrm -rf ~")));
            assert!(!looks_like_executable(&write("zeros", &[0u8; 4])));
            fs::write(dir.path().join("short"), b"MZ").unwrap();
            assert!(!looks_like_executable(&dir.path().join("short")));
        }
    }

    fn keys() -> (ReleaseKeys, Vec<TrustedKey>) {
        let k = generate_release_keys().unwrap();
        let t = trusted_key_from_b64(&k.ed25519_pk_b64, &k.ml_dsa_pk_b64).unwrap();
        (k, vec![t])
    }

    pub(crate) fn payload(version: &str, art: Vec<UpdateArtifact>) -> UpdatePayload {
        UpdatePayload {
            format: 1,
            product: PRODUCT.into(),
            version: version.into(),
            released_unix: 1_700_000_000,
            expires_unix: now_secs() + 3600,
            notes: vec!["Faster".into(), "Nicer UI".into()],
            warnings: vec![],
            writes_format: APP_WRITES_FORMAT,
            reads_format_min: APP_READS_FORMAT_MIN,
            reads_format_max: APP_READS_FORMAT_MAX,
            artifacts: art,
        }
    }

    fn art(url: &str, data: &[u8]) -> UpdateArtifact {
        UpdateArtifact {
            target: platform_target(),
            kind: "binary".into(),
            url: url.into(),
            sha256_hex: hex_encode(&Sha256::digest(data)),
            size: data.len() as u64,
        }
    }

    /// Egy egyszerű, kapcsolatonként egy kérést kiszolgáló helyi HTTP-szerver.
    pub(crate) struct TestServer {
        pub addr: String,
        routes: Arc<Mutex<std::collections::HashMap<String, (u16, Vec<u8>)>>>,
    }

    impl TestServer {
        pub(crate) fn start() -> Self {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = format!("127.0.0.1:{}", l.local_addr().unwrap().port());
            let routes: Arc<Mutex<std::collections::HashMap<String, (u16, Vec<u8>)>>> = Arc::default();
            let r2 = routes.clone();
            std::thread::spawn(move || {
                for s in l.incoming() {
                    let Ok(mut s) = s else { continue };
                    let r3 = r2.clone();
                    std::thread::spawn(move || {
                        let mut req = Vec::new();
                        let mut b = [0u8; 1024];
                        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                            match s.read(&mut b) {
                                Ok(0) | Err(_) => return,
                                Ok(n) => req.extend_from_slice(&b[..n]),
                            }
                        }
                        let line = String::from_utf8_lossy(&req).lines().next().unwrap_or("").to_string();
                        let path = line.split(' ').nth(1).unwrap_or("/").to_string();
                        let (code, body) = r3
                            .lock()
                            .unwrap()
                            .get(&path)
                            .cloned()
                            .unwrap_or((404, b"nope".to_vec()));
                        let head = format!(
                            "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(head.as_bytes());
                        let _ = s.write_all(&body);
                    });
                }
            });
            Self { addr, routes }
        }
        pub(crate) fn serve(&self, path: &str, code: u16, body: &[u8]) {
            self.routes.lock().unwrap().insert(path.to_string(), (code, body.to_vec()));
        }
        pub(crate) fn url(&self, path: &str) -> String {
            format!("http://{}{}", self.addr, path)
        }
    }

    #[test]
    fn signed_manifest_roundtrip_and_tampering() {
        let (k, trust) = keys();
        let p = payload("9.9.9", vec![art("https://x.example/a", b"hello")]);
        let json = sign_payload(&k.seeds_b64, &p).unwrap();
        let now = now_secs();
        assert_eq!(verify_manifest(json.as_bytes(), &trust, now).unwrap(), p);

        // más kulcs
        let (_, other) = keys();
        assert!(verify_manifest(json.as_bytes(), &other, now).is_err());
        // üres kulcslista
        assert!(verify_manifest(json.as_bytes(), &[], now).is_err());
        // a tartalom módosítása
        let mut env: Envelope = serde_json::from_str(&json).unwrap();
        let mut pl = B64.decode(&env.payload_b64).unwrap();
        let i = pl.iter().position(|&b| b == b'9').unwrap();
        pl[i] = b'8';
        env.payload_b64 = B64.encode(&pl);
        assert!(verify_manifest(&serde_json::to_vec(&env).unwrap(), &trust, now).is_err());
        // csak az egyik aláírás érvényes (hibrid: mindkettő kell)
        let env: Envelope = serde_json::from_str(&json).unwrap();
        let (k2, _) = keys();
        let json2 = sign_payload(&k2.seeds_b64, &p).unwrap();
        let env2: Envelope = serde_json::from_str(&json2).unwrap();
        let mixed = Envelope {
            payload_b64: env.payload_b64.clone(),
            sig_ed25519_b64: env.sig_ed25519_b64.clone(),
            sig_ml_dsa_b64: env2.sig_ml_dsa_b64.clone(),
        };
        assert!(verify_manifest(&serde_json::to_vec(&mixed).unwrap(), &trust, now).is_err());
        let mixed = Envelope {
            payload_b64: env.payload_b64,
            sig_ed25519_b64: env2.sig_ed25519_b64,
            sig_ml_dsa_b64: env.sig_ml_dsa_b64,
        };
        assert!(verify_manifest(&serde_json::to_vec(&mixed).unwrap(), &trust, now).is_err());
        // lejárat
        assert!(verify_manifest(json.as_bytes(), &trust, now + 7200).is_err());
        // szemét
        assert!(verify_manifest(b"{}", &trust, now).is_err());
        assert!(verify_manifest(&vec![b'a'; MAX_MANIFEST + 1], &trust, now).is_err());
        // kulcscsere: két kulcs közül bármelyik jó
        let (_, mut both) = keys();
        both.extend(trust.clone());
        assert!(verify_manifest(json.as_bytes(), &both, now).is_ok());
    }

    #[test]
    fn payload_validation_rules() {
        let (k, trust) = keys();
        let now = now_secs();
        let good = art("https://x.example/a", b"x");
        let mut cases: Vec<UpdatePayload> = Vec::new();
        let mut p = payload("1.0.0", vec![good.clone()]);
        p.product = "other".into();
        cases.push(p);
        let mut p = payload("1.0", vec![good.clone()]);
        p.version = "1.0".into();
        cases.push(p);
        cases.push(payload("1.0.0", vec![]));
        let mut a = good.clone();
        a.url = "http://evil.example/a".into();
        cases.push(payload("1.0.0", vec![a]));
        let mut a = good.clone();
        a.url = "https://user@evil.example/a".into();
        cases.push(payload("1.0.0", vec![a]));
        let mut a = good.clone();
        a.sha256_hex = "AB".repeat(32);
        cases.push(payload("1.0.0", vec![a]));
        let mut a = good.clone();
        a.size = MAX_ARTIFACT + 1;
        cases.push(payload("1.0.0", vec![a]));
        let mut a = good.clone();
        a.kind = "script".into();
        cases.push(payload("1.0.0", vec![a]));
        let mut p = payload("1.0.0", vec![good.clone()]);
        p.notes = vec!["bad\u{1b}[31m".into()];
        cases.push(p);
        let mut p = payload("1.0.0", vec![good.clone()]);
        p.notes = vec!["x".repeat(500)];
        cases.push(p);
        for (i, c) in cases.iter().enumerate() {
            let json = sign_payload(&k.seeds_b64, c).unwrap_or_default();
            if json.is_empty() {
                continue; // már az aláírás előtt elutasítva
            }
            assert!(verify_manifest(json.as_bytes(), &trust, now).is_err(), "case {i}");
        }
        // az ismeretlen mezőt elutasítjuk
        let mut v = serde_json::to_value(payload("1.0.0", vec![good])).unwrap();
        v["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<UpdatePayload>(v).is_err());
    }

    #[test]
    fn version_and_url_parsing() {
        assert_eq!(parse_version("0.8.1"), Some((0, 8, 1)));
        for bad in ["", "1", "1.2", "1.2.3.4", "1.2.x", "-1.2.3", "1..3", "1.2.3-rc1", "99999999999.0.0"] {
            assert!(parse_version(bad).is_none(), "{bad}");
        }
        assert_eq!(compare_versions("0.10.0", "0.9.9"), Some(CmpOrdering::Greater));
        assert_eq!(compare_versions("0.8.1", "0.8.1"), Some(CmpOrdering::Equal));
        assert!(split_url("https://a.example/x").is_some());
        assert!(split_url("http://127.0.0.1:80/x").is_some());
        assert!(split_url("http://[::1]:80/x").is_some());
        for bad in [
            "http://a.example/x", "ftp://a/x", "https://", "https:///x", "https://a b/x",
            "https://u:p@a/x", "https://a\\b/x", "file:///etc/passwd", "", "javascript:alert(1)",
        ] {
            assert!(split_url(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn compatibility_warnings() {
        let mut p = payload("1.0.0", vec![art("https://x.example/a", b"x")]);
        assert!(compat_warnings(&p).is_empty());
        p.warnings = vec!["Read me".into()];
        p.writes_format = APP_WRITES_FORMAT + 1;
        p.reads_format_min = APP_READS_FORMAT_MIN + 2;
        let w = compat_warnings(&p);
        assert_eq!(w.len(), 3);
        assert!(w[0] == "Read me");
        assert!(w.iter().any(|m| m.contains("NO LONGER")));
        assert!(w.iter().any(|m| m.contains("writes files in format")));
    }

    #[test]
    fn artifact_selection() {
        let mut a = art("https://x.example/a", b"1");
        let mut d = a.clone();
        d.kind = "deb".into();
        let p = payload("1.0.0", vec![a.clone(), d.clone()]);
        let t = platform_target();
        assert_eq!(pick_artifact(&p, &t, true).unwrap().kind, "binary");
        assert_eq!(pick_artifact(&p, &t, false).unwrap().kind, "deb");
        let p = payload("1.0.0", vec![a.clone()]);
        assert_eq!(pick_artifact(&p, &t, false).unwrap().kind, "binary");
        a.target = "plan9-mips".into();
        let p = payload("1.0.0", vec![a]);
        assert!(pick_artifact(&p, &t, true).is_none());
    }

    #[test]
    fn check_download_and_install_over_local_http() {
        let (k, trust) = keys();
        let srv = TestServer::start();
        let program: Vec<u8> = {
            let mut v = native_program_header().to_vec();
            v.extend((0..200_000u32).map(|i| (i % 251) as u8));
            v
        };
        let a = art(&srv.url("/prog"), &program);
        let p = payload("99.0.0", vec![a.clone()]);
        srv.serve("/latest.json", 200, sign_payload(&k.seeds_b64, &p).unwrap().as_bytes());
        srv.serve("/prog", 200, &program);

        let now = now_secs();
        match check_for_update(&srv.url("/latest.json"), &trust, "0.8.1", now).unwrap() {
            UpdateStatus::Available(got) => assert_eq!(got.version, "99.0.0"),
            _ => panic!("expected an update"),
        }
        // ugyanaz a verzió / régebbi verzió: nincs frissítés (visszaléptetés ellen)
        assert!(matches!(
            check_for_update(&srv.url("/latest.json"), &trust, "99.0.0", now).unwrap(),
            UpdateStatus::UpToDate
        ));
        assert!(matches!(
            check_for_update(&srv.url("/latest.json"), &trust, "100.0.0", now).unwrap(),
            UpdateStatus::UpToDate
        ));
        // hibás válaszok
        assert!(check_for_update(&srv.url("/missing"), &trust, "0.8.1", now).is_err());
        srv.serve("/bad.json", 200, b"not json");
        assert!(check_for_update(&srv.url("/bad.json"), &trust, "0.8.1", now).is_err());
        srv.serve("/redir", 302, b"");
        assert!(check_for_update(&srv.url("/redir"), &trust, "0.8.1", now).is_err());
        // másik gépre mutató fájl
        let other = payload("99.0.0", vec![art("https://other.example/prog", &program)]);
        srv.serve("/other.json", 200, sign_payload(&k.seeds_b64, &other).unwrap().as_bytes());
        let e = check_for_update(&srv.url("/other.json"), &trust, "0.8.1", now).unwrap_err();
        assert!(e.to_string().contains("different server"), "{e}");

        // letöltés + ellenőrzés
        let dir = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        let dest = dir.path().join("dl");
        let mut last = (0, 0);
        download_verified(&a.url, &a.sha256_hex, a.size, &dest, &mut |d, t| last = (d, t), &cancel).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), program);
        assert_eq!(last, (a.size, a.size));
        // már létező célfájlt nem írunk felül
        assert!(download_verified(&a.url, &a.sha256_hex, a.size, &dest, &mut |_, _| {}, &cancel).is_err());
        assert_eq!(fs::read(&dest).unwrap(), program);
        // rossz hash → törlődik
        let dest2 = dir.path().join("dl2");
        let e = download_verified(&a.url, &"0".repeat(64), a.size, &dest2, &mut |_, _| {}, &cancel).unwrap_err();
        assert!(e.to_string().contains("checksum"), "{e}");
        assert!(!dest2.exists());
        // a szerver többet küld, mint az aláírt méret
        let dest3 = dir.path().join("dl3");
        assert!(download_verified(&a.url, &a.sha256_hex, a.size - 1, &dest3, &mut |_, _| {}, &cancel).is_err());
        assert!(!dest3.exists());
        // kevesebbet küld
        let dest4 = dir.path().join("dl4");
        assert!(download_verified(&a.url, &a.sha256_hex, a.size + 1, &dest4, &mut |_, _| {}, &cancel).is_err());
        assert!(!dest4.exists());
        // megszakítás
        let dest5 = dir.path().join("dl5");
        let c2 = AtomicBool::new(true);
        let e = download_verified(&a.url, &a.sha256_hex, a.size, &dest5, &mut |_, _| {}, &c2).unwrap_err();
        assert!(e.to_string().contains("Cancelled"));
        assert!(!dest5.exists());
        // 404
        assert!(download_verified(&srv.url("/nope"), &a.sha256_hex, a.size, &dir.path().join("x"), &mut |_, _| {}, &cancel).is_err());
        // HTTPS nélküli, nem helyi cím sosem megy át
        assert!(download_verified("http://example.com/x", &a.sha256_hex, a.size, &dir.path().join("y"), &mut |_, _| {}, &cancel).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn replace_executable_keeps_permissions_and_removes_old() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("twobsecret");
        // A futó rendszer fejléce (Linuxon ELF, macOS-en Mach-O): a telepítő csak ilyet fogad el.
        let program = |tail: &[u8]| [native_program_header(), tail].concat();
        fs::write(&exe, program(b"-old")).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(dir_is_writable(dir.path()));
        let tmp = temp_path_next_to(&exe);
        fs::write(&tmp, program(b"-new")).unwrap();
        replace_executable(&tmp, &exe).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), program(b"-new"));
        assert_eq!(fs::metadata(&exe).unwrap().permissions().mode() & 0o777, 0o750);
        assert!(!tmp.exists());
        // csak a futtatható és a régi fájl maradt: nincs szemét
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        // nem futtatható fájlt nem telepítünk
        let tmp2 = temp_path_next_to(&exe);
        fs::write(&tmp2, b"#!/bin/sh\nrm -rf ~").unwrap();
        assert!(replace_executable(&tmp2, &exe).is_err());
        assert_eq!(fs::read(&exe).unwrap(), program(b"-new"));
        // nem írható mappa
        let ro = dir.path().join("ro");
        fs::create_dir(&ro).unwrap();
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).unwrap();
        let is_root = fs::File::create(ro.join("probe")).is_ok();
        if !is_root {
            assert!(!dir_is_writable(&ro));
        }
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn config_roundtrip_and_damage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("updater.json");
        assert_eq!(load_config_from(&path), UpdaterConfig::default());
        let cfg = UpdaterConfig { consented: true, skipped_version: "1.2.3".into(), last_check_unix: 5 };
        save_config_to(&path, &cfg).unwrap();
        assert_eq!(load_config_from(&path), cfg);
        fs::write(&path, b"garbage").unwrap();
        assert_eq!(load_config_from(&path), UpdaterConfig::default());
        fs::write(&path, vec![b' '; 10_000]).unwrap();
        assert_eq!(load_config_from(&path), UpdaterConfig::default());
    }

    #[test]
    fn unconfigured_build_refuses_updates() {
        // Amíg nincs kulcs beépítve, a program nem fogad el semmit.
        if crate::update_keys::UPDATE_KEYS.is_empty() {
            assert!(builtin_keys().is_err());
        } else {
            assert!(!builtin_keys().unwrap().is_empty());
        }
    }
}
