//! Vállalati mód, 3c: aláírt házirend (`OrgPolicy v1`). Lásd `docs/PHASE3-PLAN.md`, 3c.
//!
//! A `crate::org` gyermekmodulja (`#[path = "org_policy.rs"] pub mod policy;`), hogy a
//! gyökérkulcs (privát) aláíró függvényét használhassa.
//!
//! * **Külön aláírt dokumentum** (`policy.json` a szerveren), nem a v1 pillanatkép bővítése: a
//!   `SnapshotBody` `deny_unknown_fields`, egy új mezőtől a 2. fázisú kliensek a teljes könyvtárat
//!   elutasítanák. Saját tartományelválasztó (`2BSecret-OrgPolicy-v1`), saját, szigorúan növekvő
//!   változatszám (visszajátszás ellen, mint a könyvtárnál).
//! * Az aláíró gyökér publikus kulcsa az aláírás mellett utazik; elfogadni csak akkor lehet, ha az
//!   ujjlenyomata a horgonyban (a kliens rögzített gyökerei) szerepel. Hibás aláírás bárhol: hiba.
//! * Minden mező kötelező, tartományellenőrzéssel; ismeretlen mező: hiba.
//! * **Becsületes klienseket köt, nem DLP.** Hogy melyik mezőt ki kényszeríti, lásd
//!   `docs/BUSINESS-MODE.md` („Házirend”).

use super::*;

const POLICY_FORMAT: &str = "2bsecret-org-policy";
const POLICY_VERSION: u32 = 1;
const POLICY_DOMAIN: &[u8] = b"2BSecret-OrgPolicy-v1\0";

/// Egy aláírt házirend legnagyobb mérete.
pub const MAX_POLICY_BYTES: u64 = 64 * 1024;

/// Figyelmeztetés az `allow_guests` kikapcsolása előtt (parancssor, helyi és távoli panel, ugyanaz a szöveg):
/// a régi kliensek tokennel töltenek fel, a `policy_denied` hibát csak általános hibakódként látják.
pub const OLD_CLIENTS_GUESTS_WARNING: &str = "Older apps (0.8.x) can then no longer send files (they upload with a \
     token), and they only get a general error code ([policy_denied]). Update every employee to 0.9.0 first. Guests, \
     invites and contacts who send with an upload token can no longer deliver files either.";

/// Kikapcsolja-e ez a házirend a vendégeket (be → ki; házirend nélkül a vendégek engedélyezettek).
pub fn turns_guests_off(current: Option<&PolicySettings>, next: &PolicySettings) -> bool {
    !next.allow_guests && current.map(|p| p.allow_guests).unwrap_or(true)
}

/// Tartományok (a terv szerint; a felület és a parancssor is ezeket mutatja).
pub const AUTOLOCK_MINUTES: (u32, u32) = (1, 240);
pub const TOTP_EVERY_HOURS: (u32, u32) = (1, 72);
/// A szerver egy fájlra 16 GiB-ot tud (`MAX_PARTS × PART_SIZE`).
pub const MAX_FILE_MB: (u64, u64) = (1, 16 * 1024);
pub const RETENTION_DAYS: (u32, u32) = (1, 365);
pub const MAX_DIRECTORY_AGE_DAYS: (u32, u32) = (1, 30);

/// Ismeretlen feladó (sem a cégkönyvtárban, sem a saját névjegyek között) fájlja.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UnknownSender {
    /// Nem nyílik meg (a 2. fázis viselkedése).
    Refuse,
    /// Figyelmeztetés után a dolgozó dönthet (mint személyes módban).
    Warn,
}

/// Forward secrecy a küldésnél (egyszer használatos előkulcsok).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FsPolicy {
    /// Csak előkulccsal: ha egy címzettnek nincs, neki nem megy el.
    Required,
    /// Előkulccsal, ha van; különben a hosszú távú kulccsal. A „ki” nem választható.
    Preferred,
}

/// A helyi feloldás legkisebb megengedett módja.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UnlockMin {
    /// PIN + bors vagy mesterjelszó (3b alapértelmezés).
    Pin,
    /// Csak OS-kulcstár is megengedett. A kliens ezt a módot még nem kínálja (a 3c-ben
    /// ugyanúgy viselkedik, mint a `Pin`); a mező a jövőbeli kliensek miatt van a formátumban.
    KeystoreOnly,
    /// Csak a mesterjelszó: a PIN-es feloldás tiltva.
    MasterPassword,
}

/// A házirend beállításai. Minden mező kötelező.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicySettings {
    /// `x.y.z`; ennél régebbi kliens figyelmeztet, és csak fogad (nem küld). `0.0.0`: nincs.
    pub min_client_version: String,
    pub unknown_sender: UnknownSender,
    pub fs_policy: FsPolicy,
    pub unlock_min: UnlockMin,
    /// A feloldott identitás (PIN-nel vagy mesterjelszóval) ennyi tétlenség után zárol.
    pub autolock_minutes: u32,
    /// A szerver TOTP-munkamenet-jegyének élettartama (óra).
    pub totp_every_hours: u32,
    /// Egy feltöltött fájl legnagyobb mérete (MiB); a szerver `config.json`-jánál nem lehet több.
    pub max_file_mb: u64,
    /// A kézbesített fájlok megőrzési ideje a szerveren (nap); a `config.json`-nál nem lehet több.
    pub retention_days: u32,
    /// Tokenes (vendég) feltöltés engedélyezett-e.
    pub allow_guests: bool,
    /// Ennél régebbi könyvtár (és házirend) elavult: a kliens figyelmeztet.
    pub max_directory_age_days: u32,
    /// A „titkosítás után az eredeti biztonságos törlése” jelölő alapértéke.
    pub secure_delete_original: bool,
}

fn in_range<T: PartialOrd + Copy>(v: T, (lo, hi): (T, T)) -> bool {
    lo <= v && v <= hi
}

/// `x.y.z` (csak számjegyek, legfeljebb 5 jegy részenként) → számhármas.
pub fn parse_client_version(s: &str) -> Option<(u32, u32, u32)> {
    let mut parts = s.split('.');
    let mut next = || -> Option<u32> {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse().ok()
    };
    let v = (next()?, next()?, next()?);
    parts.next().is_none().then_some(v)
}

/// Ez a kliens régebbi-e, mint a megadott legkisebb változat.
pub fn client_older_than(own: &str, min: &str) -> bool {
    match (parse_client_version(own), parse_client_version(min)) {
        (Some(a), Some(b)) => a < b,
        // Érvénytelen saját változat nem fordulhat elő; óvatosságból régebbinek számít.
        _ => true,
    }
}

impl PolicySettings {
    /// A mostani (házirend nélküli) viselkedésnek megfelelő kiindulópont az első házirendhez.
    pub fn initial() -> Self {
        PolicySettings {
            min_client_version: "0.0.0".into(),
            unknown_sender: UnknownSender::Refuse,
            fs_policy: FsPolicy::Preferred,
            unlock_min: UnlockMin::Pin,
            autolock_minutes: 15,
            totp_every_hours: 12,
            max_file_mb: 2048,
            retention_days: 7,
            allow_guests: true,
            max_directory_age_days: 7,
            secure_delete_original: false,
        }
    }

    /// Szigorú alapérték: ha a házirend érvénytelen, és nincs korábbi érvényes.
    ///
    /// Két szabály egyszerre: (1) semmi nem lazább a házirend nélküli (2. fázisú) vállalati
    /// viselkedésnél, és (2) **semmiből nem zár ki, ami már működik**: a fogadás (a vendégektől
    /// is), a visszafejtés, a küldés és a mesterjelszós (és a PIN-es) feloldás megy, adat nem
    /// törlődik. Ezért a vendégek engedélyezettek, a forward secrecy „preferred” (az előkulcs
    /// nélküli címzettnek is elmegy, a „ki” nem választható), a megőrzési idő és a fájlméret a
    /// `config.json`-é. Szigorúbb a beépítettnél: az automatikus zárolás 5 perc, és a „ki” FS.
    pub fn strict() -> Self {
        PolicySettings {
            min_client_version: "0.0.0".into(),
            unknown_sender: UnknownSender::Refuse,
            fs_policy: FsPolicy::Preferred,
            unlock_min: UnlockMin::Pin,
            autolock_minutes: 5,
            totp_every_hours: 12,
            max_file_mb: MAX_FILE_MB.1,
            retention_days: RETENTION_DAYS.1,
            allow_guests: true,
            max_directory_age_days: 7,
            secure_delete_original: false,
        }
    }

    pub fn validate(&self) -> Result<()> {
        let bad = |what: &str| Err(anyhow!("The organisation policy has an invalid {what}"));
        if parse_client_version(&self.min_client_version).is_none() {
            return bad("minimum client version (expected x.y.z)");
        }
        if !in_range(self.autolock_minutes, AUTOLOCK_MINUTES) {
            return bad("auto-lock time");
        }
        if !in_range(self.totp_every_hours, TOTP_EVERY_HOURS) {
            return bad("TOTP session length");
        }
        if !in_range(self.max_file_mb, MAX_FILE_MB) {
            return bad("maximum file size");
        }
        if !in_range(self.retention_days, RETENTION_DAYS) {
            return bad("retention time");
        }
        if !in_range(self.max_directory_age_days, MAX_DIRECTORY_AGE_DAYS) {
            return bad("maximum directory age");
        }
        Ok(())
    }

    pub fn max_directory_age_secs(&self) -> u64 {
        self.max_directory_age_days as u64 * 24 * 3600
    }

    /// Egy `kulcs=érték` beállítás (parancssor). Ismeretlen kulcs vagy rossz érték: hiba.
    pub fn set_field(&mut self, key: &str, value: &str) -> Result<()> {
        fn num<T: std::str::FromStr>(key: &str, v: &str) -> Result<T> {
            v.parse().map_err(|_| anyhow!("{key}: not a number: {v}"))
        }
        fn boolean(key: &str, v: &str) -> Result<bool> {
            match v {
                "true" | "on" | "yes" => Ok(true),
                "false" | "off" | "no" => Ok(false),
                _ => Err(anyhow!("{key}: expected on or off, got {v}")),
            }
        }
        match key {
            "min_client_version" => self.min_client_version = value.to_string(),
            "unknown_sender" => {
                self.unknown_sender = match value {
                    "refuse" => UnknownSender::Refuse,
                    "warn" => UnknownSender::Warn,
                    _ => return Err(anyhow!("unknown_sender: expected refuse or warn")),
                }
            }
            "fs_policy" => {
                self.fs_policy = match value {
                    "required" => FsPolicy::Required,
                    "preferred" => FsPolicy::Preferred,
                    _ => return Err(anyhow!("fs_policy: expected required or preferred")),
                }
            }
            "unlock_min" => {
                self.unlock_min = match value {
                    "pin" => UnlockMin::Pin,
                    "keystore_only" => UnlockMin::KeystoreOnly,
                    "master_password" => UnlockMin::MasterPassword,
                    _ => return Err(anyhow!("unlock_min: expected pin, keystore_only or master_password")),
                }
            }
            "autolock_minutes" => self.autolock_minutes = num(key, value)?,
            "totp_every_hours" => self.totp_every_hours = num(key, value)?,
            "max_file_mb" => self.max_file_mb = num(key, value)?,
            "retention_days" => self.retention_days = num(key, value)?,
            "allow_guests" => self.allow_guests = boolean(key, value)?,
            "max_directory_age_days" => self.max_directory_age_days = num(key, value)?,
            "secure_delete_original" => self.secure_delete_original = boolean(key, value)?,
            _ => return Err(anyhow!("Unknown policy setting: {key}")),
        }
        Ok(())
    }

    /// A mezők olvasható alakban (felület, parancssor), a formátum sorrendjében.
    pub fn describe(&self) -> Vec<(&'static str, String)> {
        let onoff = |b: bool| if b { "on" } else { "off" }.to_string();
        vec![
            ("min_client_version", self.min_client_version.clone()),
            ("unknown_sender", format!("{:?}", self.unknown_sender).to_lowercase()),
            ("fs_policy", format!("{:?}", self.fs_policy).to_lowercase()),
            (
                "unlock_min",
                match self.unlock_min {
                    UnlockMin::Pin => "pin",
                    UnlockMin::KeystoreOnly => "keystore_only",
                    UnlockMin::MasterPassword => "master_password",
                }
                .to_string(),
            ),
            ("autolock_minutes", self.autolock_minutes.to_string()),
            ("totp_every_hours", self.totp_every_hours.to_string()),
            ("max_file_mb", self.max_file_mb.to_string()),
            ("retention_days", self.retention_days.to_string()),
            ("allow_guests", onoff(self.allow_guests)),
            ("max_directory_age_days", self.max_directory_age_days.to_string()),
            ("secure_delete_original", onoff(self.secure_delete_original)),
        ]
    }

    /// Mi változik `old` → `self` (az admin aláírás előtt ezt látja). `None`: első házirend.
    pub fn changes_from(&self, old: Option<&PolicySettings>) -> Vec<String> {
        let new = self.describe();
        match old {
            None => new.into_iter().map(|(k, v)| format!("{k} = {v}")).collect(),
            Some(o) => o
                .describe()
                .into_iter()
                .zip(new)
                .filter(|((_, a), (_, b))| a != b)
                .map(|((k, a), (_, b))| format!("{k}: {a} -> {b}"))
                .collect(),
        }
    }
}

/// A házirend aláírt tartalma.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyBody {
    pub format: String,
    pub v: u32,
    pub org_id: String,
    /// Szigorúan növekvő változatszám: a kliens kisebbet vagy egyenlőt nem fogad el újként.
    pub version: u64,
    pub issued_unix: u64,
    pub settings: PolicySettings,
}

/// Egy gyökér aláírása; a gyökér publikus kulcsa is benne van (a horgony csak ujjlenyomatot tárol).
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct PolicySig {
    root: OrgPublicKey,
    sig_ed25519_b64: String,
    sig_ml_dsa_b64: String,
}

/// A tárolt és kiadott alak: a törzs pontos bájtjait írják alá a gyökerek.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedPolicy {
    body: String,
    sigs: Vec<PolicySig>,
}

/// A formátum fejléce: a `v` dönti el a törzs alakját. Szándékosan NEM `deny_unknown_fields`:
/// csak ezt a két mezőt olvassa, hogy egy újabb formátumot felismerjünk, mielőtt a törzset
/// (szigorúan, ismeretlen mező nélkül) értelmeznénk.
#[derive(Deserialize)]
struct PolicyHeader {
    format: String,
    v: u32,
}

/// A szerver egy újabb házirend-formátumot (`v` > 1) küldött, amit ez a kliens nem ért. Ilyenkor az
/// utolsó érvényes házirend marad (ha nincs, a szigorú alapérték); a felület frissítést javasol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedPolicyVersion(pub u32);

impl std::fmt::Display for UnsupportedPolicyVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "The organisation policy uses a newer format (v{}) than this app understands; update the app",
            self.0
        )
    }
}
impl std::error::Error for UnsupportedPolicyVersion {}

/// Egy ellenőrzött házirend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPolicy {
    pub body: PolicyBody,
    /// Régebbi, mint a saját `max_directory_age_days` értéke (az admin rég írta alá újra: a
    /// szerver visszatarthat egy újabbat). Figyelmeztetés, nem hiba.
    pub stale: bool,
}

/// Új házirend-törzs.
pub fn new_policy_body(org_id: &str, version: u64, issued_unix: u64, settings: PolicySettings) -> PolicyBody {
    PolicyBody {
        format: POLICY_FORMAT.into(),
        v: POLICY_VERSION,
        org_id: org_id.to_string(),
        version,
        issued_unix,
        settings,
    }
}

/// Házirend aláírása a gyökérrel, kör-ellenőrzéssel.
pub fn sign_policy(signer: &OrgSigner, body: &PolicyBody) -> Result<Vec<u8>> {
    body.settings.validate()?;
    let json = serde_json::to_string(body)?;
    let (ed, dsa) = signer.sign(&domain_msg(POLICY_DOMAIN, &json))?;
    let out = serde_json::to_vec(&SignedPolicy {
        body: json,
        sigs: vec![PolicySig { root: signer.public.clone(), sig_ed25519_b64: ed, sig_ml_dsa_b64: dsa }],
    })?;
    if out.len() as u64 > MAX_POLICY_BYTES {
        return Err(anyhow!("The organisation policy is too large"));
    }
    let anchor = TrustAnchor { org_id: Some(body.org_id.clone()), roots: vec![signer.fingerprint.clone()] };
    verify_policy(&out, &anchor, body.issued_unix).context("Self-check of the new policy failed")?;
    Ok(out)
}

/// A házirend változatszáma ellenőrzés nélkül (a szerver így veti össze a `since`-szel; a kliens
/// SOHA ne ezt használja).
pub fn peek_policy_version(bytes: &[u8]) -> Option<u64> {
    if bytes.len() as u64 > MAX_POLICY_BYTES {
        return None;
    }
    let signed: SignedPolicy = serde_json::from_slice(bytes).ok()?;
    serde_json::from_str::<PolicyBody>(&signed.body).ok().map(|b| b.version)
}

/// A házirendben megnevezett szervezet, ellenőrzés nélkül (3d-3: a távoli panel horgonyához, ha az
/// eszköz még nem szinkronizált könyvtárat; a `verify_policy` utána a rögzített gyökérrel ellenőriz).
pub fn peek_policy_org_id(bytes: &[u8]) -> Option<String> {
    if bytes.len() as u64 > MAX_POLICY_BYTES {
        return None;
    }
    let signed: SignedPolicy = serde_json::from_slice(bytes).ok()?;
    serde_json::from_str::<PolicyBody>(&signed.body).ok().map(|b| b.org_id)
}

/// Egy aláírt házirend teljes ellenőrzése a rögzített horgonnyal.
///
/// * a horgonyban a szervezet már rögzített (az első könyvtár-szinkron után), és egyezik;
/// * minden aláírás hibátlan (mindkét algoritmus), és legalább egy a horgony gyökeréé;
/// * formátum, változat, minden mező tartományon belül, ismeretlen mező nincs;
/// * a kiadás ideje nem a jövőben (tűréssel).
pub fn verify_policy(bytes: &[u8], anchor: &TrustAnchor, now: u64) -> Result<VerifiedPolicy> {
    if bytes.len() as u64 > MAX_POLICY_BYTES {
        return Err(anyhow!("The organisation policy is too large"));
    }
    let org_id = anchor
        .org_id
        .as_deref()
        .ok_or_else(|| anyhow!("Sync the company directory before the organisation policy"))?;
    let signed: SignedPolicy =
        serde_json::from_slice(bytes).map_err(|_| anyhow!("The organisation policy is damaged"))?;
    if signed.sigs.is_empty() || signed.sigs.len() > MAX_ROOTS {
        return Err(anyhow!("The organisation policy has an invalid set of signatures"));
    }
    let msg = domain_msg(POLICY_DOMAIN, &signed.body);
    let mut seen = Vec::new();
    let mut trusted_ok = false;
    for s in &signed.sigs {
        let fp = s.root.fingerprint()?;
        if seen.contains(&fp) {
            return Err(anyhow!("The organisation policy is signed twice by the same key"));
        }
        s.root
            .verify(&msg, &s.sig_ed25519_b64, &s.sig_ml_dsa_b64)
            .map_err(|_| anyhow!("The organisation policy signature is invalid"))?;
        if anchor.roots.contains(&fp) {
            trusted_ok = true;
        }
        seen.push(fp);
    }
    if !trusted_ok {
        return Err(anyhow!(
            "The organisation policy is not signed by your organisation's key. Do not trust it; ask \
             your administrator."
        ));
    }
    // Bővíthetőség: előbb a (már aláírás-ellenőrzött) fejléc. Más `format`: nem házirend; nagyobb
    // `v`: újabb formátum, amit ez a kliens nem ért (a hívó az utolsó érvényeset tartja meg). A
    // törzs csak ezután, szigorúan (ismeretlen mező = hiba) értelmeződik.
    let header: PolicyHeader =
        serde_json::from_str(&signed.body).map_err(|_| anyhow!("The organisation policy is damaged"))?;
    if header.format != POLICY_FORMAT {
        return Err(anyhow!("This is not an organisation policy"));
    }
    if header.v != POLICY_VERSION {
        return Err(UnsupportedPolicyVersion(header.v).into());
    }
    let body: PolicyBody =
        serde_json::from_str(&signed.body).map_err(|_| anyhow!("The organisation policy is damaged"))?;
    if body.org_id != org_id {
        return Err(anyhow!("The organisation policy belongs to a different organisation"));
    }
    if body.version == 0 {
        return Err(anyhow!("The organisation policy has an invalid version"));
    }
    if body.issued_unix > now + CLOCK_SKEW_SECS {
        return Err(anyhow!("The organisation policy is dated in the future (check the clock)"));
    }
    body.settings.validate()?;
    let stale = now.saturating_sub(body.issued_unix) > body.settings.max_directory_age_secs();
    Ok(VerifiedPolicy { body, stale })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &[u8] = b"org admin password for tests 7";

    fn signer() -> OrgSigner {
        unlock_org_key(&create_org_key(PW).unwrap(), PW).unwrap()
    }

    fn anchor(s: &OrgSigner) -> TrustAnchor {
        TrustAnchor { org_id: Some(s.fingerprint.clone()), roots: vec![s.fingerprint.clone()] }
    }

    fn signed(s: &OrgSigner, version: u64, now: u64, settings: PolicySettings) -> Vec<u8> {
        sign_policy(s, &new_policy_body(&s.fingerprint, version, now, settings)).unwrap()
    }

    /// A tárolt alak módosítása a JSON-on keresztül (a teszt a „szerver” szerepében).
    fn edit(bytes: &[u8], f: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
        let mut v: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        f(&mut v);
        serde_json::to_vec(&v).unwrap()
    }

    #[test]
    fn policy_roundtrip_and_every_rejection() {
        let s = signer();
        let now = 1_800_000_000;
        let mut st = PolicySettings::initial();
        st.allow_guests = false;
        let bytes = signed(&s, 3, now, st.clone());
        let v = verify_policy(&bytes, &anchor(&s), now).unwrap();
        assert_eq!((v.body.version, &v.body.settings, v.stale), (3, &st, false));
        assert_eq!(peek_policy_version(&bytes), Some(3));

        // módosított mező a törzsben (az aláírás már nem stimmel)
        let tampered = edit(&bytes, |j| {
            let b = j["body"].as_str().unwrap().replace("\"allow_guests\":false", "\"allow_guests\":true");
            j["body"] = b.into();
        });
        assert!(verify_policy(&tampered, &anchor(&s), now).is_err());
        // idegen kulccsal aláírt (a szerver saját gyökérrel írta alá)
        let evil = signer();
        let foreign = sign_policy(&evil, &new_policy_body(&s.fingerprint, 4, now, st.clone())).unwrap();
        assert!(verify_policy(&foreign, &anchor(&s), now).is_err());
        // más szervezet
        let mut other_org = anchor(&s);
        other_org.org_id = Some("1".repeat(64));
        assert!(verify_policy(&bytes, &other_org, now).is_err());
        // még nincs rögzített szervezet (könyvtár-szinkron előtt)
        assert!(verify_policy(&bytes, &TrustAnchor { org_id: None, roots: vec![s.fingerprint.clone()] }, now).is_err());
        // hiányzó aláírás, félig érvényes aláírás
        assert!(verify_policy(&edit(&bytes, |j| j["sigs"] = serde_json::json!([])), &anchor(&s), now).is_err());
        let other_sig = signed(&s, 9, now, st.clone());
        let half = edit(&bytes, |j| {
            let o: serde_json::Value = serde_json::from_slice(&other_sig).unwrap();
            j["sigs"][0]["sig_ml_dsa_b64"] = o["sigs"][0]["sig_ml_dsa_b64"].clone();
        });
        assert!(verify_policy(&half, &anchor(&s), now).is_err());
        // egy horgonyzott jó aláírás mellett egy hibás második: elutasítva
        let extra = edit(&bytes, |j| {
            let mut bad = j["sigs"][0].clone();
            let o: serde_json::Value = serde_json::from_slice(&foreign).unwrap();
            bad["root"] = o["sigs"][0]["root"].clone();
            j["sigs"].as_array_mut().unwrap().push(bad);
        });
        assert!(verify_policy(&extra, &anchor(&s), now).is_err());
        // jövőbeli kiadás
        assert!(verify_policy(&bytes, &anchor(&s), now - 3 * CLOCK_SKEW_SECS).is_err());
        // elavult: figyelmeztetés, nem hiba
        assert!(verify_policy(&bytes, &anchor(&s), now + 8 * 24 * 3600).unwrap().stale);
        // szemét, túl nagy
        assert!(verify_policy(b"{}", &anchor(&s), now).is_err());
        assert!(verify_policy(&vec![b' '; MAX_POLICY_BYTES as usize + 1], &anchor(&s), now).is_err());
    }

    #[test]
    fn policy_ranges_unknown_fields_and_versions() {
        let s = signer();
        let now = 1_800_000_000;
        let ok = PolicySettings::initial();
        assert!(ok.validate().is_ok() && PolicySettings::strict().validate().is_ok());
        let cases: Vec<fn(&mut PolicySettings)> = vec![
            |p| p.max_directory_age_days = 0,
            |p| p.max_directory_age_days = 31,
            |p| p.totp_every_hours = 0,
            |p| p.totp_every_hours = 73,
            |p| p.autolock_minutes = 0,
            |p| p.autolock_minutes = 241,
            |p| p.max_file_mb = 0,
            |p| p.max_file_mb = MAX_FILE_MB.1 + 1,
            |p| p.retention_days = 0,
            |p| p.retention_days = 366,
            |p| p.min_client_version = "0.9".into(),
            |p| p.min_client_version = "0.9.0-beta".into(),
            |p| p.min_client_version = "+1.0.0".into(),
        ];
        for (i, f) in cases.into_iter().enumerate() {
            let mut p = ok.clone();
            f(&mut p);
            assert!(p.validate().is_err(), "case {i}");
            // aláírni sem lehet; és ha valaki mégis aláírna egy ilyet, a kliens elutasítja
            assert!(sign_policy(&s, &new_policy_body(&s.fingerprint, 1, now, p.clone())).is_err(), "case {i}");
            let json = serde_json::to_string(&new_policy_body(&s.fingerprint, 1, now, p)).unwrap();
            let (ed, dsa) = s.sign(&domain_msg(POLICY_DOMAIN, &json)).unwrap();
            let raw = serde_json::to_vec(&SignedPolicy {
                body: json,
                sigs: vec![PolicySig { root: s.public.clone(), sig_ed25519_b64: ed, sig_ml_dsa_b64: dsa }],
            })
            .unwrap();
            assert!(verify_policy(&raw, &anchor(&s), now).is_err(), "case {i}");
        }
        // ismeretlen mező a (helyesen aláírt) törzsben
        let mut body = serde_json::to_value(new_policy_body(&s.fingerprint, 1, now, ok.clone())).unwrap();
        body["settings"]["export_allowed"] = true.into();
        let json = body.to_string();
        let (ed, dsa) = s.sign(&domain_msg(POLICY_DOMAIN, &json)).unwrap();
        let raw = serde_json::to_vec(&SignedPolicy {
            body: json,
            sigs: vec![PolicySig { root: s.public.clone(), sig_ed25519_b64: ed, sig_ml_dsa_b64: dsa }],
        })
        .unwrap();
        assert!(verify_policy(&raw, &anchor(&s), now).is_err());
        // újabb formátum (v = 2, új mezővel), helyesen aláírva: „újabb formátum”, nem „sérült”
        let mut body = serde_json::to_value(new_policy_body(&s.fingerprint, 2, now, ok.clone())).unwrap();
        body["v"] = 2.into();
        body["settings"]["require_hardware_key"] = true.into();
        let json = body.to_string();
        let (ed, dsa) = s.sign(&domain_msg(POLICY_DOMAIN, &json)).unwrap();
        let raw = serde_json::to_vec(&SignedPolicy {
            body: json,
            sigs: vec![PolicySig { root: s.public.clone(), sig_ed25519_b64: ed, sig_ml_dsa_b64: dsa }],
        })
        .unwrap();
        let e = verify_policy(&raw, &anchor(&s), now).unwrap_err();
        assert_eq!(e.downcast_ref::<UnsupportedPolicyVersion>(), Some(&UnsupportedPolicyVersion(2)));
        // ... de aláírás nélkül a fejlécet sem nézzük (egy hamis „v2” csak aláírási hiba)
        let mut unsigned: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        unsigned["sigs"][0]["sig_ed25519_b64"] = B64.encode([0u8; 64]).into();
        let e = verify_policy(&serde_json::to_vec(&unsigned).unwrap(), &anchor(&s), now).unwrap_err();
        assert!(e.downcast_ref::<UnsupportedPolicyVersion>().is_none());
        // a pillanatkép tartományelválasztójával aláírt bájtok nem házirendek
        let json = serde_json::to_string(&new_policy_body(&s.fingerprint, 1, now, ok)).unwrap();
        let (ed, dsa) = s.sign(&domain_msg(SNAPSHOT_DOMAIN, &json)).unwrap();
        let raw = serde_json::to_vec(&SignedPolicy {
            body: json,
            sigs: vec![PolicySig { root: s.public.clone(), sig_ed25519_b64: ed, sig_ml_dsa_b64: dsa }],
        })
        .unwrap();
        assert!(verify_policy(&raw, &anchor(&s), now).is_err());

        // változatok
        assert_eq!(parse_client_version("0.9.0"), Some((0, 9, 0)));
        assert!(client_older_than("0.8.5", "0.9.0"));
        assert!(!client_older_than("0.9.0", "0.9.0"));
        assert!(!client_older_than("0.10.0", "0.9.9"));
        assert!(client_older_than("bogus", "0.0.0"));
    }

    #[test]
    fn policy_set_field_and_change_summary() {
        let mut p = PolicySettings::initial();
        p.set_field("allow_guests", "off").unwrap();
        p.set_field("fs_policy", "required").unwrap();
        p.set_field("unlock_min", "master_password").unwrap();
        p.set_field("max_directory_age_days", "2").unwrap();
        assert!(p.set_field("no_such", "1").is_err());
        assert!(p.set_field("retention_days", "x").is_err());
        assert!(p.set_field("unknown_sender", "maybe").is_err());
        let changes = p.changes_from(Some(&PolicySettings::initial()));
        assert_eq!(
            changes,
            vec![
                "fs_policy: preferred -> required",
                "unlock_min: pin -> master_password",
                "allow_guests: on -> off",
                "max_directory_age_days: 7 -> 2",
            ]
        );
        assert_eq!(p.changes_from(None).len(), 11);
        assert!(p.changes_from(Some(&p)).is_empty());
    }
}
