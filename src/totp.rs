//! Vállalati mód, 3a: TOTP (RFC 6238) a szerver felé.
//!
//! * Algoritmus: HOTP (RFC 4226) időlépéssel; a dolgozóknak SHA-1, 30 mp, 6 számjegy (ezt minden
//!   hitelesítő-alkalmazás tudja). A belső függvény általános, hogy az RFC-tesztvektorokkal
//!   (8 számjegy is) ellenőrizhető legyen.
//! * Ellenőrzés: a tűrésablak (−1, 0, +1 lépés) mindhárom kódját mindig kiszámoljuk, és állandó
//!   idejű összehasonlítással vetjük össze; a visszajátszás ellen csak a legutóbb elfogadottnál
//!   nagyobb időlépés fogadható el.
//! * A szerveren tárolt rekord (`TotpRecord`): a titok AES-256-GCM-SIV-vel titkosítva, a
//!   szerverkulcsból HKDF-fel levezetett kulccsal; a `kid` jelzi, ha a szerverkulcs megváltozott.
//!
//! A TOTP a **szerver felé** azonosít; a helyi privát kulcsot nem védi.

use super::*;
use hmac::{Hmac, Mac};
use subtle::ConstantTimeEq;

/// Időlépés (másodperc).
pub const STEP_SECS: u64 = 30;
/// Számjegyek a dolgozói kódban.
pub const DIGITS: u32 = 6;
/// A titok hossza (RFC 4226 ajánlás: 160 bit).
pub const SECRET_LEN: usize = 20;
/// Ennyi hibás próba után zárol (dolgozónként).
pub const MAX_FAILS: u32 = 5;
/// A zárolás hossza.
pub const LOCK_SECS: u64 = 15 * 60;
/// A munkamenet-jegy élettartama (abszolút; a 3c házirendje 1–72 óra között állíthatja).
pub const SESSION_SECS: u64 = 12 * 3600;
/// A rekord legnagyobb mérete a lemezen.
pub const MAX_RECORD_BYTES: u64 = 4096;

const RECORD_FORMAT: &str = "2bsecret-totp";
const RECORD_VERSION: u32 = 1;
const KEY_SALT: &[u8] = b"2BSecret TOTP at-rest v1\0";
const KEY_INFO: &[u8] = b"2BSecret TOTP secret key";
const KID_DOMAIN: &[u8] = b"2BSecret TOTP kid v1\0";
const AAD_DOMAIN: &[u8] = b"2BSecret TOTP secret v1\0";

/// HMAC-alapú algoritmus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alg {
    Sha1,
    Sha256,
}

fn hmac_digest(alg: Alg, key: &[u8], msg: &[u8]) -> Vec<u8> {
    match alg {
        Alg::Sha1 => {
            let mut m = <Hmac<sha1::Sha1> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
        Alg::Sha256 => {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
    }
}

/// HOTP (RFC 4226, dinamikus csonkítás), `digits` számjegyre, vezető nullákkal.
pub fn hotp(alg: Alg, secret: &[u8], counter: u64, digits: u32) -> String {
    let h = hmac_digest(alg, secret, &counter.to_be_bytes());
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = ((h[off] as u32 & 0x7f) << 24)
        | ((h[off + 1] as u32) << 16)
        | ((h[off + 2] as u32) << 8)
        | (h[off + 3] as u32);
    let m = 10u32.pow(digits.clamp(1, 9));
    format!("{:0width$}", bin % m, width = digits.clamp(1, 9) as usize)
}

/// Az időlépés egy időpontra.
pub fn step_of(unix: u64) -> u64 {
    unix / STEP_SECS
}

/// TOTP egy időpontra (RFC 6238).
pub fn totp_at(alg: Alg, secret: &[u8], unix: u64, digits: u32) -> String {
    hotp(alg, secret, step_of(unix), digits)
}

/// A beírt kód normalizálása: szóközök és kötőjelek nélkül, pontosan `DIGITS` számjegy.
pub fn normalize_code(input: &str) -> Option<String> {
    let s: String = input.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    (s.len() == DIGITS as usize && s.bytes().all(|b| b.is_ascii_digit())).then_some(s)
}

/// Kód ellenőrzése a tűrésablakban (−1, 0, +1 lépés), állandó idejű összehasonlítással.
/// Vissza: az elfogadott időlépés. A `last_step`-nél nem nagyobb lépés soha nem fogadható el
/// (visszajátszás). Mindhárom jelöltet mindig kiszámoljuk és összevetjük, így a futásidő nem
/// függ attól, melyik (ha bármelyik) egyezett.
pub fn verify_code(secret: &[u8], code: &str, now: u64, last_step: u64) -> Option<u64> {
    match check_code(secret, code, now, last_step) {
        CodeCheck::Accepted(step) => Some(step),
        _ => None,
    }
}

/// A kódellenőrzés eredménye.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeCheck {
    /// Jó és friss kód: ez a lépés lesz az utolsó elfogadott.
    Accepted(u64),
    /// Jó kód, de egy már elfogadott (vagy korábbi) lépésé: visszajátszás vagy dupla beküldés.
    /// Nem hibás próba (a kód ismerete nélkül ide nem lehet jutni), de belépést sem ad.
    AlreadyUsed,
    /// Rossz kód (vagy rossz formátum): hibás próbának számít.
    Wrong,
}

/// Mint a [`verify_code`], de megkülönbözteti a már felhasznált jó kódot a rossztól. A tűrésablak
/// mindhárom lépését mindig kiszámoljuk és állandó időben hasonlítjuk össze.
pub fn check_code(secret: &[u8], code: &str, now: u64, last_step: u64) -> CodeCheck {
    let Some(code) = normalize_code(code) else { return CodeCheck::Wrong };
    let now_step = step_of(now);
    let mut accepted: Option<u64> = None;
    let mut used = false;
    for delta in [-1i64, 0, 1] {
        let step = (now_step as i64 + delta).max(0) as u64;
        let cand = hotp(Alg::Sha1, secret, step, DIGITS);
        let eq: bool = cand.as_bytes().ct_eq(code.as_bytes()).into();
        let fresh = step > last_step;
        if eq && fresh && accepted.is_none() {
            accepted = Some(step);
        }
        used |= eq && !fresh;
    }
    match accepted {
        Some(step) => CodeCheck::Accepted(step),
        None if used => CodeCheck::AlreadyUsed,
        None => CodeCheck::Wrong,
    }
}

/// Új, véletlen titok.
pub fn generate_secret() -> Zeroizing<Vec<u8>> {
    let mut s = Zeroizing::new(vec![0u8; SECRET_LEN]);
    OsRng.fill_bytes(&mut s);
    s
}

/// Base32 (RFC 4648, padding nélkül), ahogy a hitelesítő-alkalmazások várják.
pub fn base32(secret: &[u8]) -> String {
    data_encoding::BASE32_NOPAD.encode(secret)
}

/// Base32 beolvasása (kis- és nagybetű, szóköz és padding megengedett).
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    data_encoding::BASE32_NOPAD.decode(clean.as_bytes()).ok()
}

fn uri_escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `otpauth://` hivatkozás a hitelesítő-alkalmazásokhoz.
pub fn otpauth_uri(issuer: &str, account: &str, secret: &[u8]) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
        uri_escape(issuer),
        uri_escape(account),
        base32(secret),
        uri_escape(issuer),
        DIGITS,
        STEP_SECS
    )
}

// ───────────────────────── Szerveroldali rekord ─────────────────────────

/// A titkosító kulcs a szerverkulcsból (a TLS-kulcsfájl bájtjaiból), HKDF-SHA256-tal.
pub struct RecordKey {
    key: Zeroizing<[u8; 32]>,
    /// A kulcs azonosítója: más szerverkulcs → más `kid` (érthető hiba, nem csendes).
    pub kid: String,
}

impl RecordKey {
    pub fn derive(server_key_material: &[u8]) -> Result<RecordKey> {
        if server_key_material.is_empty() {
            return Err(anyhow!("The server key is empty"));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(KEY_SALT), server_key_material)
            .expand(KEY_INFO, key.as_mut())
            .map_err(|_| anyhow!("HKDF failed"))?;
        let mut h = Sha256::new();
        h.update(KID_DOMAIN);
        h.update(key.as_ref());
        let kid = crate::proto::hex_encode(&h.finalize()[..8]);
        Ok(RecordKey { key, kid })
    }
}

/// Egy dolgozó TOTP-állapota (`totp/<staff_id>.json`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TotpRecord {
    pub format: String,
    pub v: u32,
    /// A titkosító kulcs azonosítója.
    pub kid: String,
    /// nonce(12) ‖ AES-256-GCM-SIV(titok), AAD: tartomány ‖ staff_id ‖ generáció.
    pub secret_enc_b64: String,
    /// Megerősítve (az első helyes kóddal). Megerősítés előtt a kapu nem nyílik.
    pub confirmed: bool,
    /// A legutóbb elfogadott időlépés (visszajátszás ellen).
    pub last_step: u64,
    pub fails: u32,
    pub locked_until: u64,
    /// Véletlen generáció-azonosító: a „Reset 2FA” után új, így a régi munkamenet-jegyek érvénytelenek.
    pub generation: String,
    pub created_unix: u64,
}

fn record_aad(staff_id: &str, generation: &str) -> Vec<u8> {
    let mut aad = AAD_DOMAIN.to_vec();
    aad.extend_from_slice(&(staff_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(staff_id.as_bytes());
    aad.extend_from_slice(generation.as_bytes());
    aad
}

impl TotpRecord {
    /// Új, még meg nem erősített rekord egy friss titokkal. Vissza: a rekord és a titok.
    pub fn new(key: &RecordKey, staff_id: &str, now: u64) -> Result<(TotpRecord, Zeroizing<Vec<u8>>)> {
        let secret = generate_secret();
        let generation = crate::proto::random_hex_id();
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let cipher = Aes256GcmSiv::new_from_slice(key.key.as_ref()).map_err(|_| anyhow!("bad key"))?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload { msg: &secret, aad: &record_aad(staff_id, &generation) },
            )
            .map_err(|_| anyhow!("Encryption failed"))?;
        let mut blob = nonce.to_vec();
        blob.extend_from_slice(&ct);
        Ok((
            TotpRecord {
                format: RECORD_FORMAT.into(),
                v: RECORD_VERSION,
                kid: key.kid.clone(),
                secret_enc_b64: B64.encode(blob),
                confirmed: false,
                last_step: 0,
                fails: 0,
                locked_until: 0,
                generation,
                created_unix: now,
            },
            secret,
        ))
    }

    /// Szigorú beolvasás (méret, formátum, mezők alakja).
    pub fn parse(bytes: &[u8]) -> Result<TotpRecord> {
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(anyhow!("The two-factor record is too large"));
        }
        let r: TotpRecord = serde_json::from_slice(bytes).map_err(|_| anyhow!("The two-factor record is damaged"))?;
        if r.format != RECORD_FORMAT
            || r.v != RECORD_VERSION
            || !crate::proto::is_hex_id(&r.generation)
            || r.kid.len() != 16
            || !r.kid.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(anyhow!("The two-factor record is damaged"));
        }
        Ok(r)
    }

    /// A titok visszafejtése. Más szerverkulcs (`kid`), módosított rekord vagy más dolgozó: hiba.
    pub fn secret(&self, key: &RecordKey, staff_id: &str) -> Result<Zeroizing<Vec<u8>>> {
        if self.kid != key.kid {
            return Err(anyhow!(
                "The two-factor secret was encrypted with a different server key (the TLS key changed?); \
                 the administrator must reset two-factor login for this employee"
            ));
        }
        let blob = B64
            .decode(&self.secret_enc_b64)
            .map_err(|_| anyhow!("The two-factor record is damaged"))?;
        if blob.len() <= NONCE_LEN {
            return Err(anyhow!("The two-factor record is damaged"));
        }
        let (nonce, ct) = blob.split_at(NONCE_LEN);
        let cipher = Aes256GcmSiv::new_from_slice(key.key.as_ref()).map_err(|_| anyhow!("bad key"))?;
        let pt = cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &record_aad(staff_id, &self.generation) })
            .map_err(|_| anyhow!("The two-factor record is damaged or belongs to another employee"))?;
        if pt.len() != SECRET_LEN {
            return Err(anyhow!("The two-factor record is damaged"));
        }
        Ok(Zeroizing::new(pt))
    }

    pub fn locked(&self, now: u64) -> bool {
        self.locked_until > now
    }

    /// Hibás próba könyvelése: `MAX_FAILS` után `LOCK_SECS` zárolás, a számláló nullázódik.
    pub fn record_failure(&mut self, now: u64) {
        self.fails += 1;
        if self.fails >= MAX_FAILS {
            self.fails = 0;
            self.locked_until = now + LOCK_SECS;
        }
    }

    /// Sikeres próba: az időlépés rögzítése, a számláló nullázása.
    pub fn record_success(&mut self, step: u64) {
        self.last_step = step;
        self.fails = 0;
        self.locked_until = 0;
        self.confirmed = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET: &[u8] = b"12345678901234567890";

    /// RFC 6238, B. függelék (SHA-1): 8 számjegy, és 6 számjegyre ugyanaz az érték utolsó 6 jegye.
    #[test]
    fn rfc6238_test_vectors_sha1() {
        let cases = [
            (59u64, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ];
        for (t, want8) in cases {
            assert_eq!(totp_at(Alg::Sha1, RFC_SECRET, t, 8), want8, "T={t}");
            assert_eq!(totp_at(Alg::Sha1, RFC_SECRET, t, 6), &want8[2..], "T={t} (6 digits)");
        }
    }

    /// RFC 6238 SHA-256 vektor (32 bájtos titokkal), hogy az általános függvény is helyes.
    #[test]
    fn rfc6238_test_vector_sha256() {
        let secret = b"12345678901234567890123456789012";
        assert_eq!(totp_at(Alg::Sha256, secret, 59, 8), "46119246");
        assert_eq!(totp_at(Alg::Sha256, secret, 1111111109, 8), "68084774");
    }

    #[test]
    fn window_replay_and_normalisation() {
        let s = RFC_SECRET;
        let now = 1_800_000_015u64;
        let st = step_of(now);
        let code = |step: u64| hotp(Alg::Sha1, s, step, DIGITS);
        // −1, 0, +1 lépés elfogadva; ±2 elutasítva.
        assert_eq!(verify_code(s, &code(st - 1), now, 0), Some(st - 1));
        assert_eq!(verify_code(s, &code(st), now, 0), Some(st));
        assert_eq!(verify_code(s, &code(st + 1), now, 0), Some(st + 1));
        assert_eq!(verify_code(s, &code(st - 2), now, 0), None);
        assert_eq!(verify_code(s, &code(st + 2), now, 0), None);
        // Visszajátszás: a már elfogadott (vagy régebbi) lépés nem fogadható el újra.
        assert_eq!(verify_code(s, &code(st), now, st), None);
        assert_eq!(verify_code(s, &code(st - 1), now, st - 1), None);
        assert_eq!(verify_code(s, &code(st + 1), now, st), Some(st + 1));
        // Formátum: szóköz és kötőjel megengedett, más nem.
        let c = code(st);
        assert_eq!(verify_code(s, &format!("{} {}", &c[..3], &c[3..]), now, 0), Some(st));
        assert_eq!(verify_code(s, &format!("{}-{}", &c[..3], &c[3..]), now, 0), Some(st));
        for bad in ["", "12345", "1234567", "abcdef", "12345a", "１２３４５６"] {
            assert_eq!(verify_code(s, bad, now, 0), None, "{bad:?}");
        }
        // Más titok.
        assert_eq!(verify_code(b"another secret 12345", &c, now, 0), None);
        // A felhasznált jó kód nem hibás próba, a rossz igen.
        assert_eq!(check_code(s, &code(st), now, st), CodeCheck::AlreadyUsed);
        assert_eq!(check_code(s, &code(st - 1), now, st), CodeCheck::AlreadyUsed);
        assert_eq!(check_code(s, &code(st + 2), now, st), CodeCheck::Wrong);
        assert_eq!(check_code(s, "abc", now, st), CodeCheck::Wrong);
    }

    /// Óraeltérés: a telefon órája egy lépéssel siet vagy késik. A visszajátszás-védelem nem
    /// utasíthatja el a következő jó kódot attól, hogy az előzőt a +1 (vagy −1) lépésből fogadtuk el.
    #[test]
    fn clock_skew_does_not_break_replay_protection() {
        let s = RFC_SECRET;
        let code = |step: u64| hotp(Alg::Sha1, s, step, DIGITS);
        let t0 = 1_800_000_000u64; // lépéshatár
        let st = step_of(t0);
        for skew in [-1i64, 1] {
            // A telefon a valós lépés + skew kódját mutatja.
            let phone = |t: u64| (step_of(t) as i64 + skew) as u64;
            let mut last = 0;
            for k in 0..5u64 {
                let t = t0 + k * STEP_SECS + 7;
                let got = verify_code(s, &code(phone(t)), t, last);
                assert_eq!(got, Some(phone(t)), "skew {skew}, login {k}");
                last = got.unwrap();
            }
            // Ugyanabban a lépésben másodszor ugyanaz a kód: felhasznált, nem hibás.
            let t = t0 + 4 * STEP_SECS + 20;
            assert_eq!(check_code(s, &code(phone(t)), t, last), CodeCheck::AlreadyUsed);
        }
        // +1-ből elfogadott kód után a telefon órája helyreáll: a következő lépéstől újra megy.
        let last = st + 1;
        assert_eq!(check_code(s, &code(st), t0 + 5, last), CodeCheck::AlreadyUsed);
        assert_eq!(verify_code(s, &code(st + 2), t0 + STEP_SECS + 5, last), Some(st + 2));
        assert_eq!(verify_code(s, &code(st + 2), t0 + 2 * STEP_SECS + 5, last), Some(st + 2));
    }

    #[test]
    fn base32_and_uri() {
        assert_eq!(base32(b"12345678901234567890"), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32_decode("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap(), RFC_SECRET);
        assert!(base32_decode("not*base32").is_none());
        let u = otpauth_uri("2BSecret", "Kiss Anna", RFC_SECRET);
        assert!(u.starts_with("otpauth://totp/2BSecret:Kiss%20Anna?secret=GEZDGNBV"));
        assert!(u.contains("&digits=6&period=30"));
    }

    #[test]
    fn record_roundtrip_kid_aad_and_lockout() {
        let key = RecordKey::derive(b"-----BEGIN PRIVATE KEY----- test material").unwrap();
        let other = RecordKey::derive(b"another server key").unwrap();
        assert_ne!(key.kid, other.kid);
        let sid = crate::proto::random_hex_id();
        let (rec, secret) = TotpRecord::new(&key, &sid, 1000).unwrap();
        let bytes = serde_json::to_vec(&rec).unwrap();
        let back = TotpRecord::parse(&bytes).unwrap();
        assert_eq!(back, rec);
        assert_eq!(*back.secret(&key, &sid).unwrap(), *secret);
        // Más szerverkulcs: érthető hiba; más dolgozó vagy generáció: hiba.
        assert!(format!("{:#}", back.secret(&other, &sid).unwrap_err()).contains("different server key"));
        assert!(back.secret(&key, &crate::proto::random_hex_id()).is_err());
        let mut g = back.clone();
        g.generation = crate::proto::random_hex_id();
        assert!(g.secret(&key, &sid).is_err());
        // Módosított rejtjelszöveg, szemét, ismeretlen mező.
        let mut t = back.clone();
        let mut blob = B64.decode(&t.secret_enc_b64).unwrap();
        *blob.last_mut().unwrap() ^= 1;
        t.secret_enc_b64 = B64.encode(blob);
        assert!(t.secret(&key, &sid).is_err());
        assert!(TotpRecord::parse(b"{}").is_err());
        let extra = String::from_utf8(bytes.clone()).unwrap().replacen('{', "{\"x\":1,", 1);
        assert!(TotpRecord::parse(extra.as_bytes()).is_err());
        assert!(TotpRecord::parse(&vec![b' '; MAX_RECORD_BYTES as usize + 1]).is_err());
        // Zárolás: 5 hiba után 15 perc, utána a számláló tiszta.
        let mut r = back;
        for _ in 0..MAX_FAILS - 1 {
            r.record_failure(2000);
            assert!(!r.locked(2000));
        }
        r.record_failure(2000);
        assert!(r.locked(2000) && r.locked(2000 + LOCK_SECS - 1) && !r.locked(2000 + LOCK_SECS));
        assert_eq!(r.fails, 0);
        r.record_success(77);
        assert_eq!((r.last_step, r.fails, r.locked_until, r.confirmed), (77, 0, 0, true));
    }
}
