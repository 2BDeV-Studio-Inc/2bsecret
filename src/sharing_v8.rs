//! 3e: a v8 fájlformátum (bináris fejléc, legfeljebb 256 címzett-bejegyzés).
//!
//! Bájtszintű leírás: `docs/PHASE3E-V8-PLAN.md` 2. szakasz. Röviden:
//! `MAGIC ‖ 0x08 ‖ H (u32) ‖ fejléc (H bájt) ‖ chunk-rekordok (mint a v6) ‖ 2BSIGv8\0 ‖ Ed25519 ‖ ML-DSA-65`.
//! A fejléc: `2BHDRv8\0 ‖ suite ‖ flags ‖ chunk_size ‖ n ‖ key_commit ‖ meta_nonce ‖ M ‖ meta_sealed ‖
//! n × 1197 bájtos bejegyzés`, és `H = 64 + M + 1197·n` pontosan.
//!
//! A v5/v6/v7 kódja érintetlen: ez a modul csak a tiszta segédfüggvényeiket hívja (Padmé, nonce, chunk-AAD,
//! slot-só/-kulcs, hibrid aláírás-ellenőrzés), minden v8 tartomány és a törzs feldolgozása saját.
//! A küldő 64 címzettig a v6/v7-et írja (döntés c); az olvasó 1–256 bejegyzésig mindig elfogad.

use super::prekey::{load_prekey, slot_extra, store_key};
use super::*;
use crate::proto::hex_encode;

pub(crate) const VERSION_V8: u8 = 8;
/// Egy v8 fájl legfeljebb ennyi címzett-bejegyzést tartalmazhat (eszközök, nem dolgozók).
pub const MAX_RECIPIENTS_V8: usize = 256;

const V8_HEADER_MAGIC: &[u8; 8] = b"2BHDRv8\0";
const V8_TRAILER_MAGIC: &[u8; 8] = b"2BSIGv8\0";
/// 0x01 = AES-256-GCM-SIV, X25519 + ML-KEM-768, HKDF-SHA256, Ed25519 + ML-DSA-65.
const V8_SUITE: u8 = 0x01;
const V8_FIXED_LEN: usize = 64;
const ML_KEM_768_CT_LEN: usize = 1088;
/// kind(1) ‖ prekey_id(16) ‖ eph(32) ‖ kem_ct(1088) ‖ nonce(12) ‖ wrapped(48)
pub(crate) const V8_ENTRY_LEN: usize = 1 + 16 + 32 + ML_KEM_768_CT_LEN + NONCE_LEN + 32 + AEAD_TAG_LEN;
/// A lezárt metaadat: 512 többszöröse nyíltan + 16 bájtos címke, legalább 1, legfeljebb 127 blokk.
const V8_MIN_META: usize = META_PAD_BLOCK + AEAD_TAG_LEN;
const V8_MAX_META: usize = 127 * META_PAD_BLOCK + AEAD_TAG_LEN;
/// A fejléc felső korlátja: 64 + 65 040 + 256 · 1197 = 371 536 bájt. A tényleges `H`-nak a képlettel
/// bájtra egyeznie kell; ennél nagyobb hosszmezőnél semmit nem foglalunk le.
pub(crate) const V8_MAX_HEADER_BYTES: usize = V8_FIXED_LEN + V8_MAX_META + MAX_RECIPIENTS_V8 * V8_ENTRY_LEN;

const KIND_STATIC: u8 = 0x01;
const KIND_PREKEY: u8 = 0x02;

const V8_STATIC_DOMAIN: SlotDomain<'static> = SlotDomain {
    info: b"2BSecret v8 static slot key",
    aad_prefix: b"2BSecret v8 static slot\0",
};
const V8_PREKEY_DOMAIN: SlotDomain<'static> = SlotDomain {
    info: b"2BSecret v8 prekey slot key",
    aad_prefix: b"2BSecret v8 prekey slot\0",
};

// Eltolások a bejegyzésen belül.
const E_KIND: usize = 0;
const E_ID: usize = 1;
const E_EPH: usize = 17;
const E_KEM: usize = 49;
const E_NONCE: usize = E_KEM + ML_KEM_768_CT_LEN;
const E_WRAPPED: usize = E_NONCE + NONCE_LEN;

const _: () = assert!(V8_ENTRY_LEN == 1197);
const _: () = assert!(E_WRAPPED + 48 == V8_ENTRY_LEN);
const _: () = assert!(V8_MIN_META == 528 && V8_MAX_META == 65_040);
const _: () = assert!(V8_MAX_HEADER_BYTES == 371_536);

// ───────────────────────── Metaadat ─────────────────────────

/// Csoport-hivatkozás a lezárt metaadatban: csak tájékoztatás a címzett felületén, jogosultságot nem ad.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GroupRefV8 {
    pub id: String,
    pub name: String,
    pub groups_version: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MetaV8 {
    original_name: String,
    file_len: u64,
    padded_len: u64,
    chunk_count: u64,
    created_unix: u64,
    sender_name: String,
    sender: PublicBundle,
    group: Option<GroupRefV8>,
    directory_version: u64,
    /// Egyenlő a fejléc `n`-jével; a visszafejtő ellenőrzi.
    recipients: u16,
    pad: String,
}

struct V8Keys {
    content: Zeroizing<[u8; 32]>,
    meta: Zeroizing<[u8; 32]>,
    commit: [u8; 32],
}

fn v8_derive_keys(file_key: &[u8; 32]) -> V8Keys {
    let hk = Hkdf::<Sha256>::new(None, file_key);
    let mut content = Zeroizing::new([0u8; 32]);
    let mut meta = Zeroizing::new([0u8; 32]);
    let mut commit = [0u8; 32];
    hk.expand(b"2BSecret v8 content key", content.as_mut())
        .expect("HKDF expand failed");
    hk.expand(b"2BSecret v8 metadata key", meta.as_mut())
        .expect("HKDF expand failed");
    hk.expand(b"2BSecret v8 key commitment", &mut commit)
        .expect("HKDF expand failed");
    V8Keys {
        content,
        meta,
        commit,
    }
}

fn v8_meta_aad(commit: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(b"2BSecret v8 meta\0");
    aad.extend_from_slice(commit);
    aad
}

pub(crate) fn v8_signed_message(header_digest: &[u8; 32], chain_hash: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(96);
    msg.extend_from_slice(b"2BSecret v8 file signature\0");
    msg.extend_from_slice(header_digest);
    msg.extend_from_slice(chain_hash);
    msg
}

/// A bejegyzés AAD-ja: tartomány ‖ kind ‖ eph ‖ kem_ct. A `kind` így nem cserélhető át észrevétlenül.
fn v8_entry_aad(domain: &SlotDomain<'_>, kind: u8, eph: &[u8], kem_ct: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(domain.aad_prefix.len() + 1 + eph.len() + kem_ct.len());
    aad.extend_from_slice(domain.aad_prefix);
    aad.push(kind);
    aad.extend_from_slice(eph);
    aad.extend_from_slice(kem_ct);
    aad
}

fn domain_for(kind: u8) -> &'static SlotDomain<'static> {
    if kind == KIND_PREKEY {
        &V8_PREKEY_DOMAIN
    } else {
        &V8_STATIC_DOMAIN
    }
}

// ───────────────────────── Bejegyzések ─────────────────────────

/// Egy bejegyzés lezárása (hibrid X25519 + ML-KEM-768) a megadott címzett-kulcsra.
fn seal_entry(
    kind: u8,
    prekey_id: [u8; 16],
    recipient_x: &[u8; 32],
    recipient_ek: &[u8],
    extra: &[u8],
    file_key: &[u8; 32],
) -> Result<[u8; V8_ENTRY_LEN]> {
    let domain = domain_for(kind);
    let eph_secret = EphemeralSecret::random_from_rng(OsRng);
    let eph_public = PublicKey::from(&eph_secret);
    let x_shared = eph_secret.diffie_hellman(&PublicKey::from(*recipient_x));
    if !x_shared.was_contributory() {
        return Err(anyhow!("A recipient key is invalid (low-order X25519 point)"));
    }
    let ek_array = ml_kem::Key::<EncapsulationKey768>::try_from(recipient_ek)
        .map_err(|_| anyhow!("Invalid ML-KEM public key length"))?;
    let ek = EncapsulationKey768::new(&ek_array).map_err(|_| anyhow!("Invalid ML-KEM public key"))?;
    let (kem_ct, kem_shared) = ek.encapsulate();
    if kem_ct.len() != ML_KEM_768_CT_LEN {
        return Err(anyhow!("Unexpected ML-KEM ciphertext length"));
    }
    let ek_hash = Sha256::digest(recipient_ek);
    let salt = slot_salt(eph_public.as_bytes(), kem_ct.as_slice(), recipient_x, &ek_hash, extra);
    let key = slot_key(x_shared.as_bytes(), kem_shared.as_slice(), &salt, domain.info);
    let cipher = Aes256GcmSiv::new_from_slice(key.as_ref()).map_err(|e| anyhow!("slot cipher init: {e:?}"))?;
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let aad = v8_entry_aad(domain, kind, eph_public.as_bytes(), kem_ct.as_slice());
    let wrapped = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: file_key.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|e| anyhow!("slot encrypt failed: {e:?}"))?;
    if wrapped.len() != 32 + AEAD_TAG_LEN {
        return Err(anyhow!("Unexpected wrapped key length"));
    }
    let mut e = [0u8; V8_ENTRY_LEN];
    e[E_KIND] = kind;
    e[E_ID..E_EPH].copy_from_slice(&prekey_id);
    e[E_EPH..E_KEM].copy_from_slice(eph_public.as_bytes());
    e[E_KEM..E_NONCE].copy_from_slice(kem_ct.as_slice());
    e[E_NONCE..E_WRAPPED].copy_from_slice(&nonce);
    e[E_WRAPPED..].copy_from_slice(&wrapped);
    Ok(e)
}

/// Egy bejegyzés megnyitása. `None`, ha nem nekünk szól (vagy sérült).
fn open_entry(
    entry: &[u8],
    x_secret: &StaticSecret,
    x_pub: &[u8; 32],
    dk: &DecapsulationKey768,
    ek_hash: &[u8; 32],
    extra: &[u8],
) -> Option<Zeroizing<[u8; 32]>> {
    if entry.len() != V8_ENTRY_LEN {
        return None;
    }
    let kind = entry[E_KIND];
    let domain = domain_for(kind);
    let eph: [u8; 32] = entry[E_EPH..E_KEM].try_into().ok()?;
    let kem_ct = &entry[E_KEM..E_NONCE];
    let x_shared = x_secret.diffie_hellman(&PublicKey::from(eph));
    if !x_shared.was_contributory() {
        return None;
    }
    let ct_array = ml_kem::Ciphertext::<MlKem768>::try_from(kem_ct).ok()?;
    let kem_shared = dk.decapsulate(&ct_array);
    let salt = slot_salt(&eph, kem_ct, x_pub, ek_hash, extra);
    let key = slot_key(x_shared.as_bytes(), kem_shared.as_slice(), &salt, domain.info);
    let cipher = Aes256GcmSiv::new_from_slice(key.as_ref()).ok()?;
    let aad = v8_entry_aad(domain, kind, &eph, kem_ct);
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&entry[E_NONCE..E_WRAPPED]),
                Payload {
                    msg: &entry[E_WRAPPED..],
                    aad: &aad,
                },
            )
            .ok()?,
    );
    if pt.len() != 32 {
        return None;
    }
    let mut file_key = Zeroizing::new([0u8; 32]);
    file_key.copy_from_slice(&pt);
    Some(file_key)
}

fn prekey_id_bytes(id: &str) -> Result<[u8; 16]> {
    if !is_hex_id(id) {
        return Err(anyhow!("Malformed prekey id"));
    }
    let raw = crate::proto::hex_decode(id).ok_or_else(|| anyhow!("Malformed prekey id"))?;
    let out: [u8; 16] = raw.as_slice().try_into().map_err(|_| anyhow!("Malformed prekey id"))?;
    if out == [0u8; 16] {
        return Err(anyhow!("Malformed prekey id"));
    }
    Ok(out)
}

// ───────────────────────── Fejléc ─────────────────────────

/// Egy ellenőrzött v8 fejléc. A bejegyzések a puffer szeletei (másolás nélkül).
pub(crate) struct HeaderV8 {
    bytes: Vec<u8>,
    n: usize,
    meta_len: usize,
    digest: [u8; 32],
}

impl HeaderV8 {
    fn key_commit(&self) -> &[u8] {
        &self.bytes[16..48]
    }
    fn meta_nonce(&self) -> &[u8] {
        &self.bytes[48..60]
    }
    fn meta_sealed(&self) -> &[u8] {
        &self.bytes[V8_FIXED_LEN..V8_FIXED_LEN + self.meta_len]
    }
    fn entry(&self, i: usize) -> &[u8] {
        let start = V8_FIXED_LEN + self.meta_len + i * V8_ENTRY_LEN;
        &self.bytes[start..start + V8_ENTRY_LEN]
    }
    fn entries(&self) -> impl Iterator<Item = &[u8]> {
        (0..self.n).map(move |i| self.entry(i))
    }
    /// Előre-titkos-e a fájl: csak akkor, ha MINDEN bejegyzés előkulcsos (döntés a).
    fn all_prekey(&self) -> bool {
        self.entries().all(|e| e[E_KIND] == KIND_PREKEY)
    }
}

/// A fejléc első 64 bájtjának ellenőrzése; visszaadja `(n, M)`-et.
fn check_fixed(fixed: &[u8; V8_FIXED_LEN]) -> Result<(usize, usize)> {
    if &fixed[0..8] != V8_HEADER_MAGIC {
        return Err(anyhow!("Corrupt v8 header"));
    }
    if fixed[8] != V8_SUITE {
        return Err(anyhow!("Unsupported v8 cipher suite"));
    }
    if fixed[9] != 0 {
        return Err(anyhow!("Unsupported v8 header flags"));
    }
    if u32::from_be_bytes(fixed[10..14].try_into().unwrap()) as usize != CHUNK_SIZE {
        return Err(anyhow!("Unsupported v8 chunk size"));
    }
    let n = u16::from_be_bytes(fixed[14..16].try_into().unwrap()) as usize;
    if n == 0 || n > MAX_RECIPIENTS_V8 {
        return Err(anyhow!("Invalid number of recipient entries ({n}; allowed 1–{MAX_RECIPIENTS_V8})"));
    }
    let m = u32::from_be_bytes(fixed[60..64].try_into().unwrap()) as usize;
    if !(V8_MIN_META..=V8_MAX_META).contains(&m) || !(m - AEAD_TAG_LEN).is_multiple_of(META_PAD_BLOCK) {
        return Err(anyhow!("Invalid v8 metadata size"));
    }
    Ok((n, m))
}

/// A fejléc beolvasása a fájl elejéről (MAGIC-kal együtt). Előbb csak a hosszmezőt és a fejléc első
/// 64 bájtját olvassa; a teljes fejlécnek csak azután foglal helyet, hogy a hossz a képlettel bájtra
/// egyezik (legfeljebb [`V8_MAX_HEADER_BYTES`]).
pub(crate) fn read_v8_header<R: Read>(r: &mut R) -> Result<HeaderV8> {
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic)
        .map_err(|_| anyhow!("Not a supported .2brecip file"))?;
    if &magic != MAGIC {
        return Err(anyhow!("Not a supported .2brecip file"));
    }
    let mut version = [0u8; 1];
    r.read_exact(&mut version)
        .map_err(|_| anyhow!("Not a supported .2brecip file"))?;
    if version[0] != VERSION_V8 {
        return Err(anyhow!("This is not a v8 file"));
    }
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).map_err(|_| anyhow!("Corrupt v8 header"))?;
    let h = u32::from_be_bytes(len_buf) as usize;
    if !(V8_FIXED_LEN + V8_MIN_META + V8_ENTRY_LEN..=V8_MAX_HEADER_BYTES).contains(&h) {
        return Err(anyhow!("Invalid v8 header size ({h} bytes; at most {V8_MAX_HEADER_BYTES})"));
    }
    let mut fixed = [0u8; V8_FIXED_LEN];
    r.read_exact(&mut fixed).map_err(|_| anyhow!("Corrupt v8 header"))?;
    let (n, m) = check_fixed(&fixed)?;
    let expected = V8_FIXED_LEN + m + n * V8_ENTRY_LEN;
    if h != expected {
        return Err(anyhow!("Invalid v8 header size ({h} bytes; the header fields require {expected})"));
    }
    let mut bytes = Vec::with_capacity(h);
    bytes.extend_from_slice(&fixed);
    bytes.resize(h, 0);
    r.read_exact(&mut bytes[V8_FIXED_LEN..])
        .map_err(|_| anyhow!("File truncated inside the v8 header"))?;
    let header = HeaderV8 {
        digest: Sha256::digest(&bytes).into(),
        bytes,
        n,
        meta_len: m,
    };
    check_entries(&header)?;
    Ok(header)
}

/// A bejegyzések kanonikussága: ismert `kind`, `prekey_id` szabály, nincs ismétlődő `eph` és előkulcs-azonosító.
fn check_entries(h: &HeaderV8) -> Result<()> {
    let mut ephs = std::collections::HashSet::with_capacity(h.n);
    let mut ids = std::collections::HashSet::new();
    for e in h.entries() {
        let id = &e[E_ID..E_EPH];
        match e[E_KIND] {
            KIND_STATIC => {
                if id.iter().any(|b| *b != 0) {
                    return Err(anyhow!("Corrupt v8 recipient entry (static entry with a prekey id)"));
                }
            }
            KIND_PREKEY => {
                if id.iter().all(|b| *b == 0) {
                    return Err(anyhow!("Corrupt v8 recipient entry (prekey entry without an id)"));
                }
                if !ids.insert(id) {
                    return Err(anyhow!("Duplicate recipient entry in the v8 header (same prekey id)"));
                }
            }
            other => return Err(anyhow!("Unknown v8 recipient entry type 0x{other:02x}")),
        }
        if !ephs.insert(&e[E_EPH..E_KEM]) {
            return Err(anyhow!("Duplicate recipient entry in the v8 header (same ephemeral key)"));
        }
    }
    Ok(())
}

/// Csak a fuzz-célpontoknak: tetszőleges bájtsor v8 fájl elejeként. Soha nem pánikolhat, és legfeljebb
/// a képlet szerinti (≤ 371 536 bájtos) fejlécnek foglal helyet.
#[doc(hidden)]
pub fn fuzz_parse_v8_header(data: &[u8]) -> bool {
    let mut r = data;
    match read_v8_header(&mut r) {
        Ok(h) => {
            debug_assert!(h.bytes.len() <= V8_MAX_HEADER_BYTES && h.bytes.capacity() == h.bytes.len());
            true
        }
        Err(_) => false,
    }
}

// ───────────────────────── Törzs (a v6 rekordjaival bájtra azonos) ─────────────────────────

struct BodyV8 {
    chain_hash: [u8; 32],
    ed_sig: Vec<u8>,
    dsa_sig: Vec<u8>,
}

/// A chunk-rekordok és a `2BSIGv8\0` záradék szigorú feldolgozása (a `process_v6_body` saját példánya).
fn process_v8_body<R: Read, F: FnMut(u64, &[u8]) -> Result<()>>(
    r: &mut R,
    header_digest: &[u8; 32],
    padded_len: u64,
    chunk_count: u64,
    content_cipher: &Aes256GcmSiv,
    mut sink: F,
) -> Result<BodyV8> {
    let mut chain = Sha256::new();
    let mut ciphertext = Vec::with_capacity(CHUNK_SIZE + AEAD_TAG_LEN);
    for index in 0..chunk_count {
        let offset = index * CHUNK_SIZE as u64;
        let expected_plain = (padded_len - offset).min(CHUNK_SIZE as u64) as usize;
        let mut lens = [0u8; 8];
        r.read_exact(&mut lens)
            .map_err(|_| anyhow!("File truncated: chunk {index} is missing"))?;
        let plain_len = u32::from_be_bytes(lens[..4].try_into().unwrap()) as usize;
        let cipher_len = u32::from_be_bytes(lens[4..].try_into().unwrap()) as usize;
        if plain_len != expected_plain || cipher_len != expected_plain + AEAD_TAG_LEN {
            return Err(anyhow!("Unexpected chunk size at index {index}"));
        }
        let mut nonce_bytes = [0u8; NONCE_LEN];
        r.read_exact(&mut nonce_bytes)
            .map_err(|_| anyhow!("File truncated in chunk {index}"))?;
        if nonce_bytes != nonce_from_index(index) {
            return Err(anyhow!("Chunk sequence tampered or reordered at index {index}"));
        }
        ciphertext.clear();
        ciphertext.resize(cipher_len, 0);
        r.read_exact(&mut ciphertext)
            .map_err(|_| anyhow!("File truncated in chunk {index}"))?;
        chain.update(lens);
        chain.update(nonce_bytes);
        chain.update(&ciphertext);
        let last = index + 1 == chunk_count;
        let mut plaintext = Zeroizing::new(
            content_cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: ciphertext.as_slice(),
                        aad: &chunk_aad(header_digest, index, last),
                    },
                )
                .map_err(|_| anyhow!("Chunk {index} failed authentication (tampered or corrupt)"))?,
        );
        if plaintext.len() != expected_plain {
            return Err(anyhow!("Chunk length mismatch at index {index}"));
        }
        sink(offset, plaintext.as_slice())?;
        plaintext.zeroize();
        crate::progress::tick(index + 1, chunk_count)?;
    }
    ciphertext.zeroize();
    let mut trailer_magic = [0u8; 8];
    r.read_exact(&mut trailer_magic)
        .map_err(|_| anyhow!("File truncated: the signature trailer is missing"))?;
    if &trailer_magic != V8_TRAILER_MAGIC {
        return Err(anyhow!("Corrupt signature trailer"));
    }
    let mut ed_sig = vec![0u8; ED25519_SIG_LEN];
    r.read_exact(&mut ed_sig)
        .map_err(|_| anyhow!("File truncated in the signature trailer"))?;
    let mut dsa_sig = vec![0u8; ML_DSA_65_SIG_LEN];
    r.read_exact(&mut dsa_sig)
        .map_err(|_| anyhow!("File truncated in the signature trailer"))?;
    let mut extra = [0u8; 1];
    if r.read(&mut extra)? != 0 {
        return Err(anyhow!("Unexpected data after the signature trailer"));
    }
    Ok(BodyV8 {
        chain_hash: chain.finalize().into(),
        ed_sig,
        dsa_sig,
    })
}

// ───────────────────────── Titkosítás ─────────────────────────

/// Egy v8 küldés címzettjei. A tartós kulcsú (`0x01`) és az előkulcsos (`0x02`) címzettek egy fájlban
/// keveredhetnek (döntés a); a fájl csak akkor előre-titkos, ha minden bejegyzés előkulcsos.
pub struct V8Recipients<'a> {
    pub contacts: &'a [Contact],
    /// A küldő saját (tartós) bejegyzése.
    pub include_self: bool,
    pub prekeys: &'a [PrekeyTarget],
    /// Tájékoztató csoport-hivatkozás (3e-2); `None` = nincs.
    pub group: Option<GroupRefV8>,
    /// A küldő által használt cégkönyvtár-változat (0 = nincs).
    pub directory_version: u64,
}

// Csak tesztekhez: a metaadat `recipients` mezőjének felülírása (érvénytelen fájl előállításához).
#[cfg(test)]
thread_local! {
    pub(crate) static TEST_META_RECIPIENTS_OVERRIDE: std::cell::Cell<Option<u16>> = const { std::cell::Cell::new(None) };
    // A metaadat módosítása a kitöltés (pad) előtt: egy rosszindulatú, de érvényesen aláíró feladó fájlja.
    static TEST_META_EDIT: std::cell::Cell<Option<fn(&mut MetaV8)>> = const { std::cell::Cell::new(None) };
    // A lezárt metaadat helyett ugyanolyan hosszú, nem JSON bájtsor.
    static TEST_META_GARBAGE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    // A kitöltő bájtok értéke (0 helyett).
    static TEST_PAD_BYTE: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

/// v8 fájl készítése a megadott címzetteknek, a címzettszámtól függetlenül (1–256). A szokásos
/// belépési pontok ([`encrypt_for_contacts_to_with`], [`encrypt_forward_secret_with`]) 64 címzettig a
/// v6/v7-et írják, és csak fölötte hívják ezt; közvetlenül (például tesztből) kis címzettszámra is hívható.
///
/// Hiba esetén nem marad kimeneti fájl. 256-nál több (különböző) címzettnél semmi nem titkosítódik, a
/// hiba a pontos számot adja.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_v8_with(
    input: &Path,
    device_dir: &Path,
    cred: Credential<'_>,
    recipients: &V8Recipients<'_>,
    sender_name: &str,
    delete_original: bool,
    verify_output: bool,
    out_dir: Option<&Path>,
) -> Result<PathBuf> {
    ensure_none_revoked(
        device_dir,
        recipients
            .contacts
            .iter()
            .map(|c| &c.bundle)
            .chain(recipients.prekeys.iter().map(|t| &t.bundle)),
    )?;
    if let Some(g) = &recipients.group {
        if !is_hex_id(&g.id) || g.name != clean_label(&g.name) || g.name.is_empty() {
            return Err(anyhow!("Invalid group reference"));
        }
    }
    let (identity, secret) = ensure_signing_keys_inner(device_dir, cred)?;
    let own = load_own_keys(&identity, &secret)?;
    let signer = own.signer.as_ref().ok_or_else(|| anyhow!("Missing signing keys"))?;
    let own_bundle = own.bundle.clone().ok_or_else(|| anyhow!("Missing public bundle"))?;
    let own_fp = own_bundle.fingerprint()?;

    // ── Címzettek: ismétlődés kiszűrve (tartós), illetve hibának számít (előkulcs) ──
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut statics: Vec<BundleKeys> = Vec::new();
    for c in recipients.contacts {
        let fp = c.bundle.fingerprint()?;
        if fp == own_fp {
            continue; // a saját kulcsot az include_self kezeli
        }
        if seen.insert(fp) {
            statics.push(c.bundle.decode()?);
        }
    }
    if recipients.include_self {
        seen.insert(own_fp.clone());
        statics.push(own_bundle.decode()?);
    }
    let now = unix_now();
    let mut prekey_ids = std::collections::HashSet::new();
    let mut prekeys: Vec<(String, &PrekeyTarget, [u8; 16])> = Vec::new();
    for t in recipients.prekeys {
        let fp = t.bundle.fingerprint()?;
        if fp == own_fp {
            return Err(anyhow!("A forward-secret entry cannot be addressed to your own identity"));
        }
        let id = prekey_id_bytes(&t.prekey.id)?;
        if !seen.insert(fp.clone()) || !prekey_ids.insert(id) {
            return Err(anyhow!("The same recipient or prekey was given twice"));
        }
        prekeys.push((fp, t, id));
    }
    let n = statics.len() + prekeys.len();
    if n == 0 {
        return Err(anyhow!("Select at least one recipient"));
    }
    if n > MAX_RECIPIENTS_V8 {
        return Err(anyhow!(
            "Too many recipients: {n} devices. One file can be addressed to at most {MAX_RECIPIENTS_V8}. \
             Nothing was encrypted or sent."
        ));
    }
    for (_, t, _) in &prekeys {
        verify_prekey(&t.bundle, &t.prekey, now).context("The prekey of a recipient is not acceptable")?;
    }

    // ── Fájlkulcs és bejegyzések (véletlen sorrendben) ──
    let mut file_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(file_key.as_mut());
    let keys = v8_derive_keys(&file_key);
    let mut entries: Vec<[u8; V8_ENTRY_LEN]> = Vec::with_capacity(n);
    for b in &statics {
        entries.push(seal_entry(KIND_STATIC, [0u8; 16], &b.x25519, &b.ml_kem, &[], &file_key)?);
    }
    for (fp, t, id) in &prekeys {
        let x: [u8; 32] = B64
            .decode(&t.prekey.x25519_b64)
            .map_err(|_| anyhow!("Malformed prekey"))?
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("Malformed prekey"))?;
        let ek = B64.decode(&t.prekey.ml_kem_b64).map_err(|_| anyhow!("Malformed prekey"))?;
        entries.push(seal_entry(KIND_PREKEY, *id, &x, &ek, &slot_extra(fp, &t.prekey.id), &file_key)?);
    }
    entries.shuffle(&mut OsRng);

    // ── Metaadat ──
    let original_name = input
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .to_string();
    let file_len = fs::metadata(input)?.len();
    if file_len > V6_MAX_FILE_LEN {
        return Err(anyhow!("The file is too large"));
    }
    let padded_len = padded_length(file_len);
    let chunk_count = chunks_for(padded_len);
    let name = {
        let given = clean_label(sender_name);
        if given.is_empty() {
            clean_label(&load_display_name(device_dir))
        } else {
            given
        }
    };
    #[allow(unused_mut)]
    let mut meta_recipients = n as u16;
    #[cfg(test)]
    if let Some(v) = TEST_META_RECIPIENTS_OVERRIDE.with(|c| c.get()) {
        meta_recipients = v;
    }
    let mut meta = MetaV8 {
        original_name: original_name.clone(),
        file_len,
        padded_len,
        chunk_count,
        created_unix: unix_now(),
        sender_name: name,
        sender: own_bundle.clone(),
        group: recipients.group.clone(),
        directory_version: recipients.directory_version,
        recipients: meta_recipients,
        pad: String::new(),
    };
    #[cfg(test)]
    if let Some(edit) = TEST_META_EDIT.with(|c| c.get()) {
        edit(&mut meta);
    }
    let base_len = serde_json::to_vec(&meta)?.len();
    meta.pad = "0".repeat((META_PAD_BLOCK - base_len % META_PAD_BLOCK) % META_PAD_BLOCK);
    #[allow(unused_mut)]
    let mut meta_json = Zeroizing::new(serde_json::to_vec(&meta)?);
    #[cfg(test)]
    if TEST_META_GARBAGE.with(|c| c.get()) {
        meta_json.fill(b'x');
    }
    let meta_cipher =
        Aes256GcmSiv::new_from_slice(keys.meta.as_ref()).map_err(|e| anyhow!("meta cipher init: {e:?}"))?;
    let mut meta_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut meta_nonce);
    let meta_sealed = meta_cipher
        .encrypt(
            Nonce::from_slice(&meta_nonce),
            Payload {
                msg: meta_json.as_slice(),
                aad: &v8_meta_aad(&keys.commit),
            },
        )
        .map_err(|e| anyhow!("meta encrypt failed: {e:?}"))?;
    if !(V8_MIN_META..=V8_MAX_META).contains(&meta_sealed.len()) {
        return Err(anyhow!("The file metadata would be too large"));
    }

    // ── Fejléc ──
    let h = V8_FIXED_LEN + meta_sealed.len() + n * V8_ENTRY_LEN;
    let mut header = Vec::with_capacity(h);
    header.extend_from_slice(V8_HEADER_MAGIC);
    header.push(V8_SUITE);
    header.push(0);
    header.extend_from_slice(&(CHUNK_SIZE as u32).to_be_bytes());
    header.extend_from_slice(&(n as u16).to_be_bytes());
    header.extend_from_slice(&keys.commit);
    header.extend_from_slice(&meta_nonce);
    header.extend_from_slice(&(meta_sealed.len() as u32).to_be_bytes());
    header.extend_from_slice(&meta_sealed);
    for e in &entries {
        header.extend_from_slice(e);
    }
    if header.len() != h || h > V8_MAX_HEADER_BYTES {
        return Err(anyhow!("Internal error: v8 header length"));
    }
    let header_digest: [u8; 32] = Sha256::digest(&header).into();
    let content_cipher =
        Aes256GcmSiv::new_from_slice(keys.content.as_ref()).map_err(|e| anyhow!("content cipher init: {e:?}"))?;

    // ── Kiírás: hibánál a guard törli a félkész fájlt ──
    let out_base = match out_dir {
        Some(d) => d.join("placeholder"),
        None => input.to_path_buf(),
    };
    let out_path = derive_safe_output_path(&out_base, "", &original_name, ".2brecip");
    let mut fout = private_new_file_options().open(&out_path)?;
    let mut guard = FileCleanupGuard {
        path: out_path.clone(),
        success: false,
    };
    let mut fin = File::open(input)?;
    fout.write_all(MAGIC)?;
    fout.write_all(&[VERSION_V8])?;
    fout.write_all(&(h as u32).to_be_bytes())?;
    fout.write_all(&header)?;

    let mut chain = Sha256::new();
    let mut plain_hasher = Sha256::new();
    let mut buffer = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    let mut real_remaining = file_len;
    for index in 0..chunk_count {
        let offset = index * CHUNK_SIZE as u64;
        let chunk_len = (padded_len - offset).min(CHUNK_SIZE as u64) as usize;
        let real = real_remaining.min(chunk_len as u64) as usize;
        fin.read_exact(&mut buffer[..real])
            .context("The source file changed while it was being encrypted")?;
        #[cfg(not(test))]
        let pad_byte = 0u8;
        #[cfg(test)]
        let pad_byte = TEST_PAD_BYTE.with(|c| c.get());
        buffer[real..chunk_len].fill(pad_byte);
        plain_hasher.update(&buffer[..real]);
        real_remaining -= real as u64;
        let nonce_bytes = nonce_from_index(index);
        let last = index + 1 == chunk_count;
        let ciphertext = content_cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &buffer[..chunk_len],
                    aad: &chunk_aad(&header_digest, index, last),
                },
            )
            .map_err(|e| anyhow!("encrypt failed: {e:?}"))?;
        let mut lens = [0u8; 8];
        lens[..4].copy_from_slice(&(chunk_len as u32).to_be_bytes());
        lens[4..].copy_from_slice(&(ciphertext.len() as u32).to_be_bytes());
        for part in [&lens[..], &nonce_bytes[..], &ciphertext[..]] {
            fout.write_all(part)?;
            chain.update(part);
        }
        crate::progress::tick(index + 1, chunk_count)?;
    }
    let mut probe = [0u8; 1];
    if fin.read(&mut probe)? != 0 {
        return Err(anyhow!("The source file changed while it was being encrypted"));
    }
    drop(fin);

    let chain_hash: [u8; 32] = chain.finalize().into();
    let (ed_sig, dsa_sig) = signer.sign(&v8_signed_message(&header_digest, &chain_hash))?;
    fout.write_all(V8_TRAILER_MAGIC)?;
    fout.write_all(&ed_sig)?;
    fout.write_all(&dsa_sig)?;
    fout.flush()?;
    fout.sync_all()?;
    drop(fout);
    sync_parent_dir(&out_path);

    if delete_original || verify_output {
        let digest = plain_hasher.finalize();
        verify_v8_output(&out_path, &header, &content_cipher, &own_bundle, &meta, digest.as_slice())
            .context("Verification of the encrypted file failed; the original file was NOT deleted")?;
    }
    guard.success = true;
    if delete_original {
        secure_delete_file(input)
            .with_context(|| "Encryption succeeded, but securely deleting the original file failed")?;
    }
    Ok(out_path)
}

fn verify_v8_output(
    path: &Path,
    expected_header: &[u8],
    content_cipher: &Aes256GcmSiv,
    sender: &PublicBundle,
    meta: &MetaV8,
    expected_sha256: &[u8],
) -> Result<()> {
    let mut f = File::open(path).context("Cannot reopen the encrypted file")?;
    let header = read_v8_header(&mut f)?;
    if header.bytes != expected_header {
        return Err(anyhow!("Encrypted file header differs from what was written"));
    }
    let mut hasher = Sha256::new();
    let body = process_v8_body(
        &mut f,
        &header.digest,
        meta.padded_len,
        meta.chunk_count,
        content_cipher,
        |offset, plaintext| hash_real_part(&mut hasher, offset, plaintext, meta.file_len),
    )?;
    if hasher.finalize().as_slice() != expected_sha256 {
        return Err(anyhow!("Encrypted file content does not match the original"));
    }
    let keys = sender.decode()?;
    verify_hybrid(
        &keys.ed25519,
        &keys.ml_dsa,
        &v8_signed_message(&header.digest, &body.chain_hash),
        &body.ed_sig,
        &body.dsa_sig,
    )
    .context("The written signature does not verify")?;
    Ok(())
}

// ───────────────────────── Visszafejtés ─────────────────────────

/// v8 fájl visszafejtése; a [`decrypt_v6_with`] hívja a verzióbájt alapján. A szabályok a v6/v7-éi:
/// a kimenet csak teljes hitelesítés (minden chunk + a feladó hibrid aláírása) után kerül a helyére,
/// hibánál az ideiglenes fájl törlődik; az előkulcs csak ezután fogy el.
pub(crate) fn decrypt_v8_with(
    input: &Path,
    device_dir: &Path,
    cred: Credential<'_>,
    policy: SenderPolicy,
) -> Result<V6Outcome> {
    let identity = load_identity(device_dir)?;
    let secret = unlock_with(&identity, cred)?;
    let own = load_own_keys(&identity, &secret)?;
    let own_fp = match own.bundle.as_ref() {
        Some(b) => Some(b.fingerprint()?),
        None => None,
    };

    let mut fin = File::open(input)?;
    let header = read_v8_header(&mut fin)?;

    // ── A saját bejegyzés keresése: tartósnál próbadekódolás, előkulcsosnál csak a meglévő azonosítók ──
    let store = store_key(&secret);
    let mut found: Option<(Zeroizing<[u8; 32]>, Option<String>)> = None;
    for e in header.entries() {
        match e[E_KIND] {
            KIND_STATIC => {
                if let Some(k) = open_entry(e, &own.x_secret, &own.x_pub, &own.ml_dk, &own.ml_ek_hash, &[]) {
                    found = Some((k, None));
                    break;
                }
            }
            _ => {
                let Some(fp) = own_fp.as_deref() else { continue };
                let id = hex_encode(&e[E_ID..E_EPH]);
                let Some(pk) = load_prekey(device_dir, &store, &id) else { continue };
                if let Some(k) = open_entry(e, &pk.x_secret, &pk.x_pub, &pk.dk, &pk.ek_hash, &slot_extra(fp, &id)) {
                    found = Some((k, Some(id)));
                    break;
                }
            }
        }
    }
    let (file_key, used_prekey) = found.ok_or_else(|| {
        anyhow!(
            "This file is not addressed to this identity, or its one-time key is gone \
             (already used or expired), or it is damaged"
        )
    })?;
    let keys = v8_derive_keys(&file_key);
    if header.key_commit() != keys.commit.as_slice() {
        return Err(anyhow!(
            "Key commitment mismatch: the file was not built consistently for all recipients"
        ));
    }

    // ── Lezárt metaadat ──
    let meta_cipher =
        Aes256GcmSiv::new_from_slice(keys.meta.as_ref()).map_err(|e| anyhow!("meta cipher init: {e:?}"))?;
    let meta_pt = Zeroizing::new(
        meta_cipher
            .decrypt(
                Nonce::from_slice(header.meta_nonce()),
                Payload {
                    msg: header.meta_sealed(),
                    aad: &v8_meta_aad(&keys.commit),
                },
            )
            .map_err(|_| anyhow!("Metadata authentication failed (tampered or corrupt)"))?,
    );
    let meta: MetaV8 = serde_json::from_slice(&meta_pt).map_err(|_| anyhow!("Corrupt metadata"))?;
    let group_ok = match &meta.group {
        None => true,
        Some(g) => is_hex_id(&g.id) && !g.name.is_empty() && g.name == clean_label(&g.name),
    };
    if meta.file_len > V6_MAX_FILE_LEN
        || meta.padded_len != padded_length(meta.file_len)
        || meta.chunk_count != chunks_for(meta.padded_len)
        || meta.sender_name != clean_label(&meta.sender_name)
        || meta.pad.len() >= META_PAD_BLOCK
        || meta.pad.bytes().any(|b| b != b'0')
        || !group_ok
    {
        return Err(anyhow!("Inconsistent metadata"));
    }
    if usize::from(meta.recipients) != header.n {
        return Err(anyhow!(
            "Inconsistent metadata: the file claims {} recipients but the header has {} entries",
            meta.recipients,
            header.n
        ));
    }
    let sender_keys = meta.sender.decode()?;
    let sender_fp = meta.sender.fingerprint()?;

    // ── Feladó-szabály (a hitelesítés előtt: ismeretlennél nem készül kimenet) ──
    let contacts = load_contacts(device_dir)?;
    let contact = find_contact(&contacts, &sender_fp);
    if contact.is_none() && policy == SenderPolicy::ContactsOnly {
        return Err(anyhow::Error::new(UnknownSenderError {
            fingerprint: sender_fp,
            claimed_name: meta.sender_name.clone(),
            bundle: meta.sender.clone(),
        }));
    }
    let sender = SenderInfo {
        fingerprint: sender_fp,
        claimed_name: meta.sender_name.clone(),
        bundle: meta.sender.clone(),
        contact_label: contact.map(|c| c.label.clone()),
        verified: contact.map(|c| c.verified).unwrap_or(false),
    };

    // ── Ideiglenes kimenet ──
    let content_cipher =
        Aes256GcmSiv::new_from_slice(keys.content.as_ref()).map_err(|e| anyhow!("content cipher init: {e:?}"))?;
    let raw_name = Path::new(&meta.original_name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("decrypted_file.bin");
    let safe_name = sanitize_filename(raw_name);
    let out_path = derive_safe_output_path(input, "decrypted_", &safe_name, "");
    let temp_path = temp_sibling_path(&out_path);
    let mut temp_file = private_new_file_options()
        .open(&temp_path)
        .with_context(|| format!("Cannot create {}", temp_path.display()))?;
    let mut guard = FileCleanupGuard {
        path: temp_path.clone(),
        success: false,
    };
    let file_len = meta.file_len;
    let body = process_v8_body(
        &mut fin,
        &header.digest,
        meta.padded_len,
        meta.chunk_count,
        &content_cipher,
        |offset, plaintext| {
            let (real, pad) = split_real(offset, plaintext, file_len);
            if pad.iter().any(|b| *b != 0) {
                return Err(anyhow!("Corrupt padding"));
            }
            temp_file.write_all(real)?;
            Ok(())
        },
    )?;
    verify_hybrid(
        &sender_keys.ed25519,
        &sender_keys.ml_dsa,
        &v8_signed_message(&header.digest, &body.chain_hash),
        &body.ed_sig,
        &body.dsa_sig,
    )
    .map_err(|_| anyhow!("The sender's signature is invalid — the file was modified or forged"))?;
    temp_file.flush()?;
    temp_file.sync_all()?;
    drop(temp_file);

    let final_path = if out_path.exists() {
        derive_safe_output_path(input, "decrypted_", &safe_name, "")
    } else {
        out_path
    };
    match fs::hard_link(&temp_path, &final_path) {
        Ok(()) => {
            let _ = fs::remove_file(&temp_path);
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(anyhow!("{} already exists", final_path.display()));
        }
        Err(_) => {
            fs::rename(&temp_path, &final_path)
                .with_context(|| format!("Cannot create {}", final_path.display()))?;
        }
    }
    sync_parent_dir(&final_path);
    guard.success = true;

    let key_erased = match &used_prekey {
        Some(id) => consume_prekey(device_dir, id).is_ok(),
        None => false,
    };
    Ok(V6Outcome {
        path: final_path,
        original_name: meta.original_name,
        file_len: meta.file_len,
        created_unix: meta.created_unix,
        sender,
        // A jelzés a kész fejlécből számolódik: csak akkor előre-titkos, ha MINDEN bejegyzés előkulcsos.
        forward_secret: header.all_prekey(),
        key_erased,
        group: meta.group,
        directory_version: meta.directory_version,
    })
}

/// A belépési pontok ezzel döntik el, kell-e v8: a különböző címzettek száma (a saját identitással,
/// ha kéri) több mint [`MAX_RECIPIENTS`].
pub(crate) fn needs_v8(device_dir: &Path, contacts: &[Contact], include_self: bool) -> bool {
    let own = own_identity_fingerprint(device_dir).ok();
    let mut set = std::collections::HashSet::new();
    for c in contacts {
        match c.bundle.fingerprint() {
            Ok(fp) if Some(&fp) != own.as_ref() => {
                set.insert(fp);
            }
            Ok(_) => {}
            // Hibás bundle: a v6 út adja a megszokott hibát.
            Err(_) => return false,
        }
    }
    set.len() + usize::from(include_self) > MAX_RECIPIENTS
}

#[cfg(test)]
#[path = "sharing_v8_tests.rs"]
mod tests;
