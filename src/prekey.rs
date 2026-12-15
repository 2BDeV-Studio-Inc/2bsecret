//! 3. fázis: egyszer használatos prekey-ek (előre-titkosság).
//!
//! A címzett előre legenerál egy köteg hibrid (X25519 + ML-KEM-768) kulcspárt,
//! az identitása aláírásával (Ed25519 ÉS ML-DSA-65) ellátja a publikus felüket, és
//! a postaládájába teszi. A feladó egyet kikér, ellenőrzi az aláírást, és a fájl
//! kulcsát EZRE zárja le (v7 formátum). A címzett a sikeres visszafejtés után
//! biztonságosan törli a prekey titkos felét: ettől fogva a fájl senkinek, a
//! címzett későbbi, teljes kulcskompromittálása esetén sem, nem fejthető vissza.
//!
//! A prekey titkos felei egy fájlonként külön, titkosított tárban vannak
//! (`prekeys/<id>.opk`). A tár kulcsa az identitás titkából (a jelszó + OS rétegek
//! mögül feloldott 160 bájtból) származik, ezért a tár csak a feloldott
//! identitással nyitható, külön jelszó nem kell.

use super::*;
use crate::proto::{is_hex_id, random_hex_id, PrekeyPublic};

/// Egy köteg mérete és az utántöltési küszöb.
pub const PREKEY_BATCH: usize = 100;
pub const PREKEY_LOW_WATER: usize = 20;
/// A feladó legfeljebb ilyen régi prekey-t fogad el (és kis jövőbeli eltérést).
pub const PREKEY_ACCEPT_MAX_AGE_SECS: u64 = 30 * 24 * 3600;
const PREKEY_FUTURE_SKEW_SECS: u64 = 24 * 3600;
/// A címzett ennyi ideig őrzi a használatlan prekey titkát: hosszabb, mint amit
/// a feladó elfogad PLUSZ a szerver fájl-megőrzése, így egy elfogadott prekey-re
/// érkező fájl nem veszhet el idő előtt.
const PREKEY_LOCAL_TTL_SECS: u64 = 45 * 24 * 3600;
const PREKEY_DIR: &str = "prekeys";
const OPK_MAGIC: &[u8; 8] = b"2BOPK01\0";
const OPK_HEADER_LEN: usize = 8 + 8 + NONCE_LEN;

/// Egy címzett és a tőle kikért (még nem ellenőrzött) prekey.
#[derive(Clone, Debug)]
pub struct PrekeyTarget {
    pub bundle: PublicBundle,
    pub prekey: PrekeyPublic,
}

fn prekey_dir(device_dir: &Path) -> PathBuf {
    device_dir.join(PREKEY_DIR)
}

fn prekey_path(device_dir: &Path, id: &str) -> PathBuf {
    prekey_dir(device_dir).join(format!("{id}.opk"))
}

/// A prekey aláírt üzenete: tartomány-elválasztó, a tulajdonos ujjlenyomata, az
/// azonosító, mindkét publikus kulcs és az időpont. A tulajdonos ujjlenyomata
/// miatt egy prekey nem adható át másik identitás nevében.
fn prekey_message(owner_fp: &str, id: &str, x: &[u8], ek: &[u8], created_unix: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(64 + x.len() + ek.len() + 128);
    m.extend_from_slice(b"2BSecret prekey v1\0");
    push_lp(&mut m, owner_fp.as_bytes());
    push_lp(&mut m, id.as_bytes());
    push_lp(&mut m, x);
    push_lp(&mut m, ek);
    m.extend_from_slice(&created_unix.to_be_bytes());
    m
}

/// A slot-levezetéshez kapcsolt extra: a címzett ujjlenyomata és a prekey azonosítója.
pub(super) fn slot_extra(recipient_fp: &str, id: &str) -> Vec<u8> {
    let mut e = Vec::new();
    push_lp(&mut e, recipient_fp.as_bytes());
    push_lp(&mut e, id.as_bytes());
    e
}

pub(super) fn store_key(identity_secret: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, identity_secret);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(b"2BSecret prekey store key v1", key.as_mut())
        .expect("HKDF expand failed");
    key
}

fn opk_aad(id: &str, created_unix: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(b"2BSecret prekey file v1\0");
    aad.extend_from_slice(id.as_bytes());
    aad.extend_from_slice(&created_unix.to_be_bytes());
    aad
}

// ───────────────────────── Generálás ─────────────────────────

/// `count` új prekey generálása és aláírása. A titkos felek a titkosított tárba
/// kerülnek, a publikus (aláírt) felek visszaadódnak a feltöltéshez. A mesterjelszó
/// kell (az aláíráshoz és a tár kulcsához).
///
/// Mesterjelszóval; üres vagy rossz jelszóval hibát ad. PIN-nel feloldott identitással: [`generate_prekeys_with`].
pub fn generate_prekeys(
    device_dir: &Path,
    password: &[u8],
    count: usize,
) -> Result<Vec<PrekeyPublic>> {
    generate_prekeys_with(device_dir, Credential::Password(password), count)
}

/// Mint a [`generate_prekeys`], de [`Credential`]-lel: mesterjelszó vagy feloldott identitás ([`UnlockedIdentity`]).
pub fn generate_prekeys_with(
    device_dir: &Path,
    cred: Credential<'_>,
    count: usize,
) -> Result<Vec<PrekeyPublic>> {
    if count == 0 || count > PREKEY_BATCH {
        return Err(anyhow!("Invalid number of prekeys"));
    }
    let (identity, secret) = ensure_signing_keys_inner(device_dir, cred)?;
    let own = load_own_keys(&identity, &secret)?;
    let signer = own.signer.as_ref().ok_or_else(|| anyhow!("Missing signing keys"))?;
    let owner_fp = own
        .bundle
        .as_ref()
        .ok_or_else(|| anyhow!("Missing public bundle"))?
        .fingerprint()?;
    let key = store_key(&secret);

    let dir = prekey_dir(device_dir);
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    sweep_local_prekeys(device_dir);

    let cipher = Aes256GcmSiv::new_from_slice(key.as_ref())
        .map_err(|e| anyhow!("prekey cipher init: {e:?}"))?;
    let now = unix_now();
    let mut out = Vec::with_capacity(count);
    let mut written: Vec<PathBuf> = Vec::new();
    let result = (|| -> Result<()> {
        for _ in 0..count {
            let id = random_hex_id();
            let mut x_bytes = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(x_bytes.as_mut());
            let x_secret = StaticSecret::from(*x_bytes);
            let x_pub = *PublicKey::from(&x_secret).as_bytes();
            let mut seed_bytes = Zeroizing::new([0u8; 64]);
            OsRng.fill_bytes(seed_bytes.as_mut());
            let seed = ml_kem::Seed::try_from(&seed_bytes[..])
                .map_err(|_| anyhow!("Invalid ML-KEM seed length"))?;
            let dk = DecapsulationKey768::from_seed(seed);
            let ek = dk.encapsulation_key().to_bytes();

            let msg = prekey_message(&owner_fp, &id, &x_pub, ek.as_slice(), now);
            let (ed_sig, dsa_sig) = signer.sign(&msg)?;

            let mut plain = Zeroizing::new(Vec::with_capacity(96));
            plain.extend_from_slice(x_bytes.as_ref());
            plain.extend_from_slice(seed_bytes.as_ref());
            let mut nonce = [0u8; NONCE_LEN];
            OsRng.fill_bytes(&mut nonce);
            let ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: plain.as_slice(),
                        aad: &opk_aad(&id, now),
                    },
                )
                .map_err(|e| anyhow!("prekey encrypt failed: {e:?}"))?;
            let mut file = Vec::with_capacity(OPK_HEADER_LEN + ct.len());
            file.extend_from_slice(OPK_MAGIC);
            file.extend_from_slice(&now.to_be_bytes());
            file.extend_from_slice(&nonce);
            file.extend_from_slice(&ct);
            let path = prekey_path(device_dir, &id);
            write_file_atomic_new(&path, &file)?;
            written.push(path);

            out.push(PrekeyPublic {
                id,
                x25519_b64: B64.encode(x_pub),
                ml_kem_b64: B64.encode(ek.as_slice()),
                created_unix: now,
                sig_ed25519_b64: B64.encode(&ed_sig),
                sig_ml_dsa_b64: B64.encode(&dsa_sig),
            });
        }
        Ok(())
    })();
    if let Err(e) = result {
        // Félig kész köteg nem marad: az eddig írt titkokat töröljük.
        for p in written {
            let _ = fs::remove_file(p);
        }
        return Err(e);
    }
    Ok(out)
}

// ───────────────────────── Helyi tár ─────────────────────────

fn read_opk_header(path: &Path) -> Option<u64> {
    let mut f = File::open(path).ok()?;
    let mut head = [0u8; 16];
    f.read_exact(&mut head).ok()?;
    if &head[..8] != OPK_MAGIC {
        return None;
    }
    Some(u64::from_be_bytes(head[8..16].try_into().ok()?))
}

fn opk_ids(device_dir: &Path) -> Vec<String> {
    let mut ids = Vec::new();
    if let Ok(rd) = fs::read_dir(prekey_dir(device_dir)) {
        for e in rd.flatten() {
            if let Some(name) = e.file_name().to_str() {
                if let Some(id) = name.strip_suffix(".opk") {
                    if is_hex_id(id) {
                        ids.push(id.to_string());
                    }
                }
            }
        }
    }
    ids
}

/// A még érvényes (nem lejárt) helyi prekey-ek száma. Jelszó nem kell.
pub fn local_prekey_count(device_dir: &Path) -> usize {
    let now = unix_now();
    opk_ids(device_dir)
        .iter()
        .filter(|id| {
            read_opk_header(&prekey_path(device_dir, id))
                .map(|c| now.saturating_sub(c) <= PREKEY_LOCAL_TTL_SECS)
                .unwrap_or(false)
        })
        .count()
}

/// A lejárt (és a sérült) prekey-fájlok biztonságos törlése. Visszaadja a törölt
/// fájlok számát.
pub fn sweep_local_prekeys(device_dir: &Path) -> usize {
    let now = unix_now();
    let mut n = 0;
    for id in opk_ids(device_dir) {
        let path = prekey_path(device_dir, &id);
        let expired = match read_opk_header(&path) {
            Some(c) => now.saturating_sub(c) > PREKEY_LOCAL_TTL_SECS,
            None => true,
        };
        if expired && secure_delete_file(&path).is_ok() {
            n += 1;
        }
    }
    n
}

/// Az összes helyi prekey titkának biztonságos törlése (pl. a szerveren lévők
/// törlésekor, vagy ha gyanítod a kompromittálódást).
pub fn discard_local_prekeys(device_dir: &Path) -> Result<usize> {
    let mut n = 0;
    for id in opk_ids(device_dir) {
        secure_delete_file(&prekey_path(device_dir, &id))?;
        n += 1;
    }
    Ok(n)
}

pub(super) struct PrekeySecret {
    pub(super) x_secret: StaticSecret,
    pub(super) x_pub: [u8; 32],
    pub(super) dk: DecapsulationKey768,
    pub(super) ek_hash: [u8; 32],
}

pub(super) fn load_prekey(device_dir: &Path, key: &[u8; 32], id: &str) -> Option<PrekeySecret> {
    if !is_hex_id(id) {
        return None;
    }
    let path = prekey_path(device_dir, id);
    if fs::metadata(&path).ok()?.len() > 1024 {
        return None;
    }
    let data = fs::read(&path).ok()?;
    if data.len() <= OPK_HEADER_LEN || &data[..8] != OPK_MAGIC {
        return None;
    }
    let created = u64::from_be_bytes(data[8..16].try_into().ok()?);
    if unix_now().saturating_sub(created) > PREKEY_LOCAL_TTL_SECS {
        return None;
    }
    let cipher = Aes256GcmSiv::new_from_slice(key).ok()?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&data[16..OPK_HEADER_LEN]),
                Payload {
                    msg: &data[OPK_HEADER_LEN..],
                    aad: &opk_aad(id, created),
                },
            )
            .ok()?,
    );
    if plain.len() != 96 {
        return None;
    }
    let mut xs = [0u8; 32];
    xs.copy_from_slice(&plain[..32]);
    let x_secret = StaticSecret::from(xs);
    xs.zeroize();
    let x_pub = *PublicKey::from(&x_secret).as_bytes();
    let seed = ml_kem::Seed::try_from(&plain[32..96]).ok()?;
    let dk = DecapsulationKey768::from_seed(seed);
    let ek_hash: [u8; 32] = Sha256::digest(dk.encapsulation_key().to_bytes().as_slice()).into();
    Some(PrekeySecret {
        x_secret,
        x_pub,
        dk,
        ek_hash,
    })
}

/// A v7 fájl slotjai közül megnyitja azt, amelyikhez még megvan a prekey titka.
/// Visszaadja a fájlkulcsot és a felhasznált prekey azonosítóját. A prekey-t NEM
/// törli: azt a hívó teszi meg, a teljes ellenőrzés után.
pub(crate) fn open_prekey_slots(
    device_dir: &Path,
    identity_secret: &[u8],
    own_fp: &str,
    slots: &[SlotV6],
) -> Result<Option<(Zeroizing<[u8; 32]>, String)>> {
    let key = store_key(identity_secret);
    for slot in slots {
        let Some(id) = &slot.prekey_id else { continue };
        let Some(pk) = load_prekey(device_dir, &key, id) else { continue };
        if let Some(file_key) = open_slot_generic(
            &pk.x_secret,
            &pk.x_pub,
            &pk.dk,
            &pk.ek_hash,
            &slot_extra(own_fp, id),
            &V7_SLOT_DOMAIN,
            slot,
        ) {
            return Ok(Some((file_key, id.clone())));
        }
    }
    Ok(None)
}

/// A felhasznált prekey titkának biztonságos törlése.
pub(crate) fn consume_prekey(device_dir: &Path, id: &str) -> Result<()> {
    if !is_hex_id(id) {
        return Err(anyhow!("Invalid prekey id"));
    }
    secure_delete_file(&prekey_path(device_dir, id))
}

// ───────────────────────── Feladó oldal ─────────────────────────

/// Egy kikért prekey ellenőrzése: szerkezet, frissesség, és a TULAJDONOS
/// identitásának (névjegy) hibrid aláírása. Hamis, módosított, más identitás
/// nevében kiadott vagy elavult prekey-t nem fogadunk el.
pub fn verify_prekey(owner: &PublicBundle, p: &PrekeyPublic, now: u64) -> Result<()> {
    p.check_shape()?;
    if p.created_unix > now.saturating_add(PREKEY_FUTURE_SKEW_SECS) {
        return Err(anyhow!("The prekey is dated in the future"));
    }
    if now.saturating_sub(p.created_unix) > PREKEY_ACCEPT_MAX_AGE_SECS {
        return Err(anyhow!("The prekey is too old"));
    }
    let x = B64.decode(&p.x25519_b64).map_err(|_| anyhow!("Malformed prekey"))?;
    let ek = B64.decode(&p.ml_kem_b64).map_err(|_| anyhow!("Malformed prekey"))?;
    let ek_array = ml_kem::Key::<EncapsulationKey768>::try_from(ek.as_slice())
        .map_err(|_| anyhow!("Malformed prekey"))?;
    EncapsulationKey768::new(&ek_array).map_err(|_| anyhow!("Invalid ML-KEM prekey"))?;
    let keys = owner.decode()?;
    let msg = prekey_message(&owner.fingerprint()?, &p.id, &x, &ek, p.created_unix);
    let ed_sig = B64.decode(&p.sig_ed25519_b64).map_err(|_| anyhow!("Malformed prekey"))?;
    let dsa_sig = B64.decode(&p.sig_ml_dsa_b64).map_err(|_| anyhow!("Malformed prekey"))?;
    verify_hybrid(&keys.ed25519, &keys.ml_dsa, &msg, &ed_sig, &dsa_sig)
        .map_err(|_| anyhow!("The prekey signature is invalid"))?;
    Ok(())
}

/// A prekey-re szóló v7 slot lezárása (a `recipient_fp` a címzett ujjlenyomata).
pub(crate) fn seal_prekey_slot(
    recipient_fp: &str,
    p: &PrekeyPublic,
    file_key: &[u8; 32],
) -> Result<SlotV6> {
    let x: [u8; 32] = B64
        .decode(&p.x25519_b64)
        .map_err(|_| anyhow!("Malformed prekey"))?
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("Malformed prekey"))?;
    let ek = B64.decode(&p.ml_kem_b64).map_err(|_| anyhow!("Malformed prekey"))?;
    seal_slot_generic(
        &x,
        &ek,
        &slot_extra(recipient_fp, &p.id),
        &V7_SLOT_DOMAIN,
        Some(p.id.clone()),
        file_key,
    )
}

// ───────────────────────── 3. fázis tesztjei ─────────────────────────

#[cfg(test)]
mod phase3_tests {
    use super::*;
    use crate::phase0_tests::{keystore_available, KEYSTORE_LOCK};

    const PW: &[u8] = b"correct horse battery staple 42";

    fn user(root: &Path, name: &str) -> PathBuf {
        let d = root.join(name);
        generate_device_identity(&d, PW).unwrap();
        d
    }

    fn targets_for(dev: &Path, n: usize) -> Vec<PrekeyTarget> {
        let bundle = own_public_bundle(dev).unwrap();
        generate_prekeys(dev, PW, n)
            .unwrap()
            .into_iter()
            .map(|prekey| PrekeyTarget {
                bundle: bundle.clone(),
                prekey,
            })
            .collect()
    }

    /// Egy fájl a `dir/name` helyen, az üzenet a `plain`.
    fn write_plain(dir: &Path, name: &str, plain: &[u8]) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let p = dir.join(name);
        fs::write(&p, plain).unwrap();
        p
    }

    /// A fájl lemásolása egy új, üres könyvtárba (a kimenet is oda kerül).
    fn copy_to_fresh_dir(src: &Path, root: &Path) -> PathBuf {
        let d = root.join(format!("d-{}", random_hex_id()));
        fs::create_dir_all(&d).unwrap();
        let dst = d.join("in.2brecip");
        fs::copy(src, &dst).unwrap();
        dst
    }

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i.wrapping_mul(131) ^ (i >> 5)) as u8).collect()
    }

    #[test]
    fn prekey_signature_rules() {
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let bob = user(root.path(), "bob");
        let carol = user(root.path(), "carol");
        let bob_b = own_public_bundle(&bob).unwrap();
        let carol_b = own_public_bundle(&carol).unwrap();
        let list = generate_prekeys(&bob, PW, 3).unwrap();
        assert_eq!(local_prekey_count(&bob), 3);
        let now = unix_now();
        for p in &list {
            p.check_shape().unwrap();
            verify_prekey(&bob_b, p, now).unwrap();
            // más identitás nevében nem fogadható el
            assert!(verify_prekey(&carol_b, p, now).is_err());
        }
        let p = &list[0];
        // minden mező módosítása érvénytelenné teszi
        let mut t = p.clone();
        t.created_unix += 1;
        assert!(verify_prekey(&bob_b, &t, now).is_err());
        let mut t = p.clone();
        t.id = list[1].id.clone();
        assert!(verify_prekey(&bob_b, &t, now).is_err());
        let mut t = p.clone();
        t.x25519_b64 = list[1].x25519_b64.clone();
        assert!(verify_prekey(&bob_b, &t, now).is_err());
        let mut t = p.clone();
        t.ml_kem_b64 = list[1].ml_kem_b64.clone();
        assert!(verify_prekey(&bob_b, &t, now).is_err());
        let mut t = p.clone();
        t.sig_ed25519_b64 = list[1].sig_ed25519_b64.clone();
        assert!(verify_prekey(&bob_b, &t, now).is_err());
        let mut t = p.clone();
        t.sig_ml_dsa_b64 = list[1].sig_ml_dsa_b64.clone();
        assert!(verify_prekey(&bob_b, &t, now).is_err());
        // elavult és jövőbeli
        assert!(verify_prekey(&bob_b, p, now + PREKEY_ACCEPT_MAX_AGE_SECS + 10).is_err());
        assert!(verify_prekey(&bob_b, p, now.saturating_sub(3 * 24 * 3600)).is_err());
        // az azonosítók egyediek
        let ids: std::collections::HashSet<_> = list.iter().map(|p| p.id.clone()).collect();
        assert_eq!(ids.len(), 3);
        // a titkos felek a lemezen nem olvashatók ki egyszerűen: nincs bennük a publikus kulcs
        // és a fájl nem üres
        for p in &list {
            let raw = fs::read(prekey_path(&bob, &p.id)).unwrap();
            assert_eq!(&raw[..8], OPK_MAGIC);
            let x = B64.decode(&p.x25519_b64).unwrap();
            assert!(!raw.windows(32).any(|w| w == x.as_slice()));
        }
        assert_eq!(discard_local_prekeys(&bob).unwrap(), 3);
        assert_eq!(local_prekey_count(&bob), 0);
        // hibás darabszám
        assert!(generate_prekeys(&bob, PW, 0).is_err());
        assert!(generate_prekeys(&bob, PW, PREKEY_BATCH + 1).is_err());
        // rossz jelszóval nem generálható
        assert!(generate_prekeys(&bob, b"wrong password wrong password 1", 1).is_err());
    }

    #[test]
    fn forward_secret_roundtrip_and_key_erasure() {
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let alice = user(root.path(), "alice");
        let bob = user(root.path(), "bob");
        let carol = user(root.path(), "carol");
        let alice_b = own_public_bundle(&alice).unwrap();
        add_contact(&bob, alice_b.clone(), "Alice").unwrap();
        add_contact(&carol, alice_b, "Alice").unwrap();

        let mut targets = targets_for(&bob, 2);
        targets.extend(targets_for(&carol, 1));
        // egy címzettnek egyetlen slot kell: csak Bob első prekey-ét és Carolét használjuk
        let use_targets = vec![targets[0].clone(), targets[2].clone()];
        let plain = payload(3 * 1024 * 1024 + 5);
        let src = write_plain(&root.path().join("src"), "terv.bin", &plain);
        let stage = root.path().join("stage");
        fs::create_dir_all(&stage).unwrap();
        let enc = encrypt_forward_secret(&src, &alice, PW, &use_targets, "Alice", true, Some(&stage))
            .unwrap();
        assert_eq!(peek_file_version(&enc).unwrap(), 7);
        assert_eq!(local_prekey_count(&bob), 2);
        assert_eq!(local_prekey_count(&carol), 1);

        // a feladó a saját fájlját nem tudja visszafejteni (nincs saját slot)
        let for_alice = copy_to_fresh_dir(&enc, root.path());
        assert!(decrypt_v6(&for_alice, &alice, PW, SenderPolicy::AcceptUnknown).is_err());

        // Bob visszafejti, a felhasznált prekey törlődik, a másik megmarad
        let for_bob = copy_to_fresh_dir(&enc, root.path());
        let out = decrypt_v6(&for_bob, &bob, PW, SenderPolicy::ContactsOnly).unwrap();
        assert!(out.forward_secret && out.key_erased);
        assert_eq!(fs::read(&out.path).unwrap(), plain);
        assert_eq!(out.sender.contact_label.as_deref(), Some("Alice"));
        assert_eq!(local_prekey_count(&bob), 1);
        assert!(!prekey_path(&bob, &targets[0].prekey.id).exists());
        assert!(prekey_path(&bob, &targets[1].prekey.id).exists());

        // ugyanaz a fájl másodszor már nem nyitható meg (visszajátszás) — még akkor
        // sem, ha a támadó Bob teljes, jelenlegi állapotát és jelszavát ismeri
        let replay = copy_to_fresh_dir(&enc, root.path());
        assert!(decrypt_v6(&replay, &bob, PW, SenderPolicy::ContactsOnly).is_err());
        assert!(!replay.with_file_name("terv.bin").exists());

        // Carol, a másik címzett, a saját kulcsával még megnyithatja
        let for_carol = copy_to_fresh_dir(&enc, root.path());
        let out = decrypt_v6(&for_carol, &carol, PW, SenderPolicy::ContactsOnly).unwrap();
        assert_eq!(fs::read(&out.path).unwrap(), plain);
        assert_eq!(local_prekey_count(&carol), 0);
        let again = copy_to_fresh_dir(&enc, root.path());
        assert!(decrypt_v6(&again, &carol, PW, SenderPolicy::ContactsOnly).is_err());

        // a statikus (v6) fájl Bob tartós kulcsával nyitható — a v7 nem
        let v6 = encrypt_for_contacts_to(
            &src,
            &alice,
            PW,
            &load_contacts_or_bob(&alice, &bob),
            false,
            "Alice",
            false,
            true,
            Some(&stage),
        )
        .unwrap();
        assert_eq!(peek_file_version(&v6).unwrap(), 6);
        let d = copy_to_fresh_dir(&v6, root.path());
        assert!(decrypt_v6(&d, &bob, PW, SenderPolicy::ContactsOnly).is_ok());
    }

    fn load_contacts_or_bob(alice: &Path, bob: &Path) -> Vec<Contact> {
        let (c, _) = add_contact(alice, own_public_bundle(bob).unwrap(), "Bob").unwrap();
        vec![c]
    }

    /// Hibás vagy módosított fájl nem fogyasztja el a prekey-t; a hibátlan példány
    /// utána még megnyitható, és csak ekkor törlődik a kulcs.
    #[test]
    fn failures_never_consume_the_prekey() {
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let alice = user(root.path(), "alice");
        let bob = user(root.path(), "bob");
        let targets = targets_for(&bob, 1);
        let plain = payload(1024 * 1024 + 99);
        let src = write_plain(&root.path().join("src"), "x.bin", &plain);
        let stage = root.path().join("stage");
        fs::create_dir_all(&stage).unwrap();
        let enc = encrypt_forward_secret(&src, &alice, PW, &targets, "Alice", true, Some(&stage))
            .unwrap();
        let raw = fs::read(&enc).unwrap();
        assert_eq!(local_prekey_count(&bob), 1);

        let mut variants: Vec<(&str, Vec<u8>)> = Vec::new();
        // a slot titkosított tartalma
        let mut v = raw.clone();
        let pos = v
            .windows(10)
            .position(|w| w == b"\"ct_b64\":\"")
            .expect("slot ciphertext field")
            + 10;
        v[pos] = if v[pos] == b'A' { b'B' } else { b'A' };
        variants.push(("slot", v));
        // a prekey-azonosító átírása (másik, létező formátumú azonosítóra)
        let mut v = raw.clone();
        let pos = v
            .windows(13)
            .position(|w| w == b"\"prekey_id\":\"")
            .expect("prekey id field")
            + 13;
        v[pos] = if v[pos] == b'0' { b'1' } else { b'0' };
        variants.push(("prekey_id", v));
        // törzs, aláírás-záradék, csonkolás
        let mut v = raw.clone();
        let mid = v.len() / 2;
        v[mid] ^= 0x01;
        variants.push(("body", v));
        let mut v = raw.clone();
        let n = v.len();
        v[n - 20] ^= 0x01;
        variants.push(("signature", v));
        let mut v = raw.clone();
        v.truncate(raw.len() - 5000);
        variants.push(("truncated", v));
        let mut v = raw.clone();
        v[8] = 6; // v7-ből v6-nak álcázva
        variants.push(("version", v));

        for (name, bytes) in variants {
            let d = root.path().join(format!("t-{name}"));
            fs::create_dir_all(&d).unwrap();
            let f = d.join("in.2brecip");
            fs::write(&f, &bytes).unwrap();
            assert!(
                decrypt_v6(&f, &bob, PW, SenderPolicy::AcceptUnknown).is_err(),
                "variant {name} must fail"
            );
            assert_eq!(local_prekey_count(&bob), 1, "variant {name} consumed the prekey");
        }

        // rossz jelszó
        let f = copy_to_fresh_dir(&enc, root.path());
        assert!(decrypt_v6(&f, &bob, b"wrong password wrong password 1", SenderPolicy::AcceptUnknown).is_err());
        assert_eq!(local_prekey_count(&bob), 1);

        // ismeretlen feladó a ContactsOnly szabály mellett: nincs kimenet, nincs fogyasztás
        let f = copy_to_fresh_dir(&enc, root.path());
        let err = decrypt_v6(&f, &bob, PW, SenderPolicy::ContactsOnly).unwrap_err();
        assert!(err.downcast_ref::<UnknownSenderError>().is_some());
        assert_eq!(local_prekey_count(&bob), 1);
        assert_eq!(fs::read_dir(f.parent().unwrap()).unwrap().count(), 1);

        // a hibátlan fájl most is működik, és csak most fogy el a kulcs
        let f = copy_to_fresh_dir(&enc, root.path());
        let out = decrypt_v6(&f, &bob, PW, SenderPolicy::AcceptUnknown).unwrap();
        assert_eq!(fs::read(&out.path).unwrap(), plain);
        assert!(out.key_erased);
        assert_eq!(local_prekey_count(&bob), 0);
    }

    #[test]
    fn sender_refuses_bad_prekeys() {
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let alice = user(root.path(), "alice");
        let bob = user(root.path(), "bob");
        let mallory = user(root.path(), "mallory");
        let bob_b = own_public_bundle(&bob).unwrap();
        let src = write_plain(&root.path().join("src"), "x.bin", b"secret");
        let stage = root.path().join("stage");
        fs::create_dir_all(&stage).unwrap();
        let enc = |t: &[PrekeyTarget]| {
            encrypt_forward_secret(&src, &alice, PW, t, "Alice", true, Some(&stage))
        };
        // Mallory (a szerver) a saját prekey-ét Bob nevében adja ki
        let forged = targets_for(&mallory, 1).remove(0).prekey;
        assert!(enc(&[PrekeyTarget { bundle: bob_b.clone(), prekey: forged }]).is_err());
        // módosított prekey
        let mut t = targets_for(&bob, 1).remove(0);
        t.prekey.created_unix += 5;
        assert!(enc(&[t]).is_err());
        // jó prekey működik
        assert!(enc(&targets_for(&bob, 1)).is_ok());
        // üres címzettlista
        assert!(enc(&[]).is_err());
        // kétszer ugyanaz a prekey ugyanabban a fájlban nem engedett
        let t = targets_for(&bob, 1);
        assert!(enc(&[t[0].clone(), t[0].clone()]).is_err());
    }

    #[test]
    fn local_prekeys_expire() {
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let bob = user(root.path(), "bob");
        let t = targets_for(&bob, 2);
        assert_eq!(local_prekey_count(&bob), 2);
        assert_eq!(sweep_local_prekeys(&bob), 0);
        // az egyik fájl létrehozási idejét a TTL elé írjuk: a fejléc időpontja az AAD
        // része, így a módosított fájl nem is nyitható meg, és a söprés törli
        let path = prekey_path(&bob, &t[0].prekey.id);
        let mut raw = fs::read(&path).unwrap();
        let old = unix_now() - PREKEY_LOCAL_TTL_SECS - 100;
        raw[8..16].copy_from_slice(&old.to_be_bytes());
        fs::write(&path, raw).unwrap();
        assert_eq!(sweep_local_prekeys(&bob), 1);
        assert_eq!(local_prekey_count(&bob), 1);
    }
}

// 3e-0: rögzített v5/v6/v7 tesztvektorok (csak teszt; a prekey-tár belső függvényeit használja).
#[cfg(test)]
#[path = "format_vectors_tests.rs"]
pub(super) mod format_vectors_tests;
