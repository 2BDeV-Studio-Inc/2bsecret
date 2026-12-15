//! 3e-0: rögzített v5/v6/v7 tesztvektorok (`tests/fixtures/formats/`).
//!
//! A fájlokat a 3e (v8) ELŐTT, a akkori kóddal állítottuk elő egyszer (`generate_format_vectors`,
//! valódi kulcstárral, `TWOBSECRET_WRITE_VECTORS=1`). A `frozen_format_vectors_still_decrypt` teszt
//! kulcstár nélkül, a meglévő PUBLIKUS visszafejtőkön át (`decrypt_on_this_device_with`,
//! `decrypt_v6_with`, `Credential::Unlocked`) bizonyítja, hogy a v5/v6/v7 olvasása változatlan.
//! Minden rögzített fájl SHA-256-ja itt, a forráskódban van: a vektorok csendben nem cserélhetők.
//!
//! A kulcsok NYILVÁNOS TESZTKULCSOK: csak ezekhez a vektorokhoz készültek, valódi adatra soha.

use super::*;
use crate::phase0_tests::{keystore_available, KEYSTORE_LOCK};
use crate::proto::{hex_decode, hex_encode};

const PW: &[u8] = b"correct horse battery staple 42";
pub(crate) const SENDER_NAME: &str = "TEST VECTOR SENDER S";
pub(crate) const SECRET_FILE: &str = "TEST-ONLY-SECRET.hex";
pub(crate) const PREKEYS_FILE: &str = "TEST-ONLY-PREKEYS.json";
const SECRET_BANNER: &str =
    "# 2BSecret NYILVANOS TESZTKULCS / PUBLIC TEST KEY: test vectors only (3e-0). NEVER use for real data.";
const IDENTITY_MARKER: &str = "TEST-VECTOR-ONLY: no wrapped key here; the raw test secret is in TEST-ONLY-SECRET.hex";

/// A rögzített fájlok (a README kivételével) és SHA-256-juk. Újragenerálás = ennek a listának a
/// cseréje, ami a diffben látszik. Ne frissítsd a v8 (3e) munka közben.
const PINNED: &[(&str, &str)] = &[
    // PINNED-BEGIN
    ("R/TEST-ONLY-PREKEYS.json", "950ec889b73988db9d2b34c987300224fd7582e42acbd1ed2ea0e71fbae9ec4a"), // gitleaks:allow (fájl SHA-256-ja, nem titok)
    ("R/TEST-ONLY-SECRET.hex", "bc918f5944f525574802ec21efd7182cc7863cbeb72d2decce4b048c0312e296"), // gitleaks:allow (fájl SHA-256-ja, nem titok)
    ("R/identity.json", "0a3e2bd720ba17f8b13f5a1faf104aff6e938f2b29e1fc83832eb45557a15b45"),
    ("S/TEST-ONLY-SECRET.hex", "6a128c0a0d6e55bb249ad86a0536e43b3a93bcaffe624ee7757e37bfa8c77be6"), // gitleaks:allow (fájl SHA-256-ja, nem titok)
    ("S/identity.json", "1c911f702543ace6bc3fa6ec1ea8b5f976a8054f08f828b3680e71df1de564aa"),
    ("manifest.json", "a2719ad7b3f42b04a4c578f64b534f0620daaa40a34641df5985c2872058b146"),
    ("v5-1.2brecip", "80225a9b682ec09b850508e46e265331124a5d4fb2c240085bd649374c8f4304"),
    ("v6-1.2brecip", "6737ef097669e24d30df3ee8db4e6939630b9f0e7216fb9980b4f870e545c691"),
    ("v6-2chunks.2brecip", "dffc48058589630a81393bf218773440159f86486bb4acc07399e1caaf8a4e4c"),
    ("v6-64.2brecip", "90b8cb70bcbec20c1170de26d3f3101fe0cbe830bd33635d17c299a6eb99d324"),
    ("v6-self.2brecip", "e7aa224971d9d202f3b10cb39bcabe93f991a336ef014e5dc427d3992f51b245"),
    ("v7-1.2brecip", "c9ba81f3d15f082edd583279014a4574abed0f823832b5c825af6083ecaa87cd"),
    ("v7-64.2brecip", "87cb4fc867aafdf6efced8a8c517b8072b52e8f6112338d2bf5013ef507a123b"),
    // PINNED-END
];

pub(crate) fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join("formats")
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    warning: String,
    vectors: Vec<Vector>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    file: String,
    version: u8,
    original_name: String,
    plaintext_len: u64,
    plaintext_sha256: String,
    /// v6/v7: a feladó identitás-ujjlenyomata; v5: nincs (aláíratlan formátum).
    sender_fp: Option<String>,
    /// v6/v7: a slotok száma; v5: 1.
    slots: usize,
    /// Mely tesztidentitások ("R", "S") nyithatják meg.
    openers: Vec<String>,
    forward_secret: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TestPrekey {
    pub(crate) id: String,
    /// X25519 titok (32) ‖ ML-KEM-768 mag (64), hex. NYILVÁNOS TESZTKULCS.
    pub(crate) secret_hex: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TestPrekeys {
    pub(crate) warning: String,
    pub(crate) prekeys: Vec<TestPrekey>,
}

pub(crate) fn vector_payload(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(131) ^ (i >> 5)) as u8 ^ seed)
        .collect()
}

pub(crate) fn sha_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

/// Minden fájl a vektormappában (a README kivételével), `/`-es relatív úttal.
pub(crate) fn fixture_files(dir: &Path) -> Vec<String> {
    fn walk(base: &Path, d: &Path, out: &mut Vec<String>) {
        for e in fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                let rel = p.strip_prefix(base).unwrap();
                let rel = rel.iter().map(|c| c.to_string_lossy().into_owned()).collect::<Vec<_>>().join("/");
                if rel != "README.md" {
                    out.push(rel);
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

pub(crate) fn read_test_secret(dir: &Path, who: &str) -> Zeroizing<Vec<u8>> {
    let text = fs::read_to_string(dir.join(who).join(SECRET_FILE)).unwrap();
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some(SECRET_BANNER), "the test key file must carry the banner");
    let hex: String = lines.filter(|l| !l.starts_with('#')).collect::<Vec<_>>().join("");
    Zeroizing::new(hex_decode(hex.trim()).expect("test secret hex"))
}

/// Egy friss eszközmappa a tesztidentitással (csak a publikus rész + a nyers titok a hívónál).
pub(crate) fn device_from_fixture(dir: &Path, who: &str, root: &Path) -> (PathBuf, UnlockedIdentity) {
    let dev = root.join(format!("dev-{who}"));
    fs::create_dir_all(&dev).unwrap();
    fs::copy(dir.join(who).join("identity.json"), device_identity_path(&dev)).unwrap();
    let identity = load_identity(&dev).unwrap();
    assert_eq!(identity.protected_private_key_b64, IDENTITY_MARKER);
    let secret = read_test_secret(dir, who);
    let unlocked = UnlockedIdentity::new(&identity, secret).unwrap();
    (dev, unlocked)
}

/// Egy rögzített előkulcs titkának elhelyezése az eszköz tárában, MOSTANI időbélyeggel (a helyi
/// tár 45 napos élettartama a fogadó oldal szabálya, nem a fájlformátumé).
pub(crate) fn install_test_prekey(dev: &Path, identity_secret: &[u8], id: &str, raw: &[u8]) {
    assert_eq!(raw.len(), 96);
    let key = store_key(identity_secret);
    let now = unix_now();
    let cipher = Aes256GcmSiv::new_from_slice(key.as_ref()).unwrap();
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: raw, aad: &opk_aad(id, now) })
        .unwrap();
    let mut file = Vec::with_capacity(OPK_HEADER_LEN + ct.len());
    file.extend_from_slice(OPK_MAGIC);
    file.extend_from_slice(&now.to_be_bytes());
    file.extend_from_slice(&nonce);
    file.extend_from_slice(&ct);
    fs::create_dir_all(prekey_dir(dev)).unwrap();
    fs::write(prekey_path(dev, id), file).unwrap();
}

pub(crate) fn copy_input(dir: &Path, file: &str, root: &Path) -> PathBuf {
    let d = root.join(format!("in-{}", random_hex_id()));
    fs::create_dir_all(&d).unwrap();
    let dst = d.join(file);
    fs::copy(dir.join(file), &dst).unwrap();
    dst
}

#[test]
fn frozen_format_vectors_still_decrypt() {
    let dir = vectors_dir();
    assert!(!PINNED.is_empty(), "the format vectors have not been generated yet");

    // 1. Pontosan a rögzített fájlok, bájtra.
    let files = fixture_files(&dir);
    let pinned: Vec<String> = PINNED.iter().map(|(f, _)| f.to_string()).collect();
    assert_eq!(files, pinned, "unexpected or missing file in tests/fixtures/formats");
    for (f, hash) in PINNED {
        assert_eq!(&sha_hex(&fs::read(dir.join(f)).unwrap()), hash, "{f} changed");
    }

    let manifest: Manifest = serde_json::from_slice(&fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    let prekeys: TestPrekeys = serde_json::from_slice(&fs::read(dir.join("R").join(PREKEYS_FILE)).unwrap()).unwrap();
    let versions: std::collections::BTreeSet<u8> = manifest.vectors.iter().map(|v| v.version).collect();
    assert_eq!(versions.into_iter().collect::<Vec<_>>(), vec![5, 6, 7]);

    // 2. Minden vektor minden jogosult identitással, a publikus visszafejtőkön át.
    for v in &manifest.vectors {
        for who in &v.openers {
            let root = tempfile::tempdir().unwrap();
            let (dev, unlocked) = device_from_fixture(&dir, who, root.path());
            let input = copy_input(&dir, &v.file, root.path());
            assert_eq!(peek_file_version(&input).unwrap(), v.version, "{}", v.file);
            let out_path = match v.version {
                5 => decrypt_on_this_device_with(&input, &dev, Credential::Unlocked(&unlocked)).unwrap(),
                6 | 7 => {
                    let header = read_v6_header(&mut File::open(&input).unwrap()).unwrap().1;
                    assert_eq!(header.slots.len(), v.slots, "{}", v.file);
                    if v.version == 7 {
                        for p in &prekeys.prekeys {
                            install_test_prekey(&dev, &read_test_secret(&dir, who), &p.id, &hex_decode(&p.secret_hex).unwrap());
                        }
                    }
                    let out = decrypt_v6_with(&input, &dev, Credential::Unlocked(&unlocked), SenderPolicy::AcceptUnknown)
                        .unwrap_or_else(|e| panic!("{} as {who}: {e:#}", v.file));
                    assert_eq!(Some(&out.sender.fingerprint), v.sender_fp.as_ref(), "{}", v.file);
                    assert_eq!(out.sender.claimed_name, SENDER_NAME);
                    assert_eq!(out.original_name, v.original_name);
                    assert_eq!(out.forward_secret, v.forward_secret);
                    assert_eq!(out.key_erased, v.forward_secret, "the used one-time key is erased");
                    if v.version == 7 {
                        // A prekey elfogyott: másodszor már nem nyílik.
                        let again = copy_input(&dir, &v.file, root.path());
                        assert!(decrypt_v6_with(&again, &dev, Credential::Unlocked(&unlocked), SenderPolicy::AcceptUnknown).is_err());
                    }
                    out.path
                }
                other => panic!("unexpected version {other}"),
            };
            let plain = fs::read(&out_path).unwrap();
            assert_eq!(plain.len() as u64, v.plaintext_len, "{}", v.file);
            assert_eq!(sha_hex(&plain), v.plaintext_sha256, "{}", v.file);
        }
    }

    // 3. A változatlan szabályok: a nem címzett nem nyitja meg, és az alapértelmezett út
    //    (csak ismert névjegy) ismeretlen feladónál kimenet nélkül megáll.
    let root = tempfile::tempdir().unwrap();
    let (dev_s, s) = device_from_fixture(&dir, "S", root.path());
    let input = copy_input(&dir, "v6-1.2brecip", root.path());
    let e = decrypt_v6_with(&input, &dev_s, Credential::Unlocked(&s), SenderPolicy::AcceptUnknown).unwrap_err();
    assert!(format!("{e:#}").contains("not addressed to this identity"), "{e:#}");
    let (dev_r, r) = device_from_fixture(&dir, "R", root.path());
    let input = copy_input(&dir, "v6-1.2brecip", root.path());
    let e = decrypt_on_this_device_with(&input, &dev_r, Credential::Unlocked(&r)).unwrap_err();
    assert!(e.downcast_ref::<UnknownSenderError>().is_some(), "{e:#}");
    assert_eq!(fs::read_dir(input.parent().unwrap()).unwrap().count(), 1, "no output for an unknown sender");
}

// ───────────────────────── Előállítás (egyszer, kézzel) ─────────────────────────

pub(crate) fn make_test_prekey(signer: &HybridSigner, owner_fp: &str, now: u64) -> (PrekeyPublic, Vec<u8>) {
    let id = random_hex_id();
    let mut x_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut x_bytes);
    let x_pub = *PublicKey::from(&StaticSecret::from(x_bytes)).as_bytes();
    let mut seed_bytes = [0u8; 64];
    OsRng.fill_bytes(&mut seed_bytes);
    let dk = DecapsulationKey768::from_seed(ml_kem::Seed::try_from(&seed_bytes[..]).unwrap());
    let ek = dk.encapsulation_key().to_bytes();
    let (ed_sig, dsa_sig) = signer.sign(&prekey_message(owner_fp, &id, &x_pub, ek.as_slice(), now)).unwrap();
    let mut raw = x_bytes.to_vec();
    raw.extend_from_slice(&seed_bytes);
    let p = PrekeyPublic {
        id,
        x25519_b64: B64.encode(x_pub),
        ml_kem_b64: B64.encode(ek.as_slice()),
        created_unix: now,
        sig_ed25519_b64: B64.encode(&ed_sig),
        sig_ml_dsa_b64: B64.encode(&dsa_sig),
    };
    (p, raw)
}

/// Egy MEGLÉVŐ (rögzített) előkulcs publikus fele, most aláírva a tulajdonos aláírójával (3e-1, v8 vektorok).
pub(crate) fn sign_existing_prekey(signer: &HybridSigner, owner_fp: &str, id: &str, raw: &[u8], now: u64) -> PrekeyPublic {
    assert_eq!(raw.len(), 96);
    let x_bytes: [u8; 32] = raw[..32].try_into().unwrap();
    let x_pub = *PublicKey::from(&StaticSecret::from(x_bytes)).as_bytes();
    let dk = DecapsulationKey768::from_seed(ml_kem::Seed::try_from(&raw[32..]).unwrap());
    let ek = dk.encapsulation_key().to_bytes();
    let (ed_sig, dsa_sig) = signer.sign(&prekey_message(owner_fp, id, &x_pub, ek.as_slice(), now)).unwrap();
    PrekeyPublic {
        id: id.to_string(),
        x25519_b64: B64.encode(x_pub),
        ml_kem_b64: B64.encode(ek.as_slice()),
        created_unix: now,
        sig_ed25519_b64: B64.encode(&ed_sig),
        sig_ml_dsa_b64: B64.encode(&dsa_sig),
    }
}

/// Kitalált címzett (aláíró maggal, hogy előkulcsot is aláírhasson).
pub(crate) fn fake_owner() -> (PublicBundle, HybridSigner) {
    let x = PublicKey::from(&StaticSecret::random_from_rng(OsRng));
    let dk = DecapsulationKey768::generate();
    let seeds = generate_signing_seeds();
    let sp = signing_public_from_seeds(seeds.as_slice()).unwrap();
    let bundle = PublicBundle {
        x25519_b64: B64.encode(x.as_bytes()),
        ml_kem_b64: B64.encode(dk.encapsulation_key().to_bytes().as_slice()),
        ed25519_b64: B64.encode(&sp.ed25519),
        ml_dsa_b64: B64.encode(&sp.ml_dsa),
    };
    (bundle, HybridSigner::from_seeds(seeds.as_slice()).unwrap())
}

pub(crate) fn contact_for(label: &str, bundle: PublicBundle) -> Contact {
    Contact {
        fingerprint: bundle.fingerprint().unwrap(),
        label: label.into(),
        bundle,
        verified: false,
        added_unix: 0,
        mailbox: None,
        mailbox_unix: 0,
        org: None,
    }
}

#[test]
#[ignore = "egyszeri: a rögzített v5/v6/v7 vektorok előállítása (valódi kulcstár és TWOBSECRET_WRITE_VECTORS=1 kell)"]
fn generate_format_vectors() {
    if std::env::var("TWOBSECRET_WRITE_VECTORS").ok().as_deref() != Some("1") {
        eprintln!("SKIPPED: set TWOBSECRET_WRITE_VECTORS=1 to write tests/fixtures/formats");
        return;
    }
    let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    assert!(keystore_available(), "the generator needs a real OS keyring");
    let out = vectors_dir();
    fs::create_dir_all(&out).unwrap();
    assert!(fixture_files(&out).is_empty(), "the vectors already exist; they are frozen");

    let tmp = tempfile::tempdir().unwrap();
    let mk = |who: &str| -> (PathBuf, Zeroizing<Vec<u8>>) {
        let d = tmp.path().join(who);
        generate_device_identity(&d, PW).unwrap();
        ensure_signing_keys(&d, PW).unwrap();
        let secret = unlock_identity_secret(&load_identity(&d).unwrap(), PW).unwrap();
        assert_eq!(secret.len(), FULL_SK_LEN);
        (d, secret)
    };
    let (r, r_secret) = mk("R");
    let (s, s_secret) = mk("S");
    for (who, dev, secret) in [("R", &r, &r_secret), ("S", &s, &s_secret)] {
        let dst = out.join(who);
        fs::create_dir_all(&dst).unwrap();
        let mut id: serde_json::Value = serde_json::from_slice(&fs::read(device_identity_path(dev)).unwrap()).unwrap();
        id["protected_private_key_b64"] = serde_json::Value::String(IDENTITY_MARKER.into());
        fs::write(dst.join("identity.json"), serde_json::to_vec_pretty(&id).unwrap()).unwrap();
        let hex = hex_encode(secret);
        fs::write(dst.join(SECRET_FILE), format!("{SECRET_BANNER}\n{hex}\n")).unwrap();
    }

    let r_bundle = own_public_bundle(&r).unwrap();
    let s_fp = own_public_bundle(&s).unwrap().fingerprint().unwrap();
    let r_contact = contact_for("R", r_bundle.clone());
    let r_signer = load_own_keys(&load_identity(&r).unwrap(), &r_secret).unwrap().signer.unwrap();
    let r_fp = r_bundle.fingerprint().unwrap();
    let now = unix_now();

    let work = tmp.path().join("work");
    fs::create_dir_all(&work).unwrap();
    let mut vectors = Vec::new();
    let mut prekeys = Vec::new();
    let mut emit = |file: &str, seed: u8, len: usize, version: u8, slots: usize, openers: &[&str],
                    fs_secret: bool, enc: &mut dyn FnMut(&Path) -> PathBuf| {
        let name = format!("vector-{}.bin", file.trim_end_matches(".2brecip"));
        let src = work.join(&name);
        let plain = vector_payload(seed, len);
        fs::write(&src, &plain).unwrap();
        let produced = enc(&src);
        fs::copy(&produced, out.join(file)).unwrap();
        fs::remove_file(&produced).unwrap();
        vectors.push(Vector {
            file: file.into(),
            version,
            original_name: name,
            plaintext_len: len as u64,
            plaintext_sha256: sha_hex(&plain),
            sender_fp: (version != 5).then(|| s_fp.clone()),
            slots,
            openers: openers.iter().map(|o| o.to_string()).collect(),
            forward_secret: fs_secret,
        });
    };

    let r_id = load_identity(&r).unwrap();
    let r_recipient = RecipientPublic {
        fingerprint: r_id.fingerprint.clone(),
        public_key_b64: r_id.public_key_b64.clone(),
        ml_kem_public_key_b64: r_id.ml_kem_public_key_b64.clone(),
    };
    emit("v5-1.2brecip", 5, 10_000, 5, 1, &["R"], false, &mut |src| {
        encrypt_for_recipient(src, &r_recipient, false).unwrap()
    });
    emit("v6-1.2brecip", 61, 5_000, 6, 1, &["R"], false, &mut |src| {
        encrypt_for_contacts(src, &s, PW, std::slice::from_ref(&r_contact), false, SENDER_NAME, false).unwrap()
    });
    emit("v6-self.2brecip", 62, 70_000, 6, 2, &["R", "S"], false, &mut |src| {
        encrypt_for_contacts(src, &s, PW, std::slice::from_ref(&r_contact), true, SENDER_NAME, false).unwrap()
    });
    let mut many = vec![r_contact.clone()];
    for i in 1..MAX_RECIPIENTS {
        many.push(contact_for(&format!("fake{i}"), fake_owner().0));
    }
    emit("v6-64.2brecip", 64, 100, 6, MAX_RECIPIENTS, &["R"], false, &mut |src| {
        encrypt_for_contacts(src, &s, PW, &many, false, SENDER_NAME, false).unwrap()
    });
    emit("v6-2chunks.2brecip", 66, CHUNK_SIZE + 1, 6, 1, &["R"], false, &mut |src| {
        encrypt_for_contacts(src, &s, PW, std::slice::from_ref(&r_contact), false, SENDER_NAME, false).unwrap()
    });

    let (p1, raw1) = make_test_prekey(&r_signer, &r_fp, now);
    prekeys.push(TestPrekey { id: p1.id.clone(), secret_hex: hex_encode(&raw1) });
    emit("v7-1.2brecip", 71, 4_096, 7, 1, &["R"], true, &mut |src| {
        let t = PrekeyTarget { bundle: r_bundle.clone(), prekey: p1.clone() };
        encrypt_forward_secret(src, &s, PW, &[t], SENDER_NAME, true, None).unwrap()
    });
    let (p64, raw64) = make_test_prekey(&r_signer, &r_fp, now);
    prekeys.push(TestPrekey { id: p64.id.clone(), secret_hex: hex_encode(&raw64) });
    let mut targets = vec![PrekeyTarget { bundle: r_bundle.clone(), prekey: p64.clone() }];
    for _ in 1..MAX_RECIPIENTS {
        let (bundle, signer) = fake_owner();
        let (p, _) = make_test_prekey(&signer, &bundle.fingerprint().unwrap(), now);
        targets.push(PrekeyTarget { bundle, prekey: p });
    }
    emit("v7-64.2brecip", 72, 1, 7, MAX_RECIPIENTS, &["R"], true, &mut |src| {
        encrypt_forward_secret(src, &s, PW, &targets, SENDER_NAME, true, None).unwrap()
    });

    let warning = "PUBLIC TEST KEYS / NYILVANOS TESZTKULCSOK: 3e-0 format vectors only, never use for real data".to_string();
    fs::write(
        out.join("R").join(PREKEYS_FILE),
        serde_json::to_vec_pretty(&TestPrekeys { warning: warning.clone(), prekeys }).unwrap(),
    )
    .unwrap();
    fs::write(out.join("manifest.json"), serde_json::to_vec_pretty(&Manifest { warning, vectors }).unwrap()).unwrap();

    for f in fixture_files(&out) {
        println!("    (\"{f}\", \"{}\"),", sha_hex(&fs::read(out.join(&f)).unwrap()));
    }
}
