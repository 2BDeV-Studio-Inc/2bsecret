//! 3e-1: a v8 formátum tesztjei. Kulcstár nélkül futnak: a küldő és a címzett a 3e-0 rögzített
//! tesztidentitása (`tests/fixtures/formats/S`, `R`, NYILVÁNOS TESZTKULCSOK), `Credential::Unlocked`-dal.
//! A v8 vektorok (`tests/fixtures/v8/`) nem tartalmaznak új kulcsot: R előkulcsai a 3e-0 mappájából jönnek.

use super::*;
use crate::proto::{hex_decode, random_hex_id};
use crate::sharing::prekey::format_vectors_tests as fv;
use proptest::prelude::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

// ───────────────────────── Közös segédek ─────────────────────────

struct Env {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    s_dev: PathBuf,
    s: UnlockedIdentity,
    s_secret: Zeroizing<Vec<u8>>,
    r_dev: PathBuf,
    r: UnlockedIdentity,
    r_secret: Zeroizing<Vec<u8>>,
    r_bundle: PublicBundle,
}

fn env() -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let dir = fv::vectors_dir();
    let (s_dev, s) = fv::device_from_fixture(&dir, "S", tmp.path());
    let (r_dev, r) = fv::device_from_fixture(&dir, "R", tmp.path());
    let r_bundle = own_public_bundle(&r_dev).unwrap();
    Env {
        root: tmp.path().to_path_buf(),
        _tmp: tmp,
        s_dev,
        s,
        s_secret: fv::read_test_secret(&dir, "S"),
        r_dev,
        r,
        r_secret: fv::read_test_secret(&dir, "R"),
        r_bundle,
    }
}

impl Env {
    fn r_contact(&self) -> Contact {
        fv::contact_for("R", self.r_bundle.clone())
    }
    fn r_signer(&self) -> HybridSigner {
        HybridSigner::from_seeds(&self.r_secret[COMBINED_SK_LEN..]).unwrap()
    }
    fn s_signer(&self) -> HybridSigner {
        HybridSigner::from_seeds(&self.s_secret[COMBINED_SK_LEN..]).unwrap()
    }
    /// Új, aláírt előkulcs R-nek; a titka R tárába kerül.
    fn r_prekey(&self) -> PrekeyTarget {
        let (p, raw) = fv::make_test_prekey(&self.r_signer(), &self.r_bundle.fingerprint().unwrap(), unix_now());
        fv::install_test_prekey(&self.r_dev, &self.r_secret, &p.id, &raw);
        PrekeyTarget {
            bundle: self.r_bundle.clone(),
            prekey: p,
        }
    }
    /// Friss, üres könyvtár.
    fn dir(&self) -> PathBuf {
        let d = self.root.join(format!("d-{}", random_hex_id()));
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn input(&self, len: usize) -> PathBuf {
        let p = self.dir().join("plain.bin");
        fs::write(&p, fv::vector_payload(3, len)).unwrap();
        p
    }
    fn enc(&self, input: &Path, contacts: &[Contact], include_self: bool, prekeys: &[PrekeyTarget]) -> Result<PathBuf> {
        let r = V8Recipients {
            contacts,
            include_self,
            prekeys,
            group: None,
            directory_version: 0,
        };
        encrypt_v8_with(input, &self.s_dev, Credential::Unlocked(&self.s), &r, "S", false, true, Some(&self.dir()))
    }
    /// A fájl másolata egy saját könyvtárba (hogy a kimenetek számolhatók legyenek).
    fn isolate(&self, bytes: &[u8]) -> PathBuf {
        let p = self.dir().join("f.2brecip");
        fs::write(&p, bytes).unwrap();
        p
    }
    fn dec_r(&self, file: &Path) -> Result<V6Outcome> {
        decrypt_v6_with(file, &self.r_dev, Credential::Unlocked(&self.r), SenderPolicy::AcceptUnknown)
    }
    fn dec_s(&self, file: &Path) -> Result<V6Outcome> {
        decrypt_v6_with(file, &self.s_dev, Credential::Unlocked(&self.s), SenderPolicy::AcceptUnknown)
    }
}

fn fakes(n: usize) -> Vec<(PublicBundle, HybridSigner)> {
    (0..n).map(|_| fv::fake_owner()).collect()
}

fn fake_contacts(f: &[(PublicBundle, HybridSigner)]) -> Vec<Contact> {
    f.iter().enumerate().map(|(i, (b, _))| fv::contact_for(&format!("fake{i}"), b.clone())).collect()
}

fn fake_prekeys(f: &[(PublicBundle, HybridSigner)]) -> Vec<PrekeyTarget> {
    let now = unix_now();
    f.iter()
        .map(|(b, s)| PrekeyTarget {
            bundle: b.clone(),
            prekey: fv::make_test_prekey(s, &b.fingerprint().unwrap(), now).0,
        })
        .collect()
}

/// A kimenet nem maradt: a könyvtárban csak a bemenet van.
fn only_input_left(file: &Path) {
    let names: Vec<String> = fs::read_dir(file.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec![file.file_name().unwrap().to_string_lossy().into_owned()], "leftover output");
}

fn header_len(bytes: &[u8]) -> usize {
    u32::from_be_bytes(bytes[9..13].try_into().unwrap()) as usize
}

/// Fejléc-mezők a fájl elejétől (MAGIC 8 + verzió 1 + H 4 = 13).
const HB: usize = 13;

fn meta_len(bytes: &[u8]) -> usize {
    u32::from_be_bytes(bytes[HB + 60..HB + 64].try_into().unwrap()) as usize
}

fn entry_off(bytes: &[u8], i: usize) -> usize {
    HB + V8_FIXED_LEN + meta_len(bytes) + i * V8_ENTRY_LEN
}

fn parse(bytes: &[u8]) -> Result<HeaderV8> {
    read_v8_header(&mut &bytes[..])
}

/// Számláló olvasó: bizonyítja, mennyit olvasott (és így mennyit foglalhatott) a parser.
struct Counting<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Read for Counting<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn consumed_by_parser(bytes: &[u8]) -> (bool, usize) {
    let mut c = Counting { data: bytes, pos: 0 };
    let ok = read_v8_header(&mut c).is_ok();
    (ok, c.pos)
}

// ───────────────────────── Időmérés (3.3) ─────────────────────────

fn median_ms(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn time_ms<T>(f: impl FnOnce() -> T) -> (f64, T) {
    let t = Instant::now();
    let out = f();
    (t.elapsed().as_secs_f64() * 1000.0, out)
}

#[test]
#[ignore = "időmérés, release buildben: cargo test --release --locked --lib v8_timing -- --ignored --nocapture"]
fn v8_timing() {
    const REPS: usize = 7;
    let e = env();
    let f = fakes(256);
    let keys: Vec<BundleKeys> = f.iter().map(|(b, _)| b.decode().unwrap()).collect();
    let r_keys = e.r_bundle.decode().unwrap();
    let file_key = [7u8; 32];
    let identity = load_identity(&e.r_dev).unwrap();
    let own = load_own_keys(&identity, &e.r_secret).unwrap();
    let now = unix_now();
    let targets = fake_prekeys(&f);

    // 1. 256 tartós bejegyzés lezárása (küldő).
    let mut seal = Vec::new();
    for _ in 0..REPS {
        seal.push(time_ms(|| {
            for k in &keys {
                seal_entry(KIND_STATIC, [0u8; 16], &k.x25519, &k.ml_kem, &[], &file_key).unwrap();
            }
        }).0);
    }
    // 2. 256 előkulcsos bejegyzés lezárása (küldő; az ellenőrzés nélkül).
    let mut seal_pk = Vec::new();
    for _ in 0..REPS {
        seal_pk.push(time_ms(|| {
            for t in &targets {
                let x: [u8; 32] = B64.decode(&t.prekey.x25519_b64).unwrap().try_into().unwrap();
                let ek = B64.decode(&t.prekey.ml_kem_b64).unwrap();
                let fp = t.bundle.fingerprint().unwrap();
                let id = prekey_id_bytes(&t.prekey.id).unwrap();
                seal_entry(KIND_PREKEY, id, &x, &ek, &slot_extra(&fp, &t.prekey.id), &file_key).unwrap();
            }
        }).0);
    }
    // 3. 256 előkulcs hibrid aláírásának ellenőrzése (verify_prekey, küldő).
    let mut verify = Vec::new();
    for _ in 0..REPS {
        verify.push(time_ms(|| {
            for t in &targets {
                verify_prekey(&t.bundle, &t.prekey, now).unwrap();
            }
        }).0);
    }
    // 4. Próbadekódolás a legrosszabb esetben: 255 idegen bejegyzés, a saját az utolsó.
    let mut entries: Vec<[u8; V8_ENTRY_LEN]> = keys[..255]
        .iter()
        .map(|k| seal_entry(KIND_STATIC, [0u8; 16], &k.x25519, &k.ml_kem, &[], &file_key).unwrap())
        .collect();
    entries.push(seal_entry(KIND_STATIC, [0u8; 16], &r_keys.x25519, &r_keys.ml_kem, &[], &file_key).unwrap());
    let mut trial = Vec::new();
    for _ in 0..REPS {
        trial.push(time_ms(|| {
            let mut hit = 0;
            for (i, en) in entries.iter().enumerate() {
                if open_entry(en, &own.x_secret, &own.x_pub, &own.ml_dk, &own.ml_ek_hash, &[]).is_some() {
                    hit = i;
                    break;
                }
            }
            assert_eq!(hit, 255);
        }).0);
    }
    // 5. 256 előkulcsos bejegyzés, a címzettnél egyik azonosító sincs meg (csak fájlrendszer-ellenőrzés).
    let pk_entries: Vec<[u8; V8_ENTRY_LEN]> = targets
        .iter()
        .map(|t| {
            let x: [u8; 32] = B64.decode(&t.prekey.x25519_b64).unwrap().try_into().unwrap();
            let ek = B64.decode(&t.prekey.ml_kem_b64).unwrap();
            let fp = t.bundle.fingerprint().unwrap();
            seal_entry(KIND_PREKEY, prekey_id_bytes(&t.prekey.id).unwrap(), &x, &ek, &slot_extra(&fp, &t.prekey.id), &file_key)
                .unwrap()
        })
        .collect();
    let store = store_key(&e.r_secret);
    let mut pk_lookup = Vec::new();
    for _ in 0..REPS {
        pk_lookup.push(time_ms(|| {
            for en in &pk_entries {
                assert!(load_prekey(&e.r_dev, &store, &hex_encode(&en[E_ID..E_EPH])).is_none());
            }
        }).0);
    }
    // 6. Teljes út: 256 címzettes v8 fájl (4 KiB) készítése és visszafejtése R-rel.
    let mut contacts = vec![e.r_contact()];
    contacts.extend(fake_contacts(&f[..255]));
    let mut enc_all = Vec::new();
    let mut dec_all = Vec::new();
    let mut size = 0u64;
    for _ in 0..REPS {
        let input = e.input(4096);
        let (t, out) = time_ms(|| {
            let r = V8Recipients {
                contacts: &contacts,
                include_self: false,
                prekeys: &[],
                group: None,
                directory_version: 0,
            };
            encrypt_v8_with(&input, &e.s_dev, Credential::Unlocked(&e.s), &r, "S", false, false, Some(&e.dir())).unwrap()
        });
        enc_all.push(t);
        size = fs::metadata(&out).unwrap().len();
        dec_all.push(time_ms(|| e.dec_r(&out).unwrap()).0);
    }
    // 7. Viszonyítás: egy v6 slot lezárása (ugyanaz a kriptográfia, JSON nélkül mérve).
    let mut v6_seal = Vec::new();
    for _ in 0..REPS {
        v6_seal.push(time_ms(|| {
            for k in &keys {
                v6_seal_slot(k, &file_key).unwrap();
            }
        }).0);
    }
    let per = |v: &[f64]| median_ms(v.to_vec()) / 256.0;
    eprintln!("V8-TIMING (medián {REPS} futásból, release, ms)");
    eprintln!("V8-TIMING seal 256 static        {:8.2} ms  ({:.3} ms/db)", median_ms(seal.clone()), per(&seal));
    eprintln!("V8-TIMING seal 256 prekey        {:8.2} ms  ({:.3} ms/db)", median_ms(seal_pk.clone()), per(&seal_pk));
    eprintln!("V8-TIMING v6 seal 256 (ref)      {:8.2} ms  ({:.3} ms/db)", median_ms(v6_seal.clone()), per(&v6_seal));
    eprintln!("V8-TIMING verify_prekey 256      {:8.2} ms  ({:.3} ms/db)", median_ms(verify.clone()), per(&verify));
    eprintln!("V8-TIMING trial worst 256        {:8.2} ms  ({:.3} ms/db)", median_ms(trial.clone()), per(&trial));
    eprintln!("V8-TIMING prekey lookup 256 miss {:8.2} ms  ({:.3} ms/db)", median_ms(pk_lookup.clone()), per(&pk_lookup));
    eprintln!("V8-TIMING encrypt_v8 256 (4 KiB) {:8.2} ms  file {size} bytes", median_ms(enc_all));
    eprintln!("V8-TIMING decrypt_v8 256 (R)     {:8.2} ms", median_ms(dec_all));
}

// ───────────────────────── Rögzített v8 vektorok ─────────────────────────

/// A `tests/fixtures/v8/` fájljai (a README kivételével) és SHA-256-juk. Ne generáld újra.
const V8_PINNED: &[(&str, &str)] = &[
    // V8-PINNED-BEGIN
    ("manifest.json", "cc442025f316e18ad40fb02c4b384a3ad2c0687ad08b85d40b26aa602a6f03e4"),
    ("v8-1.2brecip", "8e5e7f0fe5e02c9fbbf6b59b023dd289e306459773f4944fb91305baa971b5e5"),
    ("v8-128.2brecip", "5a66a6ae2bcbf6c1fe70df7acf9c8453a1b210d6a6e577c5ed820231217c68e1"),
    ("v8-2.2brecip", "ebd922cf3ce9470b376384a8840ff6b2131bfa255dd9577066f156668ed3d872"),
    ("v8-256.2brecip", "261196fc18258a5bb76843d65b148342258c2df0d5fce05418fa4dad5372b185"),
    ("v8-64.2brecip", "bb0b6755d5e904421b00a4a446bcbf8d026fcae853297895823ae697ae55ed93"),
    ("v8-65.2brecip", "ddafdd7cd23dd52f8cdf96818ce60011f8a40e99e6d56fac0177debf85438ee4"),
    // V8-PINNED-END
];

fn v8_vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join("v8")
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct V8Manifest {
    warning: String,
    vectors: Vec<V8Vector>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct V8Vector {
    file: String,
    original_name: String,
    plaintext_len: u64,
    plaintext_sha256: String,
    sender_fp: String,
    entries: usize,
    static_entries: usize,
    prekey_entries: usize,
    /// Mely tesztidentitások ("R", "S") nyithatják meg.
    openers: Vec<String>,
    /// R előkulcsos bejegyzést kapott-e (ha igen, a sikeres visszafejtés elfogyasztja).
    r_via_prekey: bool,
    forward_secret: bool,
}

fn layout_check(name: &str, bytes: &[u8], v: &V8Vector) {
    assert_eq!(&bytes[..8], MAGIC, "{name}");
    assert_eq!(bytes[8], VERSION_V8, "{name}");
    let h = header_len(bytes);
    let m = meta_len(bytes);
    let n = u16::from_be_bytes(bytes[HB + 14..HB + 16].try_into().unwrap()) as usize;
    assert_eq!(&bytes[HB..HB + 8], b"2BHDRv8\0", "{name}");
    assert_eq!(bytes[HB + 8], 0x01, "{name} suite");
    assert_eq!(bytes[HB + 9], 0x00, "{name} flags");
    assert_eq!(u32::from_be_bytes(bytes[HB + 10..HB + 14].try_into().unwrap()) as usize, CHUNK_SIZE);
    assert_eq!(n, v.entries, "{name}");
    assert!((528..=65_040).contains(&m) && (m - 16).is_multiple_of(512), "{name} M={m}");
    assert_eq!(h, 64 + m + 1197 * n, "{name}: H = 64 + M + 1197·n");
    let kinds: Vec<u8> = (0..n).map(|i| bytes[entry_off(bytes, i)]).collect();
    assert_eq!(kinds.iter().filter(|k| **k == 1).count(), v.static_entries, "{name}");
    assert_eq!(kinds.iter().filter(|k| **k == 2).count(), v.prekey_entries, "{name}");
    let padded = padded_length(v.plaintext_len);
    let chunks = chunks_for(padded);
    let body = padded + chunks * (8 + 12 + 16) as u64;
    assert_eq!(bytes.len() as u64, (13 + h) as u64 + body + 8 + 64 + 3309, "{name}: total length");
    let t = bytes.len() - (8 + 64 + 3309);
    assert_eq!(&bytes[t..t + 8], b"2BSIGv8\0", "{name}");
    // A parser is ugyanígy látja, és pontosan H bájtot foglalt.
    let hd = parse(bytes).unwrap();
    assert_eq!((hd.n, hd.meta_len, hd.bytes.len(), hd.bytes.capacity()), (n, m, h, h), "{name}");
}

#[test]
fn frozen_v8_vectors_decrypt() {
    let dir = v8_vectors_dir();
    assert!(!V8_PINNED.is_empty(), "the v8 vectors have not been generated yet");
    let files = fv::fixture_files(&dir);
    let pinned: Vec<String> = V8_PINNED.iter().map(|(f, _)| f.to_string()).collect();
    assert_eq!(files, pinned, "unexpected or missing file in tests/fixtures/v8");
    for (f, hash) in V8_PINNED {
        assert_eq!(&fv::sha_hex(&fs::read(dir.join(f)).unwrap()), hash, "{f} changed");
    }
    let manifest: V8Manifest = serde_json::from_slice(&fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    let counts: Vec<usize> = manifest.vectors.iter().map(|v| v.entries).collect();
    assert_eq!(counts, vec![1, 2, 64, 65, 128, 256], "the planned entry counts");
    let fdir = fv::vectors_dir();
    let prekeys: fv::TestPrekeys =
        serde_json::from_slice(&fs::read(fdir.join("R").join(fv::PREKEYS_FILE)).unwrap()).unwrap();

    for v in &manifest.vectors {
        let bytes = fs::read(dir.join(&v.file)).unwrap();
        layout_check(&v.file, &bytes, v);
        for who in &v.openers {
            let root = tempfile::tempdir().unwrap();
            let (dev, unlocked) = fv::device_from_fixture(&fdir, who, root.path());
            if who == "R" {
                let secret = fv::read_test_secret(&fdir, "R");
                for p in &prekeys.prekeys {
                    fv::install_test_prekey(&dev, &secret, &p.id, &hex_decode(&p.secret_hex).unwrap());
                }
            }
            let input = fv::copy_input(&dir, &v.file, root.path());
            assert_eq!(peek_file_version(&input).unwrap(), 8);
            let out = decrypt_v6_with(&input, &dev, Credential::Unlocked(&unlocked), SenderPolicy::AcceptUnknown)
                .unwrap_or_else(|e| panic!("{} as {who}: {e:#}", v.file));
            assert_eq!(out.sender.fingerprint, v.sender_fp, "{}", v.file);
            assert_eq!(out.sender.claimed_name, fv::SENDER_NAME);
            assert_eq!(out.original_name, v.original_name);
            assert_eq!(out.forward_secret, v.forward_secret, "{}", v.file);
            let via_prekey = who == "R" && v.r_via_prekey;
            assert_eq!(out.key_erased, via_prekey, "{} as {who}", v.file);
            let plain = fs::read(&out.path).unwrap();
            assert_eq!(plain.len() as u64, v.plaintext_len, "{}", v.file);
            assert_eq!(fv::sha_hex(&plain), v.plaintext_sha256, "{}", v.file);
            if via_prekey {
                let again = fv::copy_input(&dir, &v.file, root.path());
                assert!(decrypt_v6_with(&again, &dev, Credential::Unlocked(&unlocked), SenderPolicy::AcceptUnknown).is_err());
            }
            // A régi (v5) belépési pont is a v8 olvasóhoz irányít (az ismeretlen feladónál kimenet nélkül áll meg).
            let again = fv::copy_input(&dir, &v.file, root.path());
            let e = decrypt_on_this_device_with(&again, &dev, Credential::Unlocked(&unlocked)).unwrap_err();
            if !via_prekey {
                assert!(e.downcast_ref::<UnknownSenderError>().is_some(), "{e:#}");
            }
            only_input_left(&again);
        }
    }
}

#[test]
#[ignore = "egyszeri: a v8 vektorok előállítása (TWOBSECRET_WRITE_VECTORS=1, kulcstár nem kell)"]
fn generate_v8_vectors() {
    if std::env::var("TWOBSECRET_WRITE_VECTORS").ok().as_deref() != Some("1") {
        eprintln!("SKIPPED: set TWOBSECRET_WRITE_VECTORS=1 to write tests/fixtures/v8");
        return;
    }
    let out = v8_vectors_dir();
    assert!(!out.exists(), "tests/fixtures/v8 already exists; the vectors are never regenerated");
    let e = env();
    let fdir = fv::vectors_dir();
    let prekeys: fv::TestPrekeys =
        serde_json::from_slice(&fs::read(fdir.join("R").join(fv::PREKEYS_FILE)).unwrap()).unwrap();
    let r_fp = e.r_bundle.fingerprint().unwrap();
    let now = unix_now();
    let r_pk = |i: usize| PrekeyTarget {
        bundle: e.r_bundle.clone(),
        prekey: fv::sign_existing_prekey(
            &e.r_signer(),
            &r_fp,
            &prekeys.prekeys[i].id,
            &hex_decode(&prekeys.prekeys[i].secret_hex).unwrap(),
            now,
        ),
    };
    let s_fp = own_public_bundle(&e.s_dev).unwrap().fingerprint().unwrap();
    let tmp = e.dir();
    fs::create_dir_all(&out).unwrap();

    struct Spec {
        file: &'static str,
        seed: u8,
        len: usize,
        r_prekey: Option<usize>,
        include_self: bool,
        fake_static: usize,
        fake_prekey: usize,
        group: Option<GroupRefV8>,
        directory_version: u64,
    }
    let specs = [
        Spec { file: "v8-1.2brecip", seed: 81, len: 1000, r_prekey: None, include_self: false, fake_static: 0, fake_prekey: 0, group: None, directory_version: 0 },
        Spec { file: "v8-2.2brecip", seed: 82, len: CHUNK_SIZE + 1, r_prekey: Some(0), include_self: true, fake_static: 0, fake_prekey: 0, group: None, directory_version: 0 },
        Spec { file: "v8-64.2brecip", seed: 83, len: 5000, r_prekey: None, include_self: false, fake_static: 63, fake_prekey: 0, group: None, directory_version: 0 },
        Spec { file: "v8-65.2brecip", seed: 84, len: 7000, r_prekey: Some(1), include_self: false, fake_static: 0, fake_prekey: 64, group: None, directory_version: 0 },
        Spec {
            file: "v8-128.2brecip",
            seed: 85,
            len: 9000,
            r_prekey: None,
            include_self: true,
            fake_static: 63,
            fake_prekey: 63,
            group: Some(GroupRefV8 { id: "7e57000000000000000000000000c0de".into(), name: "TEST GROUP".into(), groups_version: 7 }),
            directory_version: 42,
        },
        Spec { file: "v8-256.2brecip", seed: 86, len: 12000, r_prekey: Some(0), include_self: true, fake_static: 127, fake_prekey: 127, group: None, directory_version: 3 },
    ];
    let mut vectors = Vec::new();
    for sp in &specs {
        let plain = fv::vector_payload(sp.seed, sp.len);
        let name = format!("{}-plain.bin", sp.file.trim_end_matches(".2brecip"));
        let input = tmp.join(&name);
        fs::write(&input, &plain).unwrap();
        let fs_ = fakes(sp.fake_static + sp.fake_prekey);
        let mut contacts = fake_contacts(&fs_[..sp.fake_static]);
        let mut targets = fake_prekeys(&fs_[sp.fake_static..]);
        match sp.r_prekey {
            Some(i) => targets.push(r_pk(i)),
            None => contacts.push(e.r_contact()),
        }
        let r = V8Recipients {
            contacts: &contacts,
            include_self: sp.include_self,
            prekeys: &targets,
            group: sp.group.clone(),
            directory_version: sp.directory_version,
        };
        let enc_dir = e.dir();
        let made = encrypt_v8_with(&input, &e.s_dev, Credential::Unlocked(&e.s), &r, fv::SENDER_NAME, false, true, Some(&enc_dir))
            .unwrap();
        fs::copy(&made, out.join(sp.file)).unwrap();
        let n = contacts.len() + targets.len() + usize::from(sp.include_self);
        let mut openers = vec!["R".to_string()];
        if sp.include_self {
            openers.push("S".into());
        }
        vectors.push(V8Vector {
            file: sp.file.into(),
            original_name: name,
            plaintext_len: plain.len() as u64,
            plaintext_sha256: fv::sha_hex(&plain),
            sender_fp: s_fp.clone(),
            entries: n,
            static_entries: contacts.len() + usize::from(sp.include_self),
            prekey_entries: targets.len(),
            openers,
            r_via_prekey: sp.r_prekey.is_some(),
            forward_secret: contacts.is_empty() && !sp.include_self,
        });
    }
    let manifest = V8Manifest {
        warning: "PUBLIC TEST VECTORS (3e-1). Keys: tests/fixtures/formats (PUBLIC TEST KEYS). Never regenerate or edit.".into(),
        vectors,
    };
    fs::write(out.join("manifest.json"), serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
    fs::write(
        out.join("README.md"),
        "# v8 tesztvektorok (3e-1)\n\n\
         NYILVÁNOS TESZTVEKTOROK. A küldő a `tests/fixtures/formats/S`, a címzett a `tests/fixtures/formats/R`\n\
         tesztidentitás (NYILVÁNOS TESZTKULCSOK); R előkulcsai a `formats/R/TEST-ONLY-PREKEYS.json`-ból. Ebben a\n\
         mappában nincs kulcs. A fájlokat soha ne generáld újra és ne szerkeszd: a `frozen_v8_vectors_decrypt`\n\
         teszt minden fájl SHA-256-ját a forráskódban tartja (`src/sharing_v8_tests.rs`).\n\n\
         | fájl | bejegyzés | ebből előkulcsos | megnyitja |\n|---|---|---|---|\n\
         | v8-1 | 1 | 0 | R |\n| v8-2 (2 chunk) | 2 | 1 (R) | R, S |\n| v8-64 | 64 | 0 | R |\n\
         | v8-65 | 65 | 65 (előre-titkos) | R |\n| v8-128 (csoport-hivatkozással) | 128 | 63 | R, S |\n\
         | v8-256 | 256 | 128 (R is) | R, S |\n",
    )
    .unwrap();
    for f in fv::fixture_files(&out) {
        eprintln!("    (\"{f}\", \"{}\"),", fv::sha_hex(&fs::read(out.join(&f)).unwrap()));
    }
}

// ───────────────────────── Kis címzettszám, küldési szabály ─────────────────────────

#[test]
fn small_count_v8_is_read() {
    // Az író közvetlenül (a „csak 64 fölött” szabály megkerülésével): 1, 2 és 64 bejegyzés.
    let e = env();
    let f = fakes(63);
    let cases: Vec<(Vec<Contact>, bool)> = vec![
        (vec![e.r_contact()], false),
        (vec![e.r_contact()], true),
        ({
            let mut c = fake_contacts(&f);
            c.push(e.r_contact());
            c
        }, false),
    ];
    for (contacts, include_self) in cases {
        let input = e.input(3000);
        let out = e.enc(&input, &contacts, include_self, &[]).unwrap();
        let bytes = fs::read(&out).unwrap();
        assert_eq!(bytes[8], 8);
        let n = contacts.len() + usize::from(include_self);
        assert_eq!(parse(&bytes).unwrap().n, n);
        let o = e.dec_r(&out).unwrap();
        assert_eq!(fs::read(&o.path).unwrap(), fs::read(&input).unwrap());
        assert!(!o.forward_secret && !o.key_erased);
        assert_eq!(o.sender.claimed_name, "S");
        if include_self {
            let o = e.dec_s(&out).unwrap();
            assert_eq!(fs::read(&o.path).unwrap(), fs::read(&input).unwrap());
        } else {
            assert!(e.dec_s(&out).is_err(), "S is not a recipient");
        }
    }
}

#[test]
fn writer_uses_v8_only_above_64() {
    let e = env();
    let f = fakes(256);
    let fc = fake_contacts(&f);
    let send = |contacts: &[Contact], include_self: bool| -> Result<PathBuf> {
        let input = e.input(2000);
        encrypt_for_contacts_to_with(&input, &e.s_dev, Credential::Unlocked(&e.s), contacts, include_self, "S", false, true, Some(&e.dir()))
    };
    let with_r = |k: usize| {
        let mut c = fc[..k].to_vec();
        c.push(e.r_contact());
        c
    };
    // 64 → v6, 65 → v8, a saját bejegyzéssel együtt számolva.
    assert_eq!(peek_file_version(&send(&with_r(63), false).unwrap()).unwrap(), 6);
    assert_eq!(peek_file_version(&send(&with_r(63), true).unwrap()).unwrap(), 8);
    let v8 = send(&with_r(64), false).unwrap();
    assert_eq!(peek_file_version(&v8).unwrap(), 8);
    assert_eq!(parse(&fs::read(&v8).unwrap()).unwrap().n, 65);
    assert!(e.dec_r(&v8).is_ok());
    // Ismétlődő címzettek nem számítanak: 70 bejegyzés, ebből 60 különböző → v6.
    let mut dup = with_r(59);
    dup.extend(fc[..10].iter().cloned());
    assert_eq!(peek_file_version(&send(&dup, false).unwrap()).unwrap(), 6);
    // 256 → v8, és R visszafejti.
    let full = send(&with_r(255), false).unwrap();
    assert_eq!(parse(&fs::read(&full).unwrap()).unwrap().n, 256);
    let o = e.dec_r(&full).unwrap();
    assert!(o.path.exists());
    // 257 → hiba a pontos számmal; nem készül kimenet.
    let input = e.input(2000);
    let out_dir = e.dir();
    let err = encrypt_for_contacts_to_with(&input, &e.s_dev, Credential::Unlocked(&e.s), &with_r(256), false, "S", false, true, Some(&out_dir))
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("257") && msg.contains("256") && msg.contains("Nothing was encrypted"), "{msg}");
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0, "no output file");
    // Ugyanez a saját bejegyzéssel: 256 + 1 = 257.
    let err = encrypt_for_contacts_to_with(&input, &e.s_dev, Credential::Unlocked(&e.s), &with_r(255), true, "S", false, true, Some(&out_dir))
        .unwrap_err();
    assert!(format!("{err:#}").contains("257"));
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0, "no output file");
}

#[test]
fn forward_secret_v8_and_mixed_files() {
    let e = env();
    let f = fakes(65);
    // 64 előkulcs → v7; 65 → v8, csupa előkulcsos bejegyzéssel, előre-titkos.
    let mut t64 = fake_prekeys(&f[..63]);
    t64.push(e.r_prekey());
    let input = e.input(5000);
    let v7 = encrypt_forward_secret_with(&input, &e.s_dev, Credential::Unlocked(&e.s), &t64, "S", true, Some(&e.dir())).unwrap();
    assert_eq!(peek_file_version(&v7).unwrap(), 7);
    let mut t65 = fake_prekeys(&f[..64]);
    t65.push(e.r_prekey());
    let v8 = encrypt_forward_secret_with(&input, &e.s_dev, Credential::Unlocked(&e.s), &t65, "S", true, Some(&e.dir())).unwrap();
    assert_eq!(peek_file_version(&v8).unwrap(), 8);
    let h = parse(&fs::read(&v8).unwrap()).unwrap();
    assert!(h.all_prekey() && h.n == 65);
    let o = e.dec_r(&v8).unwrap();
    assert!(o.forward_secret && o.key_erased, "all entries are prekey entries");
    // Az előkulcs elfogyott: a fájl másodszor nem nyílik, és nem marad kimenet.
    let again = e.isolate(&fs::read(&v8).unwrap());
    assert!(e.dec_r(&again).is_err());
    only_input_left(&again);

    // Vegyes fájl: R előkulcsot kap, egy másik címzett tartós bejegyzést → NEM előre-titkos, akkor sem,
    // ha R a saját bejegyzését előkulcsosan nyitotta ki (döntés a).
    let pk = e.r_prekey();
    let mixed = e.enc(&e.input(4000), &fake_contacts(&f[..1]), false, &[pk]).unwrap();
    let o = e.dec_r(&mixed).unwrap();
    assert!(!o.forward_secret, "a mixed file must never be reported as forward-secret");
    assert!(o.key_erased, "R's own one-time key is still consumed");
    // Tartós R + előkulcsos idegen: szintén nem előre-titkos, és R prekey-e nem fogy.
    let mixed2 = e.enc(&e.input(4000), &[e.r_contact()], false, &fake_prekeys(&f[..2])).unwrap();
    let o = e.dec_r(&mixed2).unwrap();
    assert!(!o.forward_secret && !o.key_erased);
}

#[test]
fn writer_rejects_bad_recipient_sets_without_output() {
    let e = env();
    let f = fakes(3);
    let out_dir = e.dir();
    let input = e.input(1000);
    let run = |contacts: &[Contact], include_self: bool, prekeys: &[PrekeyTarget]| {
        let r = V8Recipients { contacts, include_self, prekeys, group: None, directory_version: 0 };
        encrypt_v8_with(&input, &e.s_dev, Credential::Unlocked(&e.s), &r, "S", false, true, Some(&out_dir))
    };
    // Üres címzettlista.
    assert!(run(&[], false, &[]).is_err());
    // Ugyanaz a címzett tartósan és előkulccsal is.
    let pk = e.r_prekey();
    assert!(run(&[e.r_contact()], false, std::slice::from_ref(&pk)).is_err());
    // Ugyanaz az előkulcs kétszer.
    assert!(run(&[], false, &[pk.clone(), pk.clone()]).is_err());
    // Előkulcs a saját identitásra.
    let s_bundle = own_public_bundle(&e.s_dev).unwrap();
    let s_signer = e.s_signer();
    let (sp, _) = fv::make_test_prekey(&s_signer, &s_bundle.fingerprint().unwrap(), unix_now());
    assert!(run(&[], false, &[PrekeyTarget { bundle: s_bundle, prekey: sp }]).is_err());
    // Hamis aláírású és lejárt előkulcs.
    let mut bad = fake_prekeys(&f[..1]).remove(0);
    bad.prekey.created_unix += 1;
    assert!(run(&[], false, &[bad]).is_err());
    let (old, _) = fv::make_test_prekey(&f[1].1, &f[1].0.fingerprint().unwrap(), unix_now() - PREKEY_ACCEPT_MAX_AGE_SECS - 10);
    assert!(run(&[], false, &[PrekeyTarget { bundle: f[1].0.clone(), prekey: old }]).is_err());
    // Érvénytelen csoport-hivatkozás.
    let r = V8Recipients {
        contacts: &[e.r_contact()],
        include_self: false,
        prekeys: &[],
        group: Some(GroupRefV8 { id: "nem-hex".into(), name: "X".into(), groups_version: 1 }),
        directory_version: 0,
    };
    assert!(encrypt_v8_with(&input, &e.s_dev, Credential::Unlocked(&e.s), &r, "S", false, true, Some(&out_dir)).is_err());
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0, "no output file after any rejection");
}

#[test]
fn cancelled_write_or_read_leaves_no_file() {
    let e = env();
    let input = e.input(2 * CHUNK_SIZE + 5);
    let out_dir = e.dir();
    let cancel = Arc::new(AtomicBool::new(false));
    let c2 = cancel.clone();
    let res = crate::progress::with_hook(Box::new(move |_, _| c2.store(true, Ordering::Relaxed)), cancel, || {
        let r = V8Recipients { contacts: &[e.r_contact()], include_self: false, prekeys: &[], group: None, directory_version: 0 };
        encrypt_v8_with(&input, &e.s_dev, Credential::Unlocked(&e.s), &r, "S", false, true, Some(&out_dir))
    });
    assert!(crate::progress::is_cancelled(&res.unwrap_err()));
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0, "no half-written output");

    let good = e.enc(&input, &[e.r_contact()], false, &[]).unwrap();
    let file = e.isolate(&fs::read(&good).unwrap());
    let cancel = Arc::new(AtomicBool::new(false));
    let c2 = cancel.clone();
    let res = crate::progress::with_hook(Box::new(move |_, _| c2.store(true, Ordering::Relaxed)), cancel, || e.dec_r(&file));
    assert!(crate::progress::is_cancelled(&res.unwrap_err()));
    only_input_left(&file);
}

// ───────────────────────── Parser-elutasítások ─────────────────────────

/// Egy érvényes fájl R-nek (tartós) és S-nek (saját), két bejegyzéssel.
fn two_entry_file(e: &Env) -> Vec<u8> {
    fs::read(e.enc(&e.input(5000), &[e.r_contact()], true, &[]).unwrap()).unwrap()
}

fn set_u16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}
fn set_u32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

fn rejects(bytes: &[u8], needle: &str) {
    match parse(bytes) {
        Ok(_) => panic!("accepted, expected: {needle}"),
        Err(err) => assert!(format!("{err:#}").contains(needle), "{err:#} (expected: {needle})"),
    }
}

#[test]
fn header_parser_rejections() {
    let e = env();
    let good = two_entry_file(&e);
    let h = header_len(&good);
    let m = meta_len(&good);
    assert_eq!(h, 64 + m + 2 * 1197);
    let hd = parse(&good).unwrap();
    assert_eq!((hd.bytes.len(), hd.bytes.capacity()), (h, h), "exactly H bytes are allocated");
    let edit = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = good.clone();
        f(&mut b);
        b
    };

    // Hibás címzettszám: 0 és 257 (a hossz a képlethez igazítva, hogy csak a darabszám legyen rossz).
    rejects(&edit(&|b| set_u16(b, HB + 14, 0)), "Invalid number of recipient entries (0;");
    rejects(
        &edit(&|b| {
            set_u16(b, HB + 14, 257);
            set_u32(b, 9, (64 + m + 257 * 1197) as u32);
        }),
        "Invalid number of recipient entries (257;",
    );
    // H a képlettől egy bájttal eltér: csak a hosszmező és az első 64 bájt olvasódik, foglalás nincs.
    for d in [-1i64, 1] {
        let b = edit(&|b| set_u32(b, 9, (h as i64 + d) as u32));
        rejects(&b, "the header fields require");
        assert_eq!(consumed_by_parser(&b), (false, 13 + 64));
    }
    // H a felső korlát fölött: a parser a 13. bájt után megáll, semmit nem foglal.
    for big in [V8_MAX_HEADER_BYTES as u32 + 1, u32::MAX, 0, 100] {
        let b = edit(&|b| set_u32(b, 9, big));
        rejects(&b, "Invalid v8 header size");
        assert_eq!(consumed_by_parser(&b), (false, 13), "H = {big}");
    }
    // A felső korlát pontosan 371 536.
    assert_eq!(V8_MAX_HEADER_BYTES, 371_536);
    // M határai és oszthatósága.
    for bad_m in [512u32, 527, 529, 65_040 + 512, 1040 + 1] {
        rejects(&edit(&|b| set_u32(b, HB + 60, bad_m)), "metadata size");
    }
    // suite, flags, chunk_size, fejléc-bűvösszó.
    rejects(&edit(&|b| b[HB + 8] = 2), "cipher suite");
    rejects(&edit(&|b| b[HB + 9] = 1), "flags");
    rejects(&edit(&|b| set_u32(b, HB + 10, 2 * CHUNK_SIZE as u32)), "chunk size");
    rejects(&edit(&|b| b[HB + 3] ^= 0x20), "Corrupt v8 header");
    // Ismeretlen bejegyzéstípus; tartós bejegyzés azonosítóval; előkulcsos bejegyzés azonosító nélkül.
    let e0 = entry_off(&good, 0);
    let e1 = entry_off(&good, 1);
    for k in [0u8, 3, 0xff] {
        rejects(&edit(&|b| b[e0] = k), "Unknown v8 recipient entry type");
    }
    rejects(&edit(&|b| b[e0 + 5] = 1), "static entry with a prekey id");
    rejects(&edit(&|b| b[e0] = 2), "prekey entry without an id");
    // Ismétlődő bejegyzés: azonos eph; azonos előkulcs-azonosító.
    rejects(&edit(&|b| b.copy_within(e0 + 17..e0 + 49, e1 + 17)), "same ephemeral key");
    rejects(
        &edit(&|b| {
            b[e0] = 2;
            b[e1] = 2;
            b[e0 + 1..e0 + 17].fill(0xab);
            b[e1 + 1..e1 + 17].fill(0xab);
        }),
        "same prekey id",
    );
    // Teljes bejegyzés kétszer.
    rejects(&edit(&|b| b.copy_within(e0..e0 + 1197, e1)), "Duplicate recipient entry");
    // Csonka fejléc.
    rejects(&good[..13 + h - 1], "truncated");
    rejects(&good[..13 + 63], "Corrupt v8 header");
    // Más verzió és rossz MAGIC.
    rejects(&edit(&|b| b[8] = 6), "not a v8 file");
    rejects(&edit(&|b| b[0] = b'X'), "Not a supported");
}

#[test]
fn meta_recipient_count_must_match_header() {
    let e = env();
    TEST_META_RECIPIENTS_OVERRIDE.with(|c| c.set(Some(3)));
    let out = e.enc(&e.input(1000), &[e.r_contact()], true, &[]);
    TEST_META_RECIPIENTS_OVERRIDE.with(|c| c.set(None));
    let out = out.unwrap();
    let file = e.isolate(&fs::read(&out).unwrap());
    let err = e.dec_r(&file).unwrap_err();
    assert!(format!("{err:#}").contains("claims 3 recipients but the header has 2"), "{err:#}");
    only_input_left(&file);
}

// ───────────────────────── Módosítás és visszalépés ─────────────────────────

#[test]
fn every_tampering_is_rejected_without_output() {
    let e = env();
    let good = two_entry_file(&e);
    let h = header_len(&good);
    let m = meta_len(&good);
    let t = good.len() - (8 + 64 + 3309);
    let mut spots: Vec<(&str, usize)> = vec![
        ("magic", 0),
        ("version", 8),
        ("H", 10),
        ("H low", 12),
        ("hdr magic", HB + 1),
        ("suite", HB + 8),
        ("flags", HB + 9),
        ("chunk_size", HB + 12),
        ("n", HB + 15),
        ("key_commit", HB + 16),
        ("key_commit end", HB + 47),
        ("meta_nonce", HB + 48),
        ("M", HB + 63),
        ("meta_sealed", HB + 64),
        ("meta_sealed end", HB + 64 + m - 1),
        ("chunk lens", HB + h),
        ("chunk nonce", HB + h + 8),
        ("chunk ct", HB + h + 20),
        ("chunk tag", t - 1),
        ("trailer magic", t + 6),
        ("ed sig", t + 8),
        ("dsa sig", t + 72),
        ("dsa sig end", good.len() - 1),
    ];
    for i in 0..2 {
        let o = entry_off(&good, i);
        for (name, d) in [("kind", 0), ("prekey_id", 1), ("eph", 17), ("kem_ct", 49), ("kem_ct end", 1136), ("nonce", 1137), ("wrapped", 1149), ("tag", 1196)] {
            spots.push((name, o + d));
        }
    }
    for (name, at) in spots {
        for x in [0x01u8, 0x80] {
            let mut b = good.clone();
            b[at] ^= x;
            let f = e.isolate(&b);
            assert!(e.dec_r(&f).is_err(), "{name} @ {at} ^ {x:#x} was accepted");
            only_input_left(&f);
        }
    }
    // Csonkolás és toldás.
    for b in [good[..good.len() - 1].to_vec(), [good.clone(), vec![0]].concat(), good[..HB + h].to_vec()] {
        let f = e.isolate(&b);
        assert!(e.dec_r(&f).is_err());
        only_input_left(&f);
    }
    // Bejegyzés-csere két v8 fájl között (ugyanazoknak a címzetteknek).
    let other = two_entry_file(&e);
    assert_eq!(meta_len(&other), m);
    let mut b = good.clone();
    let (a0, b0) = (entry_off(&good, 0), entry_off(&other, 0));
    b[a0..a0 + 2 * 1197].copy_from_slice(&other[b0..b0 + 2 * 1197]);
    let f = e.isolate(&b);
    let err = e.dec_r(&f).unwrap_err();
    assert!(format!("{err:#}").contains("Key commitment mismatch"), "{err:#}");
    only_input_left(&f);
    // Két bejegyzés felcserélése (a sorrend a fejléc-hash része).
    let mut b = good.clone();
    let (x0, x1) = (entry_off(&good, 0), entry_off(&good, 1));
    let first = good[x0..x0 + 1197].to_vec();
    b.copy_within(x1..x1 + 1197, x0);
    b[x1..x1 + 1197].copy_from_slice(&first);
    let f = e.isolate(&b);
    assert!(e.dec_r(&f).is_err());
    only_input_left(&f);
}

#[test]
fn entry_kind_is_authenticated() {
    let e = env();
    // R előkulcsos bejegyzése tartósra átírva (az azonosító nullázva, hogy a parser átengedje):
    // a kind az AAD-ban és a levezetésben van, a bejegyzés nem nyílik.
    let pk = e.r_prekey();
    let good = fs::read(e.enc(&e.input(1000), &[], false, &[pk]).unwrap()).unwrap();
    let o = entry_off(&good, 0);
    assert_eq!(good[o], 2);
    let mut b = good.clone();
    b[o] = 1;
    b[o + 1..o + 17].fill(0);
    assert!(parse(&b).is_ok(), "structurally valid after the swap");
    let f = e.isolate(&b);
    let err = e.dec_r(&f).unwrap_err();
    assert!(format!("{err:#}").contains("not addressed to this identity"), "{err:#}");
    only_input_left(&f);
    // Fordítva: R tartós bejegyzése előkulcsosra, egy R-nél meglévő azonosítóval sem nyílik.
    let good = fs::read(e.enc(&e.input(1000), &[e.r_contact()], false, &[]).unwrap()).unwrap();
    let pk = e.r_prekey();
    let o = entry_off(&good, 0);
    let mut b = good.clone();
    b[o] = 2;
    b[o + 1..o + 17].copy_from_slice(&hex_decode(&pk.prekey.id).unwrap());
    let f = e.isolate(&b);
    assert!(e.dec_r(&f).is_err());
    only_input_left(&f);
    // Az AAD-k ténylegesen különböznek típusonként.
    assert_ne!(v8_entry_aad(&V8_STATIC_DOMAIN, 1, &[1; 32], &[2; 8]), v8_entry_aad(&V8_STATIC_DOMAIN, 2, &[1; 32], &[2; 8]));
}

/// A törzs (chunk-rekordok) és a záradék helye egy v6/v7/v8 fájlban.
fn body_span(bytes: &[u8]) -> (usize, usize) {
    let start = 13 + header_len(bytes);
    (start, bytes.len() - (8 + 64 + 3309))
}

fn resign(bytes: &[u8], signer: &HybridSigner, msg: &[u8]) -> Vec<u8> {
    let (_, t) = body_span(bytes);
    let (ed, dsa) = signer.sign(msg).unwrap();
    let mut b = bytes.to_vec();
    b[t + 8..t + 72].copy_from_slice(&ed);
    b[t + 72..].copy_from_slice(&dsa);
    b
}

#[test]
fn downgrade_and_domain_separation_v8_v6_both_ways() {
    let e = env();
    let signer = e.s_signer();

    // ── v8 → v6/v7 ──
    let v8 = two_entry_file(&e);
    let (bs, t) = body_span(&v8);
    let digest: [u8; 32] = Sha256::digest(&v8[13..bs]).into();
    let chain: [u8; 32] = Sha256::digest(&v8[bs..t]).into();
    // Kontroll: a saját tartománnyal újra aláírt fájl érvényes (a mérőeszköz helyes).
    let f = e.isolate(&resign(&v8, &signer, &v8_signed_message(&digest, &chain)));
    assert!(e.dec_r(&f).is_ok());
    // A feladó v6 és v7 tartományú aláírása ugyanarra a fejlécre és törzsre nem érvényes v8-ként.
    for ver in [6u8, 7] {
        let f = e.isolate(&resign(&v8, &signer, &v6_signed_message(ver, &digest, &chain)));
        let err = e.dec_r(&f).unwrap_err();
        assert!(format!("{err:#}").contains("signature is invalid"), "{err:#}");
        only_input_left(&f);
    }
    // A verzióbájt 8 → 6/7: a v6/v7 olvasó nem fogadja el a bináris fejlécet, egyik belépési ponton sem.
    for ver in [6u8, 7] {
        let mut b = v8.clone();
        b[8] = ver;
        let f = e.isolate(&b);
        assert!(e.dec_r(&f).is_err());
        assert!(decrypt_on_this_device_with(&f, &e.r_dev, Credential::Unlocked(&e.r)).is_err());
        only_input_left(&f);
    }
    // A v8 záradék bűvös szava v6-osra cserélve.
    let mut b = v8.clone();
    b[t..t + 8].copy_from_slice(b"2BSIGv6\0");
    let f = e.isolate(&b);
    assert!(e.dec_r(&f).is_err());
    only_input_left(&f);

    // ── v6 → v8 ──
    let input = e.input(5000);
    let v6p = encrypt_for_contacts_to_with(&input, &e.s_dev, Credential::Unlocked(&e.s), &[e.r_contact()], true, "S", false, true, Some(&e.dir()))
        .unwrap();
    let v6 = fs::read(&v6p).unwrap();
    assert_eq!(v6[8], 6);
    let (bs, t) = body_span(&v6);
    let digest: [u8; 32] = Sha256::digest(&v6[13..bs]).into();
    let chain: [u8; 32] = Sha256::digest(&v6[bs..t]).into();
    let f = e.isolate(&resign(&v6, &signer, &v6_signed_message(6, &digest, &chain)));
    assert!(e.dec_r(&f).is_ok(), "control: v6 re-signed with the v6 domain");
    let f = e.isolate(&resign(&v6, &signer, &v8_signed_message(&digest, &chain)));
    let err = e.dec_r(&f).unwrap_err();
    assert!(format!("{err:#}").contains("signature is invalid"), "{err:#}");
    only_input_left(&f);
    // A verzióbájt 6 → 8: a v8 parser a JSON fejlécet elutasítja.
    let mut b = v6.clone();
    b[8] = 8;
    let f = e.isolate(&b);
    assert!(e.dec_r(&f).is_err());
    only_input_left(&f);
    // A v6 záradék v8-asra cserélve.
    let mut b = v6.clone();
    b[t..t + 8].copy_from_slice(b"2BSIGv8\0");
    let f = e.isolate(&b);
    assert!(e.dec_r(&f).is_err());
    only_input_left(&f);
}

#[test]
fn newer_format_versions_ask_for_an_update() {
    let e = env();
    let mut b = fs::read(e.enc(&e.input(1000), &[e.r_contact()], false, &[]).unwrap()).unwrap();
    for ver in [9u8, 200] {
        b[8] = ver;
        let f = e.isolate(&b);
        let err = decrypt_on_this_device_with(&f, &e.r_dev, Credential::Unlocked(&e.r)).unwrap_err();
        assert!(format!("{err:#}").contains("newer format"), "{err:#}");
        only_input_left(&f);
    }
}

// ───────────────────────── Proptest ─────────────────────────

fn shared_valid_file() -> &'static (Vec<u8>, tempfile::TempDir) {
    static CELL: std::sync::OnceLock<(Vec<u8>, tempfile::TempDir)> = std::sync::OnceLock::new();
    CELL.get_or_init(|| {
        let e = env();
        let b = two_entry_file(&e);
        (b, e._tmp)
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Tetszőleges bájtsor: soha nem pánikol, és legfeljebb H ≤ 371 536 bájtot foglal.
    #[test]
    fn v8_parser_never_panics(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = fuzz_parse_v8_header(&data);
        let mut prefixed = MAGIC.to_vec();
        prefixed.push(8);
        prefixed.extend_from_slice(&data);
        let mut c = Counting { data: &prefixed, pos: 0 };
        if let Ok(h) = read_v8_header(&mut c) {
            prop_assert!(h.bytes.len() <= V8_MAX_HEADER_BYTES && h.bytes.capacity() == h.bytes.len());
        }
    }

    /// Strukturált fejléc tetszőleges n, M, H értékkel: elfogadás csak a képlet pontos teljesülésekor.
    #[test]
    fn v8_parser_length_rules(n in 0u16..300, m in 0u32..70_000, h in 0u32..400_000, flags in 0u8..2) {
        let mut b = MAGIC.to_vec();
        b.push(8);
        b.extend_from_slice(&h.to_be_bytes());
        let mut fixed = vec![0u8; 64];
        fixed[..8].copy_from_slice(b"2BHDRv8\0");
        fixed[8] = 1;
        fixed[9] = flags;
        fixed[10..14].copy_from_slice(&(CHUNK_SIZE as u32).to_be_bytes());
        fixed[14..16].copy_from_slice(&n.to_be_bytes());
        fixed[60..64].copy_from_slice(&m.to_be_bytes());
        b.extend_from_slice(&fixed);
        let (ok, used) = consumed_by_parser(&b);
        // Nincs elég adat a teljes fejléchez, ezért soha nem fogad el; de a hosszmező alapján soha
        // nem olvas a fix 64 bájton túl, ha a szabályok nem teljesülnek.
        prop_assert!(!ok);
        let formula = 64 + m as usize + 1197 * n as usize;
        let rules = flags == 0 && (1..=256).contains(&n) && (528..=65_040).contains(&m) && (m - 16).is_multiple_of(512)
            && h as usize == formula;
        if !rules {
            prop_assert!(used <= 13 + 64);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Egy érvényes fájl fejlécének bármely egybájtos módosítása elbukik (parser, AEAD vagy aláírás), kimenet nélkül.
    #[test]
    fn any_header_byte_change_is_rejected(pos in 0usize..1_000_000, x in 1u8..=255) {
        let (good, _) = shared_valid_file();
        let at = pos % (13 + header_len(good));
        let e = env();
        let mut b = good.clone();
        b[at] ^= x;
        let f = e.isolate(&b);
        prop_assert!(e.dec_r(&f).is_err());
        only_input_left(&f);
    }
}

#[test]
fn own_contact_in_list_and_delete_original() {
    // A küldő saját névjegye a listában nem számít külön címzettnek (az include_self kezeli), és a
    // „titkosítás után az eredeti törlése” a v8 úton is csak a teljes ellenőrzés után töröl.
    let e = env();
    let f = fakes(64);
    let s_contact = fv::contact_for("me", own_public_bundle(&e.s_dev).unwrap());
    let mut contacts = fake_contacts(&f);
    contacts.push(s_contact.clone());
    contacts.push(s_contact);
    contacts.push(e.r_contact());
    let input = e.input(3000);
    let original = fs::read(&input).unwrap();
    let out = encrypt_for_contacts_to_with(&input, &e.s_dev, Credential::Unlocked(&e.s), &contacts, false, "S", true, true, None)
        .unwrap();
    assert!(!input.exists(), "the original is deleted after a verified write");
    assert_eq!(peek_file_version(&out).unwrap(), 8);
    assert_eq!(parse(&fs::read(&out).unwrap()).unwrap().n, 65, "own contact skipped, duplicates removed");
    assert!(e.dec_s(&out).is_err(), "S did not ask for its own entry");
    let o = e.dec_r(&out).unwrap();
    assert_eq!(fs::read(&o.path).unwrap(), original);
    // Hibás előkulcs-azonosító a küldőnél: nem hex, illetve csupa nulla.
    let mut t = fake_prekeys(&f[..1]).remove(0);
    for bad in ["zz".repeat(16), "0".repeat(32)] {
        t.prekey.id = bad;
        assert!(e.enc(&e.input(100), &[], false, std::slice::from_ref(&t)).is_err());
    }
}

// ───────────────────────── 3e-1 kiegészítés: a lefedettségi mérés hibaútjai ─────────────────────────

/// Az író közvetlen hívása az önellenőrzés nélkül (a rosszindulatú feladó fájljához).
fn enc_unverified(e: &Env, input: &Path, contacts: &[Contact]) -> Result<PathBuf> {
    let r = V8Recipients { contacts, include_self: false, prekeys: &[], group: None, directory_version: 0 };
    encrypt_v8_with(input, &e.s_dev, Credential::Unlocked(&e.s), &r, "S", false, false, Some(&e.dir()))
}

type MetaEdit = fn(&mut MetaV8);

/// A tesztelő horgok visszaállítása akkor is, ha a teszt elbukik.
struct HookReset;
impl Drop for HookReset {
    fn drop(&mut self) {
        TEST_META_EDIT.with(|c| c.set(None));
        TEST_META_GARBAGE.with(|c| c.set(false));
        TEST_PAD_BYTE.with(|c| c.set(0));
    }
}

fn dec_err_without_output(e: &Env, bytes: &[u8], needle: &str) {
    let f = e.isolate(bytes);
    let err = e.dec_r(&f).unwrap_err();
    assert!(format!("{err:#}").contains(needle), "{err:#} (expected: {needle})");
    only_input_left(&f);
}

#[test]
fn truncation_at_every_read_is_rejected_without_output() {
    let e = env();
    let good = two_entry_file(&e);
    let h = header_len(&good);
    // Fejléc: MAGIC, verzióbájt, hosszmező, rögzített rész, bejegyzések.
    rejects(&good[..0], "Not a supported");
    rejects(&good[..5], "Not a supported");
    rejects(&good[..8], "Not a supported");
    rejects(&good[..9], "Corrupt v8 header");
    rejects(&good[..11], "Corrupt v8 header");
    rejects(&good[..HB + 10], "Corrupt v8 header");
    rejects(&good[..HB + h - 1], "truncated inside the v8 header");
    // Törzs: hosszmezők, nonce, titkosított darab, záradék-MAGIC, Ed25519, ML-DSA.
    let t = good.len() - (8 + 64 + 3309);
    for (cut, needle) in [
        (HB + h + 4, "chunk 0 is missing"),
        (HB + h + 10, "truncated in chunk 0"),
        (HB + h + 30, "truncated in chunk 0"),
        (t, "signature trailer is missing"),
        (t + 4, "signature trailer is missing"),
        (t + 8 + 10, "truncated in the signature trailer"),
        (t + 8 + 64 + 10, "truncated in the signature trailer"),
    ] {
        dec_err_without_output(&e, &good[..cut], needle);
    }
}

#[test]
fn low_order_ephemeral_keys_open_nothing() {
    // Alacsony rendű X25519 pont (0 és 1) a bejegyzésben: a parser átengedi (ismétlődés nincs), de a
    // próbadekódolás egyiket sem nyitja ki, és nem marad kimenet.
    let e = env();
    let mut b = two_entry_file(&e);
    for (i, first) in [(0usize, 0u8), (1, 1u8)] {
        let o = entry_off(&b, i) + 17;
        b[o..o + 32].fill(0);
        b[o] = first;
    }
    assert!(parse(&b).is_ok(), "the parser does not decide about key validity");
    dec_err_without_output(&e, &b, "not addressed to this identity");
}

#[test]
fn malicious_signed_sender_metadata_is_rejected_without_output() {
    // Egy érvényesen aláíró, de rosszindulatú feladó: a metaadat és a kitöltés hibái is elutasítva,
    // a félig visszafejtett ideiglenes fájl sem marad meg.
    let e = env();
    let _reset = HookReset;
    let input = e.input(5000);
    let r = [e.r_contact()];

    TEST_META_GARBAGE.with(|c| c.set(true));
    let f = enc_unverified(&e, &input, &r).unwrap();
    TEST_META_GARBAGE.with(|c| c.set(false));
    dec_err_without_output(&e, &fs::read(&f).unwrap(), "Corrupt metadata");

    let edits: [(&str, MetaEdit); 6] = [
        ("padded_len", |m| m.padded_len += 1),
        ("chunk_count", |m| m.chunk_count += 1),
        ("file_len too large", |m| m.file_len = V6_MAX_FILE_LEN + 1),
        ("sender_name", |m| m.sender_name = " S\u{7}".into()),
        (
            "group id",
            |m| m.group = Some(GroupRefV8 { id: "nem-hex".into(), name: "X".into(), groups_version: 1 }),
        ),
        (
            "group name",
            |m| m.group = Some(GroupRefV8 { id: random_hex_id(), name: String::new(), groups_version: 1 }),
        ),
    ];
    for (name, edit) in edits {
        TEST_META_EDIT.with(|c| c.set(Some(edit)));
        let f = enc_unverified(&e, &input, &r).unwrap_or_else(|err| panic!("{name}: {err:#}"));
        TEST_META_EDIT.with(|c| c.set(None));
        let f = e.isolate(&fs::read(&f).unwrap());
        let err = e.dec_r(&f).unwrap_err();
        assert!(format!("{err:#}").contains("Inconsistent metadata"), "{name}: {err:#}");
        only_input_left(&f);
    }

    // Nem nulla kitöltés (5000 bájt → a kitöltött hossz nagyobb): az utolsó darab után derül ki.
    assert!(padded_length(5000) > 5000);
    TEST_PAD_BYTE.with(|c| c.set(0x5a));
    let f = enc_unverified(&e, &input, &r).unwrap();
    // Az író saját ellenőrzése ugyanezt elkapja: önellenőrzéssel nem marad kimenet.
    let out_dir = e.dir();
    let rr = V8Recipients { contacts: &r, include_self: false, prekeys: &[], group: None, directory_version: 0 };
    let err = encrypt_v8_with(&input, &e.s_dev, Credential::Unlocked(&e.s), &rr, "S", false, true, Some(&out_dir)).unwrap_err();
    assert!(format!("{err:#}").contains("Corrupt padding"), "{err:#}");
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);
    TEST_PAD_BYTE.with(|c| c.set(0));
    dec_err_without_output(&e, &fs::read(&f).unwrap(), "Corrupt padding");
}

#[cfg(unix)]
#[test]
fn unwritable_output_directory_leaves_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let e = env();
    let good = two_entry_file(&e);
    let f = e.isolate(&good);
    let dir = f.parent().unwrap().to_path_buf();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    if fs::write(dir.join("probe"), b"x").is_ok() {
        // root alatt a jogosultság nem véd: ilyenkor a teszt nem mond semmit.
        let _ = fs::remove_file(dir.join("probe"));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        eprintln!("SKIPPED unwritable_output_directory_leaves_nothing (running as root)");
        return;
    }
    let res = e.dec_r(&f);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let err = res.unwrap_err();
    assert!(format!("{err:#}").contains("Cannot create"), "{err:#}");
    only_input_left(&f);
}

#[test]
fn low_order_recipient_key_is_refused_by_the_writer() {
    let e = env();
    let (mut b, _) = fv::fake_owner();
    b.x25519_b64 = B64.encode([0u8; 32]);
    let out_dir = e.dir();
    let c = [fv::contact_for("bad", b)];
    let r = V8Recipients { contacts: &c, include_self: false, prekeys: &[], group: None, directory_version: 0 };
    let err = encrypt_v8_with(&e.input(100), &e.s_dev, Credential::Unlocked(&e.s), &r, "S", false, true, Some(&out_dir))
        .unwrap_err();
    assert!(format!("{err:#}").contains("low-order"), "{err:#}");
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);
}

#[test]
fn needs_v8_is_false_for_a_malformed_bundle() {
    // Hibás bundle a listában: a v6 út adja a megszokott hibát, nem a v8.
    let e = env();
    let f = fakes(65);
    let mut contacts = fake_contacts(&f);
    assert!(needs_v8(&e.s_dev, &contacts, false));
    contacts[3].bundle.x25519_b64 = "nem base64!".into();
    assert!(contacts[3].bundle.fingerprint().is_err());
    assert!(!needs_v8(&e.s_dev, &contacts, false));
}

#[test]
fn known_sender_label_is_reported() {
    use crate::phase0_tests::{keystore_available, KEYSTORE_LOCK};
    // A névjegyfájl pecsétje a kulcstárat használja: kulcstár nélkül kihagyva.
    if !keystore_available() {
        return;
    }
    let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let e = env();
    let s_bundle = own_public_bundle(&e.s_dev).unwrap();
    super::save_contacts(&e.r_dev, &[fv::contact_for("Sanyi", s_bundle)]).unwrap();
    let f = e.enc(&e.input(700), &[e.r_contact()], false, &[]).unwrap();
    let o = decrypt_v6_with(&f, &e.r_dev, Credential::Unlocked(&e.r), SenderPolicy::ContactsOnly).unwrap();
    assert_eq!(o.sender.contact_label.as_deref(), Some("Sanyi"));
    assert_eq!(o.sender.claimed_name, "S");
}

#[test]
fn old_reader_paths_reject_v8_cleanly() {
    // A v6/v7 olvasó (`read_v6_header`, a 0.8.x óta változatlan) minden v8 vektorra tiszta hibát ad,
    // pánik és foglalás nélkül; ha valaki a verzióbájtot 6-ra vagy 7-re írja át, a bináris fejléc nem
    // JSON, és a teljes visszafejtés is kimenet nélkül áll meg.
    let e = env();
    let dir = v8_vectors_dir();
    for (name, _) in V8_PINNED.iter().filter(|(f, _)| f.ends_with(".2brecip")) {
        let bytes = fs::read(dir.join(name)).unwrap();
        assert_eq!(bytes[8], 8);
        let Err(err) = crate::sharing::read_v6_header(&mut &bytes[..]) else { panic!("{name} accepted as v6/v7") };
        assert_eq!(format!("{err:#}"), "This is not a v6/v7 file", "{name}");
        for v in [6u8, 7] {
            let mut b = bytes.clone();
            b[8] = v;
            let Err(err) = crate::sharing::read_v6_header(&mut &b[..]) else { panic!("{name} as v{v} accepted") };
            let msg = format!("{err:#}");
            assert!(msg.contains("Corrupt v6 header") || msg.contains("Invalid header size"), "{name} as v{v}: {msg}");
            let f = e.isolate(&b);
            assert!(e.dec_r(&f).is_err(), "{name} as v{v}");
            only_input_left(&f);
        }
    }
}

#[test]
fn prekey_vector_opens_once_and_the_prekey_is_erased() {
    // A rögzített v8-65 vektor (65 előkulcsos bejegyzés, előre-titkos): az első megnyitás után R
    // előkulcsa eltűnik a tárból, és a fájl másodszor már nem nyílik, kimenet nélkül.
    let dir = v8_vectors_dir();
    let fdir = fv::vectors_dir();
    let prekeys: fv::TestPrekeys =
        serde_json::from_slice(&fs::read(fdir.join("R").join(fv::PREKEYS_FILE)).unwrap()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let (dev, unlocked) = fv::device_from_fixture(&fdir, "R", root.path());
    let secret = fv::read_test_secret(&fdir, "R");
    for p in &prekeys.prekeys {
        fv::install_test_prekey(&dev, &secret, &p.id, &hex_decode(&p.secret_hex).unwrap());
    }
    let store = store_key(&secret);
    let ids_before: Vec<String> = prekeys.prekeys.iter().map(|p| p.id.clone()).filter(|id| load_prekey(&dev, &store, id).is_some()).collect();

    let input = fv::copy_input(&dir, "v8-65.2brecip", root.path());
    let h = read_v8_header(&mut File::open(&input).unwrap()).unwrap();
    assert!(h.all_prekey());
    let o = decrypt_v6_with(&input, &dev, Credential::Unlocked(&unlocked), SenderPolicy::AcceptUnknown).unwrap();
    assert!(o.forward_secret && o.key_erased);
    let used: Vec<&String> = ids_before.iter().filter(|id| load_prekey(&dev, &store, id).is_none()).collect();
    assert_eq!(used.len(), 1, "exactly the one prekey of this file is erased");
    let used = used[0].clone();
    assert!(h.entries().any(|en| hex_encode(&en[1..17]) == used), "the erased prekey is the one named in the file");

    let again_dir = tempfile::tempdir().unwrap();
    let again = fv::copy_input(&dir, "v8-65.2brecip", again_dir.path());
    let err = decrypt_v6_with(&again, &dev, Credential::Unlocked(&unlocked), SenderPolicy::AcceptUnknown).unwrap_err();
    assert!(format!("{err:#}").contains("one-time key is gone"), "{err:#}");
    only_input_left(&again);
}

#[test]
fn locally_revoked_recipient_gets_no_entry_in_v8() {
    // A címzett visszavonta a saját identitását, a küldő ezt importálta: a v8 út (65 címzett, tartós és
    // előkulcsos is) semmit nem titkosít, nem marad kimenet, és a hiba megnevezi a visszavont identitást.
    use crate::phase0_tests::{keystore_available, KEYSTORE_LOCK};
    if !keystore_available() {
        return; // a visszavonási lista pecsétje a kulcstárat használja
    }
    let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let e = env();
    let rev = e.dir().join("R.2brevoke");
    super::export_revocation_with(&e.r_dev, Credential::Unlocked(&e.r), "laptop stolen", &rev).unwrap();
    let (v, _) = super::import_revocation(&e.s_dev, &rev).unwrap();
    let r_fp = e.r_bundle.fingerprint().unwrap();
    assert_eq!(v.fingerprint, r_fp);
    let f = fakes(64);
    let input = e.input(2000);
    let check = |res: Result<PathBuf>, out_dir: &Path| {
        let msg = format!("{:#}", res.unwrap_err());
        assert!(msg.contains("has been revoked by its owner") && msg.contains(&r_fp[..8]), "{msg}");
        assert!(msg.contains("laptop stolen"), "the sender sees the owner's reason: {msg}");
        assert_eq!(fs::read_dir(out_dir).unwrap().count(), 0, "no file, no entry for anybody");
    };
    // Tartós bejegyzések: a szokásos belépési pont (65 → v8) és a v8 író közvetlenül.
    let mut contacts = fake_contacts(&f);
    contacts.push(e.r_contact());
    assert!(needs_v8(&e.s_dev, &contacts, false));
    let out = e.dir();
    check(
        encrypt_for_contacts_to_with(&input, &e.s_dev, Credential::Unlocked(&e.s), &contacts, false, "S", false, true, Some(&out)),
        &out,
    );
    let out = e.dir();
    let r = V8Recipients { contacts: &contacts, include_self: false, prekeys: &[], group: None, directory_version: 0 };
    check(encrypt_v8_with(&input, &e.s_dev, Credential::Unlocked(&e.s), &r, "S", false, true, Some(&out)), &out);
    // Előkulcsos bejegyzések (65 → v8): a visszavont identitás előkulcsa sem kap bejegyzést.
    let mut targets = fake_prekeys(&f);
    targets.push(e.r_prekey());
    let out = e.dir();
    check(encrypt_forward_secret_with(&input, &e.s_dev, Credential::Unlocked(&e.s), &targets, "S", true, Some(&out)), &out);
    // A visszavont címzett nélkül a küldés megy, és R-nek nincs bejegyzése.
    let ok = e.enc(&input, &fake_contacts(&f), false, &[]).unwrap();
    assert_eq!(parse(&fs::read(&ok).unwrap()).unwrap().n, 64);
    assert!(e.dec_r(&ok).is_err());
}

// ───────────────────────── 3e-2: csoportos küldés (4d) ─────────────────────────

/// Egy feloldott csoport kézzel (a feloldást a `mailbox` tesztjei fedik): a tagok eszközei a
/// megadott névjegyek, sorban `per_member` eszközönként.
fn resolution(name: &str, contacts: Vec<Contact>, per_member: &[usize], own_other: usize) -> crate::mailbox::GroupResolution {
    let members = per_member
        .iter()
        .enumerate()
        .map(|(i, d)| crate::mailbox::GroupMember { name: format!("Tag {i:03}"), devices: *d })
        .collect();
    crate::mailbox::GroupResolution {
        group: GroupRefV8 { id: random_hex_id(), name: name.to_string(), groups_version: 42 },
        directory_version: 7,
        members,
        recipients: contacts,
        own_other_devices: own_other,
        skipped: vec!["Kiss Ádám (disabled)".to_string()],
        sender_is_member: true,
        stale: false,
    }
}

#[test]
fn group_send_256_goes_257_is_refused_with_the_real_numbers() {
    let e = env();
    let f = fakes(256);
    let input = e.input(3000);
    let send = |g: &crate::mailbox::GroupResolution, include_self: bool| {
        crate::mailbox::send_to_group_with(
            &input,
            &e.s_dev,
            Credential::Unlocked(&e.s),
            g,
            include_self,
            "S",
            true,
            crate::mailbox::ForwardSecrecy::Off,
            &mut |_, _, _| {},
            &AtomicBool::new(false),
        )
    };
    let copies = || {
        fs::read_dir(input.parent().unwrap())
            .unwrap()
            .filter(|d| d.as_ref().unwrap().file_name().to_string_lossy().ends_with(".2brecip"))
            .count()
    };

    // ── 257: semmi nem titkosítódik, nincs kimenet és nincs ideiglenes fájl ──
    let g257 = resolution("Pénzügy", fake_contacts(&f), &[128, 128], 0);
    let err = format!("{:#}", send(&g257, true).unwrap_err());
    assert!(err.contains("257 recipients") && err.contains("at most 256") && err.contains("Nothing was sent"), "{err}");
    assert!(err.contains("with your own copy that makes 257"), "{err}");
    assert_eq!(copies(), 0);
    let outbox = e.s_dev.join("outbox");
    assert!(!outbox.exists() || fs::read_dir(&outbox).unwrap().next().is_none(), "no staged file");
    assert!(input.exists(), "the original stays");

    // ── 256 (255 tag-eszköz + a saját példány): megy, v8, a csoport és a változatok a metaadatban ──
    let g256 = resolution("Pénzügy", fake_contacts(&f[..255]), &[128, 127], 0);
    assert!(g256.too_many(true).is_none());
    let rep = send(&g256, true).unwrap();
    // postaláda nélküli címzettek: a helyi másolat marad, az eredeti nem törlődik (kihagyott tag is van)
    assert_eq!(rep.without_mailbox.len(), 255);
    assert!(!rep.original_deleted && input.exists());
    assert_eq!(rep.skipped_members, vec!["Kiss Ádám (disabled)".to_string()]);
    assert_eq!(rep.group.as_ref().map(|(g, d)| (g.name.as_str(), g.groups_version, *d)), Some(("Pénzügy", 42, 7)));
    let copy = rep.local_copy.unwrap();
    let h = parse(&fs::read(&copy).unwrap()).unwrap();
    assert_eq!(h.n, 256);
    let out = e.dec_s(&copy).unwrap();
    assert_eq!(out.group.as_ref().map(|g| (g.name.as_str(), g.id.as_str(), g.groups_version)), Some(("Pénzügy", g256.group.id.as_str(), 42)));
    assert_eq!(out.directory_version, 7);
    assert!(!out.forward_secret);
    fs::remove_file(&copy).unwrap();

    // ── 64 címzett alatt v6: a csoport neve nem kerül a fájlba (döntés c), a 0.8.x is olvassa ──
    let small = resolution("Jog", vec![e.r_contact()], &[1], 0);
    let rep = send(&small, true).unwrap();
    let copy = rep.local_copy.unwrap();
    assert_eq!(peek_file_version(&copy).unwrap(), 6, "v6 below 65 recipients");
    let out = e.dec_r(&copy).unwrap();
    assert_eq!((out.group, out.directory_version), (None, 0));
    fs::remove_file(&copy).unwrap();

    // ── üres csoport: nem küld ──
    let empty = resolution("Üres", vec![], &[], 0);
    assert!(format!("{:#}", send(&empty, false).unwrap_err()).contains("no member of the Üres group"));
}

#[test]
fn group_too_many_text_names_the_numbers_and_the_top_members() {
    // 4d: „A Pénzügy csoport 61 tagjának 271 eszköze van, a te másik 3 eszközöddel együtt 274 címzett.”
    let mut per: Vec<usize> = vec![5; 27];
    per.extend(vec![4; 34]);
    assert_eq!((per.len(), per.iter().sum::<usize>()), (61, 271));
    let g = resolution("Pénzügy", vec![fv::contact_for("x", fv::fake_owner().0); 274], &per, 3);
    let t = g.too_many(false).unwrap();
    assert!(
        t.starts_with(
            "The Pénzügy group's 61 member(s) have 271 device(s); with your 3 other device(s) that makes 274 recipients. \
             One file can go to at most 256 recipients. Nothing was sent."
        ),
        "{t}"
    );
    assert!(t.contains("Members with the most devices: Tag 000 (5), Tag 001 (5), Tag 002 (5)"), "{t}");
    // a saját példánnyal egy több
    assert!(g.too_many(true).unwrap().contains("and your own copy that makes 275 recipients"));
    // 256 pontosan: nincs hiba
    let ok = resolution("Kicsi", vec![fv::contact_for("x", fv::fake_owner().0); 256], &[256], 0);
    assert!(ok.too_many(false).is_none() && ok.too_many(true).is_some());
}
