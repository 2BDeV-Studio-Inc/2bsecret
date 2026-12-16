#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use twobsecret::org::{self, OrgSigner};
use twobsecret::proto::{self, AdminImportBody, AdminPublishInputs, AdminSignedDocs, Request};
use twobsecret::server::org::{build_publication, DirectoryMode};

// 3d-2: a távoli admin új formátumai. Az `AdminPublishInputs` a szervertől jön (a panel ebből tervez
// és ír alá), az `AdminSignedDocs` a panelről a szerverre. Egyik sem pánikolhat; a szigorú mód nem
// fogadhat el olyan kiadott könyvtárat, amit nem ez a kulcs írt alá, és a feltöltött dokumentum
// nem ellenőrződhet egy ismeretlen gyökérrel. 3f-2a: az `AdminStaffImport` kérés (a szerver a neveket
// ugyanazzal a kóddal ellenőrzi, mint a helyi import) és a válasza (`AdminImportBody`, a panel olvassa).
fn signer() -> &'static OrgSigner {
    static S: OnceLock<OrgSigner> = OnceLock::new();
    S.get_or_init(|| {
        let pw = b"fuzz organisation password, long enough 1";
        org::unlock_org_key(&org::create_org_key(pw).unwrap(), pw).unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = proto::decode_b64url(s, 1 << 16);
    }
    if let Ok(docs) = serde_json::from_slice::<AdminSignedDocs>(data) {
        for b in [docs.directory_b64.as_deref(), docs.policy_b64.as_deref()].into_iter().flatten() {
            if let Ok(bytes) = proto::decode_b64url(b, org::MAX_DIRECTORY_BYTES) {
                let anchor = org::TrustAnchor { org_id: None, roots: vec!["0".repeat(64)] };
                assert!(org::verify_snapshot(&bytes, &anchor, 1_800_000_000).is_err());
                assert!(org::policy::verify_policy(&bytes, &anchor, 1_800_000_000).is_err());
            }
        }
    }
    if let Ok(Request::AdminStaffImport { names, .. }) = serde_json::from_slice::<Request>(data) {
        if let Ok(rows) = twobsecret::server::staff::csv_import::check_batch_names(&names) {
            assert!(!rows.is_empty() && rows.len() <= proto::MAX_IMPORT_NAMES && rows.len() == names.len());
            for (i, (pos, name)) in rows.iter().enumerate() {
                assert_eq!(*pos, i + 1);
                assert!(!name.is_empty() && name.chars().count() <= 64 && !name.chars().any(char::is_control));
            }
        }
    }
    if let Ok(body) = serde_json::from_slice::<AdminImportBody>(data) {
        let _ = serde_json::to_vec(&body).unwrap();
    }
    if let Ok(inputs) = serde_json::from_slice::<AdminPublishInputs>(data) {
        if inputs.devices.len() > 64 {
            return;
        }
        let now = 1_800_000_000;
        let strict = build_publication(signer(), &inputs, now, DirectoryMode::Always, None, true);
        if inputs.directory_b64.is_some() {
            // a fuzzer nem tud ezzel a (véletlen) kulccsal aláírt könyvtárat előállítani: szigorúan hiba
            assert!(strict.is_err());
        }
        let _ = build_publication(signer(), &inputs, now, DirectoryMode::IfPublished, None, false);
    }
});
