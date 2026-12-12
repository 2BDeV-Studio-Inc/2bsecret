#![no_main]
use libfuzzer_sys::fuzz_target;
use twobsecret::org::{self, SignedCert, TrustAnchor};

// Vállalati mód: a pillanatkép, a tanúsítványok, az identitás-igénylés és a DirGet válasza a
// hálózatról jön (rosszindulatú szerver vagy dolgozó). Semmilyen bemenettől nem pánikolhat, és
// olyan gyökér aláírása nélkül, amit senki nem ismer, semmit nem fogadhat el.
fuzz_target!(|data: &[u8]| {
    if data.len() > 1024 * 1024 {
        return;
    }
    let anchor = TrustAnchor { org_id: None, roots: vec!["0".repeat(64)] };
    assert!(org::verify_snapshot(data, &anchor, 1_800_000_000).is_err());
    let _ = org::peek_snapshot(data);
    if let Ok(c) = org::IdentityClaim::parse(data) {
        let _ = c.verify();
    }
    // DirGet válasz: tanúsítványlista, gyökér nélkül soha nem érvényes.
    if let Ok(certs) = serde_json::from_slice::<Vec<SignedCert>>(data) {
        for sc in certs.iter().take(16) {
            assert!(org::verify_cert(sc, &[], &"0".repeat(64), 1_800_000_000, &Default::default()).is_err());
        }
    }
});
