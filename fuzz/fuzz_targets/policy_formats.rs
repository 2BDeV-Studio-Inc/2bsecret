#![no_main]
use libfuzzer_sys::fuzz_target;
use twobsecret::org::policy::{self, PolicySettings};
use twobsecret::org::TrustAnchor;

// 3c: az aláírt házirend a hálózatról (rosszindulatú szerver) és a szerver lemezéről jön. Semmilyen
// bemenettől nem pánikolhat, és olyan gyökér aláírása nélkül, amit senki nem ismer, semmit nem
// fogadhat el. A `kulcs=érték` beállítás (parancssor) sem pánikolhat.
fuzz_target!(|data: &[u8]| {
    if data.len() > 128 * 1024 {
        return;
    }
    let anchor = TrustAnchor { org_id: Some("0".repeat(64)), roots: vec!["0".repeat(64)] };
    assert!(policy::verify_policy(data, &anchor, 1_800_000_000).is_err());
    let _ = policy::peek_policy_version(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = policy::parse_client_version(s);
        let _ = policy::client_older_than(s, "0.9.0");
        if let Some((k, v)) = s.split_once('=') {
            let mut p = PolicySettings::initial();
            if p.set_field(k, v).is_ok() {
                let _ = p.validate();
                let _ = p.changes_from(Some(&PolicySettings::initial()));
            }
        }
    }
    if let Ok(p) = serde_json::from_slice::<PolicySettings>(data) {
        let _ = p.validate();
        let _ = p.describe();
    }
});
