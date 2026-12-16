#![no_main]
use libfuzzer_sys::fuzz_target;
use twobsecret::org::groups;

// 3e-2: az aláírt csoportlista a hálózatról (rosszindulatú szerver) és a szerver lemezéről jön.
// Semmilyen bemenettől nem pánikolhat, és olyan gyökér aláírása nélkül, amit senki nem ismer,
// semmit nem fogadhat el. A szerkesztő függvények (lista, változások) sem pánikolhatnak.
fuzz_target!(|data: &[u8]| {
    if data.len() as u64 > groups::MAX_GROUPS_BYTES + 1024 {
        return;
    }
    assert!(!groups::fuzz_verify_groups(data));
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = groups::clean_group_name(s);
    }
});
