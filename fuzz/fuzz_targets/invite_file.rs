#![no_main]
use libfuzzer_sys::fuzz_target;

// Meghívó- és visszavonási fájl beolvasása: idegen fájlból jön, ezért semmilyen bemenettől
// nem pánikolhat, és csak érvényes aláírással fogadhat el bármit.
fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f.bin");
    std::fs::write(&path, data).unwrap();
    let _ = twobsecret::read_invite(&path);
    let _ = twobsecret::read_revocation(&path);
});
