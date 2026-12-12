#![no_main]
use libfuzzer_sys::fuzz_target;
use twobsecret::proto::TotpInfo;
use twobsecret::totp::{self, RecordKey, TotpRecord};

// 3a: a szerveren tárolt TOTP-rekord (lemezről), a beírt kód és a base32 titok (felhasználótól),
// valamint a TOTP-válasz (a hálózatról) semmilyen bemenettől nem pánikolhat. Egy rekord, amit nem
// ezzel a kulccsal titkosítottak, soha nem adhat titkot.
fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let key = RecordKey::derive(b"fuzz server key").unwrap();
    if let Ok(r) = TotpRecord::parse(data) {
        let _ = r.locked(1_800_000_000);
        // A bemenet nem tartalmazhat érvényes, ezzel a kulccsal készült rejtjelszöveget
        // (ahhoz a kulcsot kellene ismernie), ezért a titok nem nyitható ki.
        assert!(r.secret(&key, "00000000000000000000000000000000").is_err());
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = totp::normalize_code(s);
        let _ = totp::verify_code(b"12345678901234567890", s, 1_800_000_000, 0);
        let _ = totp::base32_decode(s);
    }
    let _ = serde_json::from_slice::<TotpInfo>(data);
});
