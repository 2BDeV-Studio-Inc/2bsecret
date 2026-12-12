#![no_main]
use libfuzzer_sys::fuzz_target;
use twobsecret::pin::{check_pin_rules, PinFile, PinState};

// 3b: a PIN-burok és a számláló fájlja (lemezről), valamint a beírt PIN semmilyen bemenettől
// nem pánikolhat.
fuzz_target!(|data: &[u8]| {
    let _ = PinFile::parse(data);
    let _ = PinState::parse(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = check_pin_rules(s);
    }
});
