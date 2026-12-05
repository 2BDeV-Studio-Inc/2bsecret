#![no_main]
use libfuzzer_sys::fuzz_target;

// Tetszőleges bájtsor v6/v7 fájlfejlécként: soha nem pánikolhat, nem allokálhat korlátlanul.
fuzz_target!(|data: &[u8]| {
    let _ = twobsecret::fuzz_parse_v6_header(data);
});
