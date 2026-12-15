#![no_main]
use libfuzzer_sys::fuzz_target;

// 3e-1: tetszőleges bájtsor v8 fájl elejeként (MAGIC ‖ 0x08 ‖ H ‖ fejléc). Soha nem pánikolhat, és a
// fejlécnek csak a képlet szerinti, legfeljebb 371 536 bájtot foglalhat. A bemenet elé a MAGIC-ot és a
// verzióbájtot is tesszük, hogy a fuzzer a fejléc mélyebb részeit is elérje.
fuzz_target!(|data: &[u8]| {
    let _ = twobsecret::fuzz_parse_v8_header(data);
    let mut prefixed = b"2BRECIP\0\x08".to_vec();
    prefixed.extend_from_slice(data);
    let _ = twobsecret::fuzz_parse_v8_header(&prefixed);
});
