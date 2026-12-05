#![no_main]
use libfuzzer_sys::fuzz_target;
use twobsecret::proto;

// A szerver- és kliensprotokoll elemzői hálózatról érkező, hibás vagy rosszindulatú adatra.
fuzz_target!(|data: &[u8]| {
    let _ = proto::read_json::<_, proto::Request>(&mut &data[..]);
    let _ = proto::read_json::<_, proto::Response>(&mut &data[..]);
    let _ = proto::read_json::<_, serde_json::Value>(&mut &data[..]);
    let mut r = &data[..];
    if let Ok(len) = proto::read_body_len(&mut r) {
        let _ = proto::read_body(&mut r, len, 1 << 20);
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = proto::hex_decode(s);
        let _ = proto::is_hex_id(s);
        let _ = proto::decode_token_b64url(s);
        let _ = proto::decode_hash_b64(s);
        let _ = proto::validate_addr(s);
        let _ = proto::validate_pins(&[s.to_string()]);
    }
});
