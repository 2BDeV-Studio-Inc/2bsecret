//! Az önfrissítés bizalmi horgonyai. EZEKET KELL BEÁLLÍTANOD a kiadás előtt.
//!
//! 1. Készíts kiadási kulcsot (egyszer, offline gépen):
//!        cargo run --release --bin twobsecret-release -- keygen --out release.key
//!    A parancs kiírja a két publikus kulcsot: másold ide a `UPDATE_KEYS` tömbbe.
//!    A `release.key` fájl a TITKOS kulcs: soha ne kerüljön a GitHubra vagy a CDN-re.
//! 2. Állítsd be a jegyzék címét (`DEFAULT_UPDATE_URL`): a CDN-en lévő `latest.json`.
//!
//! Amíg a `UPDATE_KEYS` üres, a program az ellenőrzést megtagadja („updates are not
//! configured"): aláírás nélkül nem fogad el semmilyen frissítést.

/// Az aláírt frissítési jegyzék helye (csak HTTPS).
pub const DEFAULT_UPDATE_URL: &str = "https://cdn.2bdevon.top/2bsecret/latest.json";

/// Elfogadott kiadási kulcsok: (Ed25519 publikus kulcs base64, ML-DSA-65 publikus kulcs base64).
/// Több bejegyzés kulcscserét tesz lehetővé; egy jegyzék akkor érvényes, ha BÁRMELYIK
/// bejegyzéssel mindkét aláírása (Ed25519 ÉS ML-DSA) hibátlan.
pub const UPDATE_KEYS: &[(&str, &str)] = &[(
    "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",
)];
