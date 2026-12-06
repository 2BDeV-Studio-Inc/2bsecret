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
