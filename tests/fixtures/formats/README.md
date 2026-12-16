# Rögzített v5/v6/v7 tesztvektorok (3e-0)

> **NYILVÁNOS TESZTKULCSOK / PUBLIC TEST KEYS.** Az `R/` és `S/` alatti kulcsok (`TEST-ONLY-SECRET.hex`,
> `TEST-ONLY-PREKEYS.json`) szándékosan nyilvánosak, csak ezekhez a vektorokhoz készültek, és valódi adatra
> **soha** nem használhatók. A `.gitleaks.toml` csak erre a mappára ad engedélyt.

A fájlokat a v8 formátum (3e) munkája **előtt**, a 0.8.5 utáni kóddal (`main`, 2026-12-14) állítottuk elő egyszer, a
`generate_format_vectors` teszttel (`src/format_vectors_tests.rs`, valódi kulcstár és `TWOBSECRET_WRITE_VECTORS=1`
kell). A `frozen_format_vectors_still_decrypt` teszt kulcstár nélkül, a meglévő publikus visszafejtőkön át fejti
vissza őket, és bizonyítja, hogy a v5/v6/v7 olvasása változatlan maradt.

| Fájl | Formátum | Címzettek | Megnyitja |
|---|---|---|---|
| `v5-1.2brecip` | v5 | 1 | R |
| `v6-1.2brecip` | v6 | 1 | R |
| `v6-self.2brecip` | v6, `include_self` | 2 | R, S |
| `v6-64.2brecip` | v6 | 64 (R + 63 kitalált) | R |
| `v6-2chunks.2brecip` | v6, két darab (1 MiB + 1 bájt) | 1 | R |
| `v7-1.2brecip` | v7, előkulcsos | 1 | R |
| `v7-64.2brecip` | v7, előkulcsos | 64 (R + 63 kitalált) | R |

A feladó minden v6/v7 fájlnál S („TEST VECTOR SENDER S”). A `manifest.json` a várt nyílt szöveg hosszát és SHA-256-ját,
a feladó ujjlenyomatát és a slotok számát tartalmazza. Az `identity.json` fájlokban a csomagolt titkos kulcs helyén
csak egy jelölő szöveg áll.

**Szabály:** ezek a fájlok nem módosíthatók és nem generálhatók újra. Minden fájl SHA-256-ja a tesztben
(`PINNED`) van rögzítve, és a teszt új fájlt sem enged meg ebben a mappában (a README kivételével).
