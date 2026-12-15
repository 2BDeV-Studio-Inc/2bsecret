# v8 tesztvektorok (3e-1)

NYILVÁNOS TESZTVEKTOROK. A küldő a `tests/fixtures/formats/S`, a címzett a `tests/fixtures/formats/R`
tesztidentitás (NYILVÁNOS TESZTKULCSOK); R előkulcsai a `formats/R/TEST-ONLY-PREKEYS.json`-ból. Ebben a
mappában nincs kulcs. A fájlokat soha ne generáld újra és ne szerkeszd: a `frozen_v8_vectors_decrypt`
teszt minden fájl SHA-256-ját a forráskódban tartja (`src/sharing_v8_tests.rs`).

| fájl | bejegyzés | ebből előkulcsos | megnyitja |
|---|---|---|---|
| v8-1 | 1 | 0 | R |
| v8-2 (2 chunk) | 2 | 1 (R) | R, S |
| v8-64 | 64 | 0 | R |
| v8-65 | 65 | 65 (előre-titkos) | R |
| v8-128 (csoport-hivatkozással) | 128 | 63 | R, S |
| v8-256 | 256 | 128 (R is) | R, S |
