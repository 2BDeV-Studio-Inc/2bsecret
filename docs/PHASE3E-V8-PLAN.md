# 3e: csoportok és a v8 fájlformátum, bájtszintű terv (jóváhagyásra)

Állapot: **jóváhagyva 2026-12-14** a tulajdonos kiegészítéseivel (lásd 0. szakasz). Munka a `phase3e` ágon, a
sorrend 3e-0 → 3e-1 → 3e-2 → 3e-3, mindegyik után megállás és jelentés. Alap: `docs/PHASE3-PLAN.md`
3e és 3f része, valamint a mostani kód: `src/sharing.rs` (v6/v7), `src/prekey.rs` (v7 előkulcsok), `src/lib.rs` (v5),
`src/mailbox.rs` (küldés), `src/org_policy.rs` (aláírt dokumentum mintája), `src/server_staff.rs` és `src/server_admin.rs`
(korlátok, kvóta). A v5/v6/v7 kódját ehhez a tervhez csak olvastam, nem módosítottam.

## 0. A tulajdonos döntései (2026-12-14)

* **(a), (b), (c) elfogadva.** A felület soha nem nevezi előre-titkosnak a fájlt, ha nem minden címzett kapott
  előkulcsot (4a). A (b) időmérése a 3e-1 elején történik. A kis címzettszámú v8 fájl olvasására külön teszt kell (7.3).
* **(d) javítva:** nincs csendes csonkítás. Ha a tagok eszközei 256-nál több címzettet adnának, a küldés érthető
  hibával, a tényleges számokkal áll le, és az eszközszám küldés előtt látható (4d).
* **(e) elfogadva:** a kötegelt `FetchPrekeys` a 3e-2 része. A szerveroldali szétosztás a 3e-3, külön megállási pont,
  és bekerül a `docs/SCALING.md` „Megosztott állapot” táblájába. Addig küldés előtt látszik a teljes feltöltési
  mennyiség, nagy összegnél megerősítés kell, és a `max_file_mb` érvényesül (4e).
* **3e-0:** előre generált v5/v6/v7 fájlok egyértelműen megjelölt tesztkulcsokkal, gitleaks-engedélyezéssel (7.1).
* **3f:** egy importmenethez elég egy TOTP-kód az 5 perces ablakban, lejáratkor új kell. Ha a szerver elfogadott egy
  köteget, de a kódfájl írása megszakadt, az import megmondja, kinek kell új kód (8.3).
* **f1, f2 (2026-12-15):** mindkettőnél az (i) változat (8.4).
* **3e-1 (2026-12-15):** előbb gitleaks külön commitban (Docker, csak olvasható repó, digesttel rögzített image,
  CI), az időmérés eredménye a 3.3-ba kerül, a fejléc felső korlátja pontosan 371 536 bájt (3.1).

A 4. szakasz a **nyitott döntéseket** sorolja fel. Ezekben javaslatot teszek, de a döntés a tulajdonosé. A terv
többi része a javasolt változatot írja le, és jelzi, hol függ egy döntéstől.

---

## 1. Kiinduló helyzet (a kódból)

| Tény | Hol | Következmény a v8-ra |
|---|---|---|
| A v6/v7 fejléce JSON, base64 mezőkkel, legfeljebb 1 MiB (`V6_MAX_HEADER_BYTES`) | `sharing.rs` 45, `read_v6_header` | egy JSON-slot kb. 1640 bájt. A v8 bináris lesz (2. szakasz). |
| `MAX_RECIPIENTS = 64`, az olvasó is ellenőrzi | `sharing.rs` 42, 2331 | változatlan marad, a v8-nak saját korlátja lesz |
| A v6 címzett **próbadekódolással** keresi a saját slotját (minden slotra X25519 + ML-KEM dekapszuláció + AEAD) | `decrypt_v6_with` | a v8-nál ennek a költségét kell megmérni (3.3) |
| A v7 slot hordozza a `prekey_id`-t, és a címzett csak a nála meglévő azonosítójú slotokat próbálja | `open_prekey_slots` | a v8 előkulcs-bejegyzése ugyanígy működik |
| Az aláírt üzenet: verziónkénti tartomány ‖ fejléc-SHA-256 ‖ a chunk-rekordok láncolt hash-e. A záradék `2BSIGv6\0` ‖ Ed25519(64) ‖ ML-DSA-65(3309). | `v6_signed_message` | a v8 ugyanezt a sémát használja, új tartománnyal |
| A régi (0.8.x) kliens a 6-os és 7-es verzión kívül mindent a v3–v5 olvasónak ad, és az ismeretlen verziót elutasítja („Unsupported file version 8; only v3, v4 and v5 are supported”) | `lib.rs` 2307, 2353 | a v8 fájl a régi kliensnél hibát ad, nem fejtődik vissza félig. Ez fail-closed, de a szöveg nem mondja, hogy frissíteni kell. |
| A küldés a **teljes titkosított fájlt minden címzett postaládájába külön feltölti**, és minden előkulcs-lekérés új TLS-kapcsolat | `send_via_server_opts_with`, `fetch_prekey_as` | 256 címzettnél ez a valódi költség, nem a kriptográfia (4e döntés) |
| A letiltott dolgozó postaládája úgy viselkedik, mintha nem létezne (a feltöltés elbukik) | `server.rs` `load_mailbox` | a küldés közben letiltott tagnak a kézbesítés elbukik (6. szakasz) |
| `MAX_STAFF = 500`, `MAX_DEVICES = 5`, legfeljebb 256 nyitott dolgozói kód, admin kvóta 120 művelet / 10 perc | `server_staff.rs`, `server_admin.rs` | ezek a 3f korlátai (8. szakasz) |
| A repóban **nincsenek rögzített v5/v6/v7 tesztvektor-fájlok**: minden teszt friss, véletlen kulcsokkal titkosít és fejt vissza | `src/`, `tests/` | az érintetlenség bizonyításához előbb rögzíteni kell őket, a v8 kód előtt (7.1) |

A `docs/PHASE3-PLAN.md` 3e része „1 MiB metaadat-korlátot” írt, mert a slotok kb. 1,2 KiB-osak. Ez pontatlan: a slotok
nem a lezárt metaadatban vannak, hanem mellette. A v8-ban a metaadat-korlát marad 64 KiB, a fejléc korlátja külön
szám (3.1).

---

## 2. A v8 fájl bájtszintű felépítése

Minden egész szám **előjel nélküli, big-endian**. Minden mező kötött hosszú, kivéve a lezárt metaadatot (`M`), amelynek
hosszát a fejléc megadja. A fejléc bináris: nincs JSON, nincs base64, nincs opcionális mező.

### 2.1 A fájl

| Eltolás | Hossz | Mező | Szabály |
|---|---|---|---|
| 0 | 8 | `MAGIC` = `2BRECIP\0` | ugyanaz, mint v3–v7 |
| 8 | 1 | verzió = `0x08` | |
| 9 | 4 | `H` = a fejléc hossza (u32) | `H` = 64 + `M` + 1197 · `n` **pontosan**, és `H` ≤ `V8_MAX_HEADER_BYTES` |
| 13 | `H` | fejléc (2.2) | a SHA-256-ja a `header_digest` |
| 13 + `H` | … | chunk-rekordok | **bájtra ugyanaz, mint a v6-ban**: `plain_len` u32 ‖ `cipher_len` u32 ‖ nonce(12) = `nonce_from_index(i)` ‖ rejtjelszöveg. AAD = `header_digest` ‖ i (u64) ‖ utolsó-e (1). |
| vége | 8 + 64 + 3309 | záradék | `2BSIGv8\0` ‖ Ed25519 ‖ ML-DSA-65. Utána nem lehet több bájt. |

A tartalom titkosítása (AES-256-GCM-SIV, 1 MiB-os darabok, Padmé-párnázás, legalább 4096 bájt) változatlan, a
`process_v6_body` logikájával azonos. A v8 saját példányt kap belőle, nem a v6-ét hívja (7.1).

### 2.2 A fejléc

| Eltolás | Hossz | Mező | Szabály |
|---|---|---|---|
| 0 | 8 | `2BHDRv8\0` | a fejléc saját bűvös szava, a `header_digest` része |
| 8 | 1 | `suite` = `0x01` | 0x01 = AES-256-GCM-SIV, X25519 + ML-KEM-768, HKDF-SHA256, Ed25519 + ML-DSA-65. Más érték: elutasítás. |
| 9 | 1 | `flags` = `0x00` | minden más érték: elutasítás (tartalék a jövőnek, új verzió nélkül nem használható) |
| 10 | 4 | `chunk_size` = `0x00100000` | csak 1 MiB |
| 14 | 2 | `n` = bejegyzések száma (u16) | 1 ≤ `n` ≤ 256 (a küldő szabálya a 4c döntéstől függ) |
| 16 | 32 | `key_commit` | HKDF(fájlkulcs, `2BSecret v8 key commitment`) |
| 48 | 12 | `meta_nonce` | |
| 60 | 4 | `M` = a lezárt metaadat hossza (u32) | 528 ≤ `M` ≤ 65 040 és (`M` − 16) mod 512 = 0 |
| 64 | `M` | `meta_sealed` | AES-256-GCM-SIV(metakulcs, AAD = `2BSecret v8 meta\0` ‖ `key_commit`) |
| 64 + `M` | 1197 · `n` | címzett-bejegyzések (2.3) | |

### 2.3 A címzett-bejegyzés (pontosan 1197 bájt, mindkét típusnál)

| Eltolás | Hossz | Mező | Szabály |
|---|---|---|---|
| 0 | 1 | `kind` | `0x01` = tartós hibrid kulcs (mint a v6), `0x02` = egyszer használatos előkulcs (mint a v7). Más érték: elutasítás. |
| 1 | 16 | `prekey_id` | `0x01`-nél csupa nulla. `0x02`-nél a v7-es 32 jegyű hex azonosító nyers 16 bájtja, nem lehet csupa nulla. |
| 17 | 32 | `eph` | X25519 efemer publikus kulcs |
| 49 | 1088 | `kem_ct` | ML-KEM-768 rejtjelszöveg |
| 1137 | 12 | `nonce` | |
| 1149 | 48 | `wrapped` | AES-256-GCM-SIV(slotkulcs, fájlkulcs 32 bájt) + 16 bájtos címke |

A két típus azonos hosszú, ezért a fejléc hossza csak `n`-től és `M`-től függ, és a parser egyetlen képlettel ellenőrzi.
Egy fájlban mindkét típus szerepelhet (4a döntés). További kanonikussági szabályok, amelyek megsértése elutasítást
jelent: két bejegyzésben nem lehet azonos `eph`, és két `0x02` bejegyzésben nem lehet azonos `prekey_id`. A
bejegyzések sorrendje véletlen, ahogy a v6-ban (`shuffle`).

### 2.4 Kulcslevezetés (új tartományok, a v6/v7 állandói érintetlenek)

* Slotkulcs: ugyanaz a szerkezet, mint a `seal_slot_generic`: `salt = eph ‖ kem_ct ‖ címzett_x ‖ SHA-256(címzett_ek) ‖
  extra`, `HKDF(salt, x_shared ‖ kem_shared)`. A v8 tartományai:
  * `0x01`: info `2BSecret v8 static slot key`, AAD-előtag `2BSecret v8 static slot\0`, extra = üres;
  * `0x02`: info `2BSecret v8 prekey slot key`, AAD-előtag `2BSecret v8 prekey slot\0`, extra = `lp(címzett_fp) ‖
    lp(prekey_id hex)` (mint a v7 `slot_extra`).
  * Az AAD a v8-ban kiegészül a bejegyzés `kind` bájtjával: `előtag ‖ kind ‖ eph ‖ kem_ct`. Így egy bejegyzés típusa
    nem cserélhető át észrevétlenül, még az aláírás ellenőrzése előtt sem.
* Fájlkulcsból: `2BSecret v8 content key`, `2BSecret v8 metadata key`, `2BSecret v8 key commitment`.
* Aláírt üzenet: `2BSecret v8 file signature\0` ‖ `header_digest` ‖ `chain_hash`.

A tartományok miatt egy v6 vagy v7 slot, metaadat vagy aláírás bájtra átmásolva sem érvényes a v8-ban, és fordítva sem.

### 2.5 A lezárt metaadat (`MetaV8`, JSON, `deny_unknown_fields`)

A `MetaV6` mezői változatlanul (`original_name`, `file_len`, `padded_len`, `chunk_count`, `created_unix`,
`sender_name`, `sender`, `pad`), és három új mező:

* `group`: `null`, vagy `{ "id": 32 hex, "name": ≤ 64 karakter, "groups_version": u64 }`. Csak tájékoztatás a
  címzett felületén („Csoport: Pénzügy, csoportlista v12”), jogosultságot nem ad.
* `directory_version`: u64. A küldő ezt a cégkönyvtár-változatot használta.
* `recipients`: u16, egyenlő `n`-nel. A visszafejtő ellenőrzi, és eltérésnél elutasít.

A párnázás szabálya is a v6-é: a nyílt szöveg hossza 512 többszöröse.

---

## 3. Hosszkorlátok, méret és költség

### 3.1 Korlátok számokkal

| Állandó | Érték | Indoklás |
|---|---|---|
| `MAX_RECIPIENTS_V8` | **256** | 51 dolgozó × 5 eszköz, vagy 250 dolgozó × 1 eszköz + a küldő 4 másik eszköze |
| bejegyzés mérete | **1197 bájt** | 1 + 16 + 32 + 1088 + 12 + 48 |
| `V8_MAX_META_BYTES` (`M`) | **65 040 bájt** | 127 × 512 nyílt + 16 címke. Ennyi, mint a v6 64 KiB-os korlátja. |
| fejléc felső korlátja | **371 536 bájt** (≈ 363 KiB) = 64 + 65 040 + 256 · 1197 | `V8_MAX_HEADER_BYTES` = **371 536**, pontosan a képlet (a tulajdonos 2026-12-15-i utasítása; nem kerekítve). Ennél nagyobb hosszmezőnél a parser semmit nem foglal le. A `H`-nak a képlettel bájtra egyeznie kell. |
| fájlméret | `1 << 62` | mint a v6 |

### 3.2 Méret 256 címzettnél

* Bejegyzések: 256 · 1197 = **306 432 bájt** (299,3 KiB).
* Lezárt metaadat: a feladó publikus csomagja (ML-KEM- és ML-DSA-kulcs base64-ben) miatt kb. 4,6–5,1 KB.
* **Fejléc összesen: kb. 311 600 bájt ≈ 304 KiB.** Ez egyezik a tulajdonos becslésével (~1,1–1,2 KB/címzett,
  ~300 KB).
* Összevetés: ugyanez v6-os JSON-ban kb. 256 · 1640 ≈ 420 KB lenne. A bináris forma kb. 27%-kal kisebb.
* 65 címzettnél: 64 + ~5 136 + 65 · 1197 ≈ **83 000 bájt**.
* A záradék változatlanul 3381 bájt. A fejléc egy 4 KiB-os fájlnál is ~300 KB-tal növeli a méretet.

### 3.3 Feldolgozási költség (mérve 2026-12-15, 3e-1)

**Mért értékek**, release build, Intel Core i3-1005G1 (4 szál, 1,2 GHz alap), Linux, 7 futás mediánja. A mérés:
`cargo test --release --locked --lib v8_timing -- --ignored --nocapture` (`src/sharing_v8_tests.rs`). Egy gyorsabb
gépen ennél kisebbek a számok. A becslés a tervezéskor készült; mindegyik mért érték a becsült sávon belül vagy
alatta van.

| Lépés | Becslés (256) | **Mért, 256 címzettre** | Mért, egy címzettre |
|---|---|---|---|
| Küldő: 256 tartós (`0x01`) bejegyzés lezárása (X25519 + ML-KEM-768 enkapszuláció + AES-GCM-SIV) | ~25–50 ms | **34,2 ms** | 0,134 ms |
| Küldő: 256 előkulcsos (`0x02`) bejegyzés lezárása | – | **38,1 ms** | 0,149 ms |
| Viszonyítás: ugyanez a v6 slot-lezárással (JSON nélkül) | – | 32,7 ms | 0,128 ms |
| Küldő: 256 előkulcs hibrid aláírásának ellenőrzése (`verify_prekey`, Ed25519 + ML-DSA-65) | ~50–80 ms | **74,7 ms** | 0,292 ms |
| Címzett: próbadekódolás a legrosszabb esetben (255 idegen bejegyzés, a saját az utolsó) | ~25–50 ms | **27,8 ms** | 0,109 ms |
| Címzett: 256 előkulcsos bejegyzés, egyik azonosító sincs meg nála (csak fájlrendszer-ellenőrzés) | elhanyagolható | **0,64 ms** | 0,002 ms |
| Teljes út: 256 címzettes v8 fájl készítése, 4 KiB tartalom (`encrypt_v8_with`) | – | **44,0 ms** | – |
| Teljes út: ugyanennek visszafejtése R-rel (`decrypt_v6_with` → v8) | – | **19,1 ms** | – |
| **Hálózat (ma, nem mérve):** előkulcs-lekérés címzettenként új TLS-kapcsolattal | ~13–50 s | – | ~50–200 ms |
| **Hálózat (ma, nem mérve):** a teljes fájl feltöltése minden postaládába | 256 × fájlméret | – | fájlméret |

A 256 címzettes, 4 KiB-os fájl mérete **318 646 bájt** (a fejléc ebből kb. 311 KB). A kriptográfia tehát 256
címzettnél is egy tized másodperc alatt marad. A szűk keresztmetszet a hálózat, erről szól a 4e döntés. A (b) döntés
(nincs kulcsazonosító-jelzés) a mérés szerint is áll: a legrosszabb eset 28 ms.

### 3.4 Memória feldolgozáskor

* A parser előbb csak a fejléc első 64 bájtját olvassa be. Ebből kiszámítja a várt `H`-t (`n`, `M`), összeveti a
  külső hosszmezővel, és **csak ezután foglal le pontosan `H` bájtot** (legfeljebb 371 536-ot). Hamis hosszmezővel
  tehát nem lehet nagy foglalást kikényszeríteni.
* A bejegyzéseket a puffer szeleteiként olvassa, másolás nélkül. Próbánként a megosztott titkok `Zeroizing`-ben
  vannak, és rögtön törlődnek.
* A törzs feldolgozása a v6-tal azonos: egy 1 MiB-os nyílt és egy 1 MiB + 16 bájtos rejtjeles puffer.
* **Csúcs a címzettnél: kb. 0,37 MiB fejléc + kb. 2,1 MiB pufferek ≈ 2,5 MiB.** A v6 1 MiB-os JSON-fejléce és a
  base64 szövegek több memóriát igényelnek ennél.
* A küldőnél a bejegyzések (306 KB) és az előkulcsok (~6 KB/db, 256-nál ~1,5 MB) vannak a memóriában.

---

## 4. Nyitott döntések (a tulajdonos dönt)

### (a) Támogassa-e a v8 az előre-titkosságot (v7 előkulcsokat)?

**Javaslat: igen.** A `0x02` bejegyzés pontosan a v7 előkulcs-slotja, v8-as tartománnyal.

Indoklás:
* Ha a cég házirendje `fs_policy = Required`, előkulcs nélkül egy 64 főnél nagyobb csoportnak **egyáltalán nem
  lehetne küldeni**. Ez ütközne a házirenddel, vagy csendben gyengítené.
* `fs_policy = Preferred` mellett egy fájlban vegyesen lehet `0x01` és `0x02` bejegyzés: akinek van előkulcsa, az
  előkulcsost kap, akinek nincs, az tartós kulcsosat.

Amit ki kell mondani (a felületen és a SECURITY.md-ben is):
* **Egy fájl csak akkor előre-titkos, ha MINDEN bejegyzése `0x02`.** Egy fájlkulcs van. Ha egyetlen tartós kulcsos
  címzett kulcsa később kiszivárog, a fájl visszafejthető. Vegyes fájlnál a felület ezt írja: „Előre-titkos: nem
  (N címzettnek nem volt egyszer használatos kulcsa)”.
* Ez nem gyengébb a mostaninál: ma `Preferred` mellett a küldés két fájlt készít, és a tartós kulcsos példány
  ugyanazt a tartalmat hordozza.
* `Required` mellett a v8 csak `0x02` bejegyzést ír. Akinek nincs előkulcsa, kimarad, és a felület megnevezi (mint ma).
* A küldő saját eszköze csak tartós bejegyzést kaphat, és csak akkor, ha az előre-titkosság ki van kapcsolva. Ez
  ugyanaz a szabály, mint ma (`include_self && fs == Off`).
* **Döntés (2026-12-14):** a felület, a küldési jelentés és a CLI **soha** nem írja ki, hogy a fájl előre-titkos, ha
  akár egy bejegyzése is `0x01`. A jelzés a kész fejlécből számolódik (minden `kind` = `0x02`), nem a kért
  beállításból. Teszt: vegyes fájlnál a jelentés „Előre-titkos: nem” értéket ad.

**Ha a döntés „nem”:** a v8 csak `0x01` bejegyzést ismer. A dokumentációnak ki kell mondania, hogy a 64 főnél nagyobb
címzettkör soha nem előre-titkos, és `Required` mellett nem küldhető. A `kind` bájt ekkor is megmarad (csak `0x01`
érvényes), így a támogatás később új formátum nélkül bekapcsolható.

### (b) Kulcsazonosító-jelzés vagy próbadekódolás? Mit árul el a fejléc?

**Javaslat: a tartós bejegyzéseknél nincs jelzés, a címzett próbadekódolással keres** (mint a v6-ban). Az
előkulcs-bejegyzéseknél marad a `prekey_id` (mint a v7-ben).

Indoklás:
* A próbadekódolás költsége 256 bejegyzésnél a legrosszabb esetben is **27,8 ms** (mérve, 3.3). A jelzés tehát nem
  szükséges a sebességhez.
* **Nyílt jelzés** (például az ujjlenyomat első 8 bájtja): bárki, akinél ott van a fájl és a cégkönyvtár (azaz
  minden kolléga), kiolvashatná belőle az összes címzettet. A fájl könnyen továbbkerül (e-mail, megosztott mappa).
  **Nem javaslom.**
* **Vakított jelzés** (4 bájt, az X25519 közös titokból levezetve): kívülállónak nem árul el semmit, és a nem
  egyező bejegyzéseknél megspórolja az ML-KEM dekapszulációt, ami kb. a fele a költségnek. Csakhogy egy jövőbeli
  kvantumtámadó az X25519-et megtörve utólag megállapíthatná, ki volt a címzett. Ez a címzettek kilétéről leveszi a
  posztkvantum védelmet (a tartalomét nem). A nyereség néhány tíz ms. **Nem javaslom.**

Mit árul el a fejléc annak, akinél a fájl van, de nem címzett:
* **a bejegyzések pontos számát.** Ez az eszközök száma, nem a dolgozóké.
* **a bejegyzések típusát**, vagyis hogy hány címzettnek volt előkulcsa;
* **az előkulcs-azonosítókat.** Kívülállónak ezek véletlen számok; összekötni csak a szerver tudja (ő adta ki
  őket) és a címzett.
* a fejléc méretét, ami a darabszámból következik, és a fájlméret Padmé-sávját (mint a v6-ban).

Mit **nem** árul el a fejléc kívülállónak: a címzettek és a feladó kilétét, a csoport azonosítóját és nevét, a
fájlnevet, a pontos fájlméretet és a cégkönyvtár változatát. Ezek mind a lezárt metaadatban vannak.

Amit a formátum **nem tud elrejteni:** a szerver látja, mely postaládákba tölt fel a küldő, mikor és mekkora
fájlt. A címzettkört postaláda szinten tehát a szerver mindenképp ismeri, és a csoportlista is nála van. A fejléc
elrejtése a fájl birtokosai elől véd, nem a szerver elől.

**Al-kérdés: a bejegyzésszám párnázása.** Kitöltő bejegyzésekkel (véletlen bájtok, `0x01` típus) a darabszám 32-es
sávokra kerekíthető. A szerver elől ez semmit nem rejt el, és sávonként legfeljebb 31 · 1197 bájtba, valamint 31
fölösleges próbába kerül. **Javaslat: ne legyen az első változatban.** A `flags` bájt fenntartja a lehetőséget.

### (c) A v8 csak 64 címzett fölött, vagy csoportoknak mindig?

**Javaslat: csak 64 fölött**, ahogy a `PHASE3-PLAN.md` már rögzítette. 64-ig marad a v6/v7, akkor is, ha
csoportnak küld.

Indoklás:
* A fájlok túlnyomó többségét így a 0.8.x kliensek is olvassák, a frissítésig sem marad le senki.
* Az új kriptográfiai formátum csak ott fut, ahol muszáj, így kisebb a kockázati felület.
* A v5/v6/v7 útja ma is jól tesztelt.

Ára:
* 64 alatt a címzett nem látja a csoport nevét. A `MetaV6` `deny_unknown_fields`, ezért a v6-ba nem tehető új mező
  a 0.8.x olvasók eltörése nélkül.
* A csoportos küldésnek két útja lesz (v6/v7 vagy v8), és a teszteknek mindkettőt le kell fedniük. A határon (64 és
  65 címzett) külön teszt kell.

Az olvasó a v8-at 1 és 256 bejegyzés között **mindig elfogadja**. A „csak 64 fölött” a küldő szabálya. Így a döntés
később formátumváltás nélkül megfordítható, és biztonsági veszteség sincs, mert az aláírás a teljes fejlécet védi.

**A másik út:** csoportnak mindig v8. Ennek előnye, hogy egy út van, és a csoportnév mindig látszik. Hátránya, hogy a
0.8.x kliens egyetlen csoportos fájlt sem olvas, ezért a csoportokat a `min_client_version` emelésével együtt kellene
bekapcsolni.

### (d) A csoport maximális mérete

A korlát a bejegyzések száma (256), nem a dolgozóké. Egy dolgozónak legfeljebb 5 eszköze lehet, a küldőnek legfeljebb
4 másik eszköze.

| Változat | Tagkorlát | Előny | Hátrány |
|---|---|---|---|
| 1 | **50** | a legrosszabb esetben is belefér: 50 · 5 + 4 = 254 ≤ 256 | kis cégnél is szűk |
| 2 | **128** | átlagosan 1–2 eszközzel bőven belefér | ha a tagoknak sok eszköze van, a küldés elutasítódhat |
| 3 | 500 (`MAX_STAFF`) | nincs külön szabály | a legtöbb ilyen csoport nem küldhető |

**Döntés (2026-12-14, javítva): a 2. változat (128 tag, 128 csoport), az eszközszám küldés előtt látható, és a túllépés
érthető hiba, csendes csonkítás nélkül.** Indoklás: az 50 fős korlát a legrosszabb esethez méretez, ami a
valóságban ritka (egy dolgozónak átlagosan 1–2 eszköze van). Egy 60 fős osztály így nem lehetne egy csoport. A 128
mellett a küldés csak akkor bukik el, ha a tagoknak valóban sok eszköze van, és ezt a program előre megmutatja.

A szabályok:
1. **Küldés előtt látható:** a csoportválasztóban minden csoport mellett ott áll a mostani címzettszám, például
   „Pénzügy: 61 tag, 118 eszköz”. A küldés megerősítése a pontos összeget mutatja: tagok eszközei + a küldő
   többi eszköze.
2. **Nincs csendes csonkítás:** ha az összeg több mint 256, a program **semmit nem titkosít és semmit nem tölt fel**.
   Nem hagy ki eszközt, nem vág le tagot, és nem bontja több fájlra a küldést. A hibaszöveg a tényleges számokat adja,
   például: „A Pénzügy csoport 61 tagjának 271 eszköze van, a te másik 3 eszközöddel együtt 274 címzett. Egy fájl
   legfeljebb 256 címzettnek szólhat. Nem ment el semmi. Küldj két kisebb csoportnak, vagy kérd meg az admint, hogy
   ossza fel a csoportot.” A legtöbb eszközzel rendelkező tagok listája is megjelenik, hogy látszódjon, mi okozza a
   túllépést.
3. **Közzétételkor figyelmeztetés:** a CLI és a panel kiírja a csoport mostani eszközszámát, és figyelmeztet, ha
   ez 252 fölött van (256 mínusz a küldő legfeljebb 4 másik eszköze). A közzétételt ez nem tiltja, mert az eszközszám
   később változhat.
4. **Tesztek:** 256 címzett elmegy; 257 esetén hiba, a szövegben a pontos szám, és sem kimeneti fájl, sem feltöltés
   nem keletkezik. A 61 tag / 271 eszköz eset a fenti szöveggel.

### (e) Hálózati költség: kötegelt előkulcs-lekérés és szerveroldali szétosztás

Ez nem szerepelt a kérdések között, de a kódból következik (3.3): ma 256 címzett 256 TLS-kapcsolatot és 256 teljes
feltöltést jelent.

**Javaslat:**
1. **A 3e része:** `FetchPrekeys { mailbox_ids: [≤ 256] }` egy kapcsolaton, `groups-v1` képességgel. Olvasó művelet,
   új szerveroldali állapot nélkül. A hiányzó előkulcsú postaládákat külön listában adja vissza.
2. **Külön megállási pont (3e-3), csak jóváhagyással:** a szerveroldali szétosztás, vagyis egy feltöltés több
   postaládába kézbesítve, egyszer tárolva, hivatkozásszámlálással. Ez új szerveroldali állapot, ezért bekerül a
   `docs/SCALING.md` táblájába, és a megőrzés, a törlés és a kvóta logikáját is érinti.
3. Addig a csoportos küldés előtt a felület kiírja a teljes feltöltendő mennyiséget: a titkosított fájl mérete
   (fejléccel) × a postaládák száma. **1 GiB fölött** külön megerősítés kell („Összesen 12,4 GB-ot töltesz fel
   (118 × 105 MB). Biztosan elküldöd?”).
4. **`max_file_mb`:** a kliens a titkosítás **előtt** összeveti a fájl titkosított méretét a házirend
   `max_file_mb`-jével (`effective_policy`). Ha nagyobb, nem titkosít, és a korlátot is megnevezi. A szerver
   ettől függetlenül továbbra is maga érvényesíti a korlátot. A `max_file_mb` egy fájlra vonatkozik, nem az
   összes feltöltésre.

**Döntés (2026-12-14):** az 1. pont (`FetchPrekeys`) a 3e-2 része. A 2. pont a 3e-3, külön megállási pont. A
szétosztás tárolója (egyszer tárolt fájl, hivatkozásszámlálás) a 3e-3 commitjában kerül a `docs/SCALING.md`
„Megosztott állapot” táblájába, mind a négy oszloppal. A 3. és a 4. pont a 3e-2-ben készül el, és a 3e-3 után is
megmarad.

---

## 5. Kapcsolat a v6 aláírással és a v7 előre-titkossággal

* **Aláírás:** ugyanaz a séma, mint a v6/v7-ben: a feladó hibrid aláírása (Ed25519 ÉS ML-DSA-65) a teljes fejléc
  SHA-256-ja és a chunk-rekordok láncolt hash-e fölött, a záradékban. A feladó publikus csomagja a lezárt
  metaadatban van, az ismeretlen feladóra vonatkozó szabály (`SenderPolicy`, cégnél a házirend `unknown_sender`)
  változatlanul érvényes. Új csak a tartomány (`2BSecret v8 file signature\0`) és a záradék bűvös szava
  (`2BSIGv8\0`).
* **Kulcs-elköteleződés:** mint a v6-ban. Minden címzett ugyanazt a fájlkulcsot kapja; aki mást kap, a
  `key_commit` eltérése miatt elutasít.
* **Előre-titkosság:** a `0x02` bejegyzés a v7 slotja, v8-as tartománnyal. Az előkulcs ellenőrzése (`verify_prekey`),
  az előkulcs törlése sikeres, teljesen ellenőrzött visszafejtés után (`consume_prekey`), és a hibánál meg nem
  fogyó előkulcs szabálya **ugyanaz a kód**, nem másolat. Az előkulcsos bejegyzés a küldő saját identitására nem
  készülhet, ahogy a v7-ben sem.
* A v8 **nem cseréli le** a v6-ot és a v7-et. Mindkettő változatlanul íródik és olvasódik 64 címzettig (4c).

---

## 6. Csoportok: aláírt dokumentum, fail-closed, sorszámmal

### 6.1 A dokumentum

A szerveren `groups.json`, a `policy.json` mintájára: `{ "body": { … }, "sigs": [ … ] }`, ahol az aláírás a
`domain_msg("2BSecret-OrgGroups-v1", body)` fölött van, a horgony gyökereivel ellenőrizve (≤ `MAX_ROOTS`, egy kulcs
egyszer). A törzs mezői (`deny_unknown_fields`):

| Mező | Szabály |
|---|---|
| `format` | `"2bsecret-org-groups"` |
| `v` | `1`. Az aláírás után olvasódik; ismeretlen `v`: `UnsupportedGroupsVersion`, és az utolsó érvényes marad. |
| `org_id` | egyezik a rögzített cég-ujjlenyomattal |
| `version` | u64, **szigorúan nő** (`groups.version` felső vízjel a kliensen és a szerveren) |
| `issued_unix` | |
| `groups` | ≤ 128 elem: `{ id: 32 hex, name: a dolgozónév szabálya (≤ 64 karakter, kis- és nagybetűre érzéketlenül egyedi), members: [staff_id] }`. Egy csoportban legfeljebb 128 tag, ismétlődés nélkül (4d). |

Méretkorlát: **1 MiB**. A legnagyobb érvényes dokumentum kb. 128 · 128 · 35 bájt (≈ 573 KB) a nevekkel együtt.

### 6.2 Ellenőrzés és hibák (fail-closed)

* Rossz aláírás, idegen `org_id`, nem növekvő változat, azonos változat más bájtokkal, ismeretlen mező vagy túllépett
  korlát esetén **a teljes dokumentum elutasítva**. A kliens megtartja az utolsó érvényeset, és a hibát `groups_fault`
  néven megmutatja.
* Ha még soha nem volt érvényes csoportlista, **csoportnak nem lehet küldeni**. Egyéni küldés ettől függetlenül
  működik.
* Elavulás: a csoportlistát a szerver minden könyvtár-újraaláíráskor újra aláírja, ahogy a házirendet. Ha régebbi,
  mint a `max_directory_age_days`, ugyanaz a figyelmeztetés és megerősítés jelenik meg, mint a könyvtárnál. Elutasítás
  ilyenkor sincs.
* A tagok `staff_id`-jai a cégkönyvtár alapján oldódnak fel. Azt a tagot, aki nincs a könyvtárban, le van tiltva
  vagy nincs érvényes tanúsítványa, a küldés kihagyja, és a felület név szerint kiírja.
* A szerver közzétételkor (helyben és `AdminPublishGroups`-szal) ellenőrzi, hogy minden tag létezik a
  `staff.json`-ban, és a változat nagyobb a mostaninál. Az `AdminPublishGroups` **Ú szintű** (új TOTP-kód), mert azt
  változtatja meg, ki kap adatot.

### 6.3 Protokoll és állapot

* Új képesség: `groups-v1`. Műveletek: `GroupsGet { since }`, `AdminPublishGroups`, és `FetchPrekeys` (4e/1).
* Szerver: `groups.json`, `groups.version`. Ugyanabban a commitban bekerülnek a `docs/SCALING.md` „Megosztott
  állapot” táblájába.
* Kliens: az `org.json` 3-as változatra lép (`groups_version`, `groups`, `groups_fault`), egyirányú migrációval a
  2-esről. A pecsét (`ORG_SEAL_DOMAIN`) marad.

### 6.4 Ha a tagság küldés közben változik

A szabály: **a küldés pillanatában rögzített állapot számít**, és a felhasználó mindig látja, melyik változat volt
ez.

1. **Frissítés:** a küldés előtt a kliens szinkronizálja a könyvtárat, a házirendet és a csoportlistát. Ha ez nem
   sikerül, a mostani elavulási szabályok érvényesek (figyelmeztetés és megerősítés, csendes továbblépés soha).
2. **Rögzítés:** a kliens egyszer feloldja a címzettkört: csoport (`g` változat) → aktív tagok → érvényes
   tanúsítványú eszközök (`d` könyvtár-változat), + a küldő többi eszköze, ujjlenyomat szerint ismétlődés nélkül,
   a helyben visszavont identitások nélkül. Ha 256-nál több, nem küld (4d).
3. **Megerősítés:** a felület kiírja a darabszámot, a kihagyott tagokat és a `g`/`d` változatot.
4. **Titkosítás egyszer**, utána feltöltés postaládánként. A `g` és a `d` a lezárt metaadatba kerül.
5. **Ha közben új csoportlista vagy könyvtár érkezik** (a 15 perces háttérszinkron), az **nem változtat** a
   folyamatban lévő küldésen. A fájl már a 2. lépés címzettjeire készült.
   * Akit közben **letiltottak**, annak a feltöltése elbukik, mert a szerver a letiltott postaládát nem létezőnek
     tekinti. A jelentésben hibaként látszik.
   * Akit közben **kivettek a csoportból**, de aktív, az megkapja a fájlt. A küldés pillanatában jogosult volt, és
     a fájl már rá is titkosítva van.
   * Akit közben **felvettek**, nem kapja meg. A jelentés a rögzített címzettkört mutatja, és felajánlja az újraküldést
     az új tagoknak.

---

## 7. Bizonyíték a v5/v6/v7 érintetlenségére és a visszalépés elleni védelemre

### 7.1 Érintetlenség

1. **Rögzített tesztvektorok, ELŐBB, külön commitban, v8 kód nélkül (3e-0).** A mostani kóddal egyszer előállított
   fájlok a `tests/fixtures/formats/` alá kerülnek (a `.gitignore` ezt a mappát már kiveszi a `*.2brecip` és
   `identity.json` szabály alól): v5 (1 címzett), v6 (1, 64, `include_self`, két darabos), v7 (1 és 64 előkulcsos
   címzett). Mellettük: a két tesztidentitás publikus része és nyers titka (`TEST-ONLY-SECRET.hex`), a v7
   előkulcsok titkai (`TEST-ONLY-PREKEYS.json`), és a várt nyílt szöveg hossza és SHA-256-ja (`manifest.json`). Minden
   kulcsfájl neve és tartalma egyértelműen jelöli, hogy **nyilvános tesztkulcs**. A `.gitleaks.toml` erre az egy
   mappára ad engedélyt. A teszt minden rögzített fájl SHA-256-ját a forráskódban tartja, és új fájlt sem enged
   meg, így a vektorok csendben nem generálhatók újra. A visszafejtés a **meglévő publikus** visszafejtőkön át megy
   (`decrypt_on_this_device_with`, `decrypt_v6_with`), a kulcstár helyett `Credential::Unlocked`-dal, a nem teszt kód
   megváltoztatása nélkül. Ezeknek a teszteknek a v8 előtt és után is zöldnek kell lenniük.
2. **Kódszerkezet:** a v8 új fájlba kerül (`src/sharing_v8.rs`, a `sharing` gyereke). A meglévő fájlokban csak a
   **verzió szerinti elágazás** változik: `lib.rs` (`6 | 7` mellé `8`), `cli.rs`, `sharing_ui.rs`, a küldés
   címzettszám szerinti választása a `mailbox.rs`-ben, és a ≥ 9-es verziók érthető hibaszövege („újabb fájlformátum,
   frissíts”). A `VERSION_V6`, `VERSION_V7`, `MAX_RECIPIENTS`, `read_v6_header`, `encrypt_core`, `process_v6_body`
   és a v6/v7 tartományok nem változnak. A felülvizsgálatnál a `git diff <alap> -- src/sharing.rs src/prekey.rs
   src/lib.rs` csak az elágazás sorait mutathatja.
3. A meglévő tesztek **változtatás nélkül** futnak (v6/v7 módosítás-tesztek, előkulcs-tesztek, a 36
   `cross_platform` teszt, a `tests_windows_gui.rs` API-ja). A tesztfájlokban csak hozzáadás lehet.
4. A `v6_header` fuzz-cél változatlan.

### 7.2 Visszalépéses támadás elleni védelem

| Támadás | Miért bukik el |
|---|---|
| A verzióbájt átírása 8-ról 6-ra vagy 7-re | A v6 olvasó JSON fejlécet vár, a bináris fejléc nem JSON. Ha valaki át is kódolná, a `header_digest` megváltozik, ezért minden chunk AAD-ja és a feladó aláírása elbukik. Az aláírási tartomány is más (`v8` ≠ `v6`/`v7`). |
| Bejegyzések törlése vagy a darabszám csökkentése, hogy a fájl „kis” fájlnak tűnjön | A `header_digest` a chunkok AAD-jában van, és a `n`-t a lezárt metaadat `recipients` mezője is rögzíti. |
| Előkulcsos bejegyzés átírása tartósra (`0x02` → `0x01`) | A `kind` az AAD-ban (2.4) és a fejlécben van. A slot nem nyílik ki, és az aláírás is elbukik. |
| Egy v6/v7 slot vagy aláírás átültetése v8-ba, vagy fordítva | Külön tartományok (2.4). |
| Régebbi csoportlista visszajátszása (például egy volt tag visszacsempészése) | Szigorúan növekvő `version`, felső vízjel a kliensen és a szerveren (6.1). |
| A szerver visszatartja az új csoportlistát | Újra aláírás minden könyvtár-kiadáskor, elavulási figyelmeztetés (6.2). |
| Egy címzett (bennfentes) újracsomagolja a fájlt v6-ba | A fájlkulcs nála van, de a feladó nevében nem tud aláírni. Az új fájl az ő aláírásával jelenik meg, nem a feladóéval. |
| Régi kliens és v8 fájl | A régi kliens elutasítja (fail-closed), részleges kimenet nem keletkezik. A 0.9-től kezdve a hibaszöveg a frissítést kéri. |

### 7.3 Tesztterv

**Új v8 vektorok** (`tests/fixtures/v8/`, a v8 kóddal együtt): 65, 128 és 256 bejegyzés, vegyesen `0x01`/`0x02`,
valamint egy 1 bejegyzéses fájl (az olvasó elfogadja, 4c). Mindegyiknél egy **elrendezésteszt** is fut, amely bájtra
ellenőrzi az eltolásokat és a hosszakat (`H` = 64 + `M` + 1197 · `n`).

**Kis címzettszámú v8 olvasása (döntés 2026-12-14):** a küldő 64-ig nem ír v8-at, de az olvasónak 1, 2 és 64
bejegyzéses v8 fájlt is el kell fogadnia (a teszt a v8 írót közvetlenül, a küldési szabály megkerülésével hívja). Így
a (c) döntés később formátumváltás nélkül megfordítható.

**Kör és határok:** 64 címzett → v6/v7 készül, 65 → v8, 256 → v8, 257 → a küldő elutasítja, a darabszámmal.
`Required` + előkulcs nélküli tag → kimarad. `Preferred` → vegyes fájl, és „nem előre-titkos” jelzés.

**Parser-elutasítások:** `n` = 0 és 257; `H` ≠ képlet, egy bájttal kevesebb vagy több; `H` a korlát fölött (nincs
lefoglalás); `M` < 528, `M` > 65 040, (`M` − 16) mod 512 ≠ 0; ismeretlen `kind`; `flags` ≠ 0; rossz `suite`; rossz
`chunk_size`; `0x01` nem nulla `prekey_id`-val; `0x02` csupa nulla azonosítóval; ismétlődő `eph` és `prekey_id`;
`recipients` ≠ `n`.

**Módosítás-tesztek:** a v6 teljes sorozata átvéve v8-ra. Bájtcsere a fejléc minden mezőjében, chunk, aláírás,
csonkolás, toldás, átrendezés, slotcsere két v8 fájl között, a verzióbájt 8 → 6/7, a záradék átültetése v6 ↔ v8.

**Proptest** (a `proptest` már fejlesztési függőség): tetszőleges bájtsor a v8 fejléc-parsernek, soha nem pánikol,
és nem foglal a képletnél többet. Egy érvényes fájl fejlécének bármely egybájtos módosítását a parser vagy legkésőbb a
visszafejtés (AEAD, aláírás) elutasítja, és kimenet nem keletkezik.

**Csoportok:** aláírás, idegen gyökér, idegen `org_id`, régebbi és azonos változat, ismeretlen mező és `v`, 129
csoport, 129 tag, ismétlődő tag és név, 1 MiB fölött. Tagság-változás küldés közben (a 6.4 négy esete), letiltott
tag kimarad, és a küldés nem indul, ha soha nem volt érvényes lista.

**Teljesítmény** (`#[ignore]`, release buildben futtatva): 256 bejegyzés előállítása és visszafejtése, a legrosszabb
eset (saját bejegyzés az utolsó), időméréssel. A 3.3 becslései ezzel cserélődnek mért értékekre.

**Fuzz-célok (új):** `v8_header` (a fejléc-parser), `groups_doc` (a csoportlista-ellenőrző), és a 3f-hez `csv_import`.
A `v6_header` és a többi meglévő cél változatlan.

**Felület:** „minden állapotban kirajzolható” teszt a csoportválasztóra, a küldés-megerősítésre (darabszám,
kihagyottak, változatok, feltöltési mennyiség) és a címzett oldali „Csoport: …” sorra.

### 7.4 Javasolt megállási pontok a kódoláshoz

1. **3e-0:** rögzített v5/v6/v7 vektorok (csak tesztek). Megállás, jelentés.
   **KÉSZ 2026-12-14** (`phase3e` ág): `tests/fixtures/formats/` (13 fájl, 1,5 MB, README), `src/format_vectors_tests.rs`
   (`frozen_format_vectors_still_decrypt`, kulcstár nélkül; `generate_format_vectors` `#[ignore]`, egyszeri),
   `.gitleaks.toml` (csak erre a mappára), `.gitattributes` (`-text`). Nem teszt kód nem változott; a `prekey.rs`-ben
   csak a `#[cfg(test)]` modul-bejegyzés új. Eltérés a 7.1-től: a v6-ból egy két darabos vektor is készült.
2. **3e-1:** **először az időmérés** (a 3.3 becslései release buildben: 256 bejegyzés lezárása, próbadekódolás a
   legrosszabb esetben, előkulcs-ellenőrzés), utána a v8 formátum (író, olvasó, vektorok, fuzz, proptest), még
   csoportok nélkül. Megállás, a mért számokkal.
   **KÉSZ 2026-12-15** (`phase3e` ág). Előtte külön commitban a gitleaks (CI: `.github/workflows/gitleaks.yml`,
   checkout commit-SHA-val, a gitleaks v8.28.0 image digesttel; a `gitleaks-action` szervezeti fióknál licenckulcsot
   kérne). Helyi futtatás a repó gyökeréből, csak olvasható csatolással:
   `docker run --rm --network none -v "$PWD:/repo:ro" -w /repo ghcr.io/gitleaks/gitleaks@sha256:cdbb7c95…a854 git .`
   (a teljes digest a workflow-ban). Az engedély útvonala relatív, ezért `dir /repo` abszolút úttal nem hat.
   A mért számok a 3.3-ban. A v8: `src/sharing_v8.rs` (a `sharing` gyereke, `sharing::v8`), tesztek
   `src/sharing_v8_tests.rs`, vektorok `tests/fixtures/v8/` (1, 2, 64, 65, 128, 256 bejegyzés, kulcs nélkül: a 3e-0
   tesztidentitásait és R előkulcsait használják), fuzz-cél `v8_header`.
   Eltérések a 7.1/2-től, mind a felülvizsgálathoz:
   * `src/prekey.rs`: négy elem láthatósága `pub(super)` lett (`slot_extra`, `store_key`, `load_prekey`,
     `PrekeySecret` és mezői), és a 3e-0 tesztmodul `pub(super) mod`. Logika nem változott; így a v8 ugyanazt az
     előkulcs-tárat és -levezetést hívja, nem másolatot (5. szakasz).
   * `src/sharing.rs`: a `mod v8` sor, és három elágazás: `encrypt_for_contacts_to_with` (64-nél több különböző
     címzett → v8), `encrypt_forward_secret_with` (64-nél több előkulcs → v8), `decrypt_v6_with` (8-as verzió → v8
     olvasó). A `VERSION_V6/V7`, `MAX_RECIPIENTS`, `read_v6_header`, `encrypt_core`, `process_v6_body` és a v6/v7
     tartományok változatlanok.
   * `src/lib.rs` (`6 | 7` → `6..=8`, és 8 fölötti verziónál „newer format … update the app”), `src/cli.rs`,
     `src/sharing_ui.rs`: csak a verzió-elágazás.
   * `src/format_vectors_tests.rs`: segédfüggvények `pub(crate)`, új `sign_existing_prekey`, és a három SHA-256 sor
     `gitleaks:allow` megjegyzést kapott. A `PINNED` lista és a 3e-0 fájlok változatlanok.
   * **Egy meglévő teszt módosult** (a 7.1/3 szerint csak hozzáadás lehetett volna): a
     `sharing::phase1_tests::v6_delete_original_and_recipient_limits` azt rögzítette, hogy 65 címzettnél a
     `encrypt_for_contacts` hibát ad. A (c) döntés óta ilyenkor v8 készül, ezért az állítás erre változott
     (64 → v6, 65 → v8). A teszt többi része változatlan.
   * A v8 író a 257. bejegyzésnél a pontos számmal áll le („Too many recipients: 257 devices … Nothing was encrypted
     or sent.”). A csoportos szöveg (tagok, eszközök) a 3e-2 része.

   **3e-1 utómunka (2026-12-15), lefedettség.** Mérés: `cargo llvm-cov --release --locked --lib -- sharing::v8
   format_vectors` (a v8 és a rögzített vektorok tesztjei). `src/sharing_v8.rs`:

   | | Sorok | Régiók | Függvények (lezárásokkal) |
   |---|---|---|---|
   | 3e-1 commit után | 92,75% (58 nem fedett) | 89,61% | 61,43% |
   | az utómunka tesztjeivel | **94,81%** (42 nem fedett) | **91,66%** | **75,34%** |

   A függvény-arányt a `map_err`/`ok_or_else` lezárások húzzák le: mindegyik külön függvénynek számít.
   Új tesztek (`src/sharing_v8_tests.rs`): csonkolás a parser és a törzs minden olvasásánál; alacsony rendű
   X25519 pont a bejegyzésben és a címzett kulcsában; rosszindulatú, de érvényesen aláíró feladó (nem JSON
   metaadat, hat következetlen metaadat-mező, nem nulla kitöltés); írhatatlan kimeneti könyvtár; ismert feladó
   címkéje (kulcstárral); hibás bundle a `needs_v8`-ban; a régi v6/v7 olvasó v8 fejlécre; a rögzített `v8-65`
   vektor előkulcsa a megnyitás után törlődik, és a fájl másodszor nem nyílik. A rosszindulatú feladóhoz három
   csak tesztben létező horog került az íróba (`TEST_META_EDIT`, `TEST_META_GARBAGE`, `TEST_PAD_BYTE`, mind
   `#[cfg(test)]`; a kiadott kódban nincsenek benne).

   **A fejléc-parser (`read_v8_header`, `check_fixed`, `check_entries`) minden elutasító ága fedett**, és az olvasó
   minden hibája után ellenőrizve van, hogy nem maradt kimenet. Ami nem fedett, és miért:
   * Nem érhető el, védelmi ellenőrzés: AES-GCM-SIV inicializálás 32 bájtos kulccsal és titkosítás (a hossz
     2^36 alatt), ML-KEM kulcs- és rejtjelhossz (a `PublicBundle::decode` és a `verify_prekey` előbb ellenőriz),
     előkulcs base64 és azonosító (`verify_prekey`, `is_hex_id` előbb), `open_entry` hosszellenőrzés (a fejléc
     szeletei pontosan 1197 bájtosak), a lezárt fájlkulcs 32 bájtnál (csak a fájlkulcs birtokában hamisítható, és
     akkor a kulcs-commitment bukik), darabhossz a hitelesített visszafejtés után, belső fejléchossz, túl nagy
     metaadat, saját bundle vagy aláíró kulcs hiánya (`ensure_signing_keys` létrehozza).
   * Elérhető, de versenyhelyzet vagy környezet kell hozzá: a forrásfájl titkosítás közben nő, az író
     önellenőrzésénél eltérő fejléc vagy tartalom (lemezhiba), a kimeneti név közben foglalttá válik, a
     `hard_link` nem támogatott (FAT, egyes hálózati meghajtók), ezért `rename` jön.
   * Elérhető, nincs külön v8 tesztje: visszavont címzett (`ensure_none_revoked`, a v6 tesztjei fedik), üres
     feladónév (a mentett megjelenítési név kerül a fájlba), a fuzz-segéd `Ok` ága. A 2^62 bájtos fájlméret-korlát
     gyakorlatilag elérhetetlen.

   Fuzz (`v8_header`, 361 s, a CI-ével azonos `-rss_limit_mb=2048`, `-timeout=5`): 28,2 millió futás, nincs összeomlás
   és nincs időtúllépés, a leglassabb bemenet 0 s, a memóriacsúcs 500 MB (a folyamat egészére, a sanitizerrel együtt;
   a parser bemenetenként legfeljebb 371 536 bájtot foglal). A bemenetek 4096 bájtig nőttek, ebbe egy
   egybejegyzéses fejléc belefér; a többbejegyzéses ágakat a proptestek és a módosítás-tesztek fedik.
3. **3e-2:** a csoportlista (dokumentum, `groups-v1`, `GroupsGet`, `AdminPublishGroups`, `FetchPrekeys`), a küldés
   (eszközszám, feltöltési mennyiség, `max_file_mb`) és a felület. Megállás.
   **KÉSZ 2026-12-15** (`phase3e` ág). Kód: `src/org_groups.rs` (`org::groups`: dokumentum, ellenőrzés, szerkesztés,
   tesztek `src/org_groups_tests.rs`), `src/server_org.rs` (`groups.json`, `groups.version`, helyi és távoli
   közzététel, újraaláírás a könyvtárral, a törölt dolgozók kihagyása), `src/server.rs` (`GroupsGet`, `FetchPrekeys`),
   `src/server_admin.rs` (`AdminPublishGroups`, Ú), CLI `org groups …`, kliens `src/mailbox.rs` (`org.json` 3,
   `sync_org_groups`, `resolve_group`, `send_to_group_with`, kötegelt előkulcs), felület (`server_ui.rs`: választó,
   megerősítés, „Group: …” sor; `staff_ui.rs`: közös csoportszerkesztő; `remote_admin_ui.rs`,
   `mailbox_remote_admin.rs`), fuzz-cél `groups_doc`, `docs/SCALING.md` sorok (`groups.json`, `groups.version`,
   `FetchPrekeys`). Tesztek: a dokumentum korlátai (128/129 csoport és tag, ismétlődés, 1 MiB), aláírás, gyökér,
   ismeretlen mező és formátum; szerver: helyi közzététel, újraaláírás, kihagyás, `GroupsGet`; `FetchPrekeys`
   (kötegek, hiányzó, kvóta, szabályok); távoli közzététel (Ú, hamis, idegen tag, régi, vegyes, csempészett lista a
   könyvtárral), a távoli panel végponttól végpontig; kliens kulcstárral: szinkron, hibák (visszalépés, azonos
   változat más tartalommal, hamis aláírás, bejelentett változat eltérése), az utolsó érvényes megmarad, a soha
   érvényest nem kapott eszköz nem küldhet csoportnak, elavulás, `org.json` 2 → 3, a 6.4 négy esete, `max_file_mb`
   a titkosítás előtt, kötegelt előkulcs valódi küldésben; v8: 256 megy, 257 a valódi számokkal elutasítva (kimenet
   és átmeneti fájl nélkül), a csoport-metaadat oda-vissza, 64 alatt v6 csoportnév nélkül; kirajzolás (választó,
   megerősítés, 256 fölött nincs küldőgomb, jelölők, a helyi panel szerkesztője).
   Fuzz (`groups_doc`, 331 s, `-rss_limit_mb=2048`, `-timeout=5`): 6,05 millió futás, nincs összeomlás és nincs
   időtúllépés, memóriacsúcs 554 MB.
   Eltérések, mind a felülvizsgálathoz:
   * A v6 olvasó kimenete (`V6Outcome`) két új mezőt kapott (`group`, `directory_version`; v6/v7-nél `None` és 0).
     A v5/v6/v7 kód logikája nem változott, csak a kimenet szerkezete.
   * `sharing.rs`: `needs_v8` újraexportálva (`pub(crate)`), és új `encrypted_size_estimate` (felső becslés a
     `max_file_mb` előzetes ellenőrzéséhez és a feltöltési mennyiséghez). Ez új kód a `sharing.rs`-ben, nem a v6-é.
   * Előre-titkosság *Preferred* módban a csoportos küldés is két fájlt ír (előre-titkos és tartós kulcsos), nem egy
     vegyes v8-at, ahogy az egyéni küldés. Mindkettő 64 fölött v8, a csoport-metaadattal.
   * Ha egy tag kimaradt (letiltott, visszavont, nincs eszköze), az eredeti fájl biztonságos törlés mellett is
     megmarad (a küldő dönt).
   * A felület szövege angol (*Group: …, as stated by the sender*), mint az app többi része.
   * A 6.4/3 újraküldési ajánlat: a küldés után a kliens helyben (hálózat nélkül) újra feloldja a csoportot, és csak
     azokat nevezi meg, akiknek új eszköze került a körbe; gombot nem ad, a felhasználó újra küld.
   * A csoportszerkesztő aláírás előtti összefoglalója új csoportnál a tagok nevét is kiírja (nem csak a számukat).
4. **3e-3:** szerveroldali szétosztás (4e/2), a `docs/SCALING.md` sorával. Megállás.
   **ELHALASZTVA 2026-12-15** (D1): nem kerül a 0.9.0-ba. A terv: `docs/PHASE3E3-FANOUT-PLAN.md`. A kliensoldali
   többszöri feltöltés marad; a B változat (kemény hivatkozás) később, mérések alapján.

---

## 8. A 3f előzetes terve: CSV-import kötegelt műveletként, a kvóta figyelembevételével

A `PHASE3-PLAN.md` 3f része (parser, előnézet, 0600-s kimenet, képletbefecskendezés elleni `'`, `.gitignore`) érvényes.
Ez a szakasz a mostani kódból adódó korlátokat és a távoli kötegelt műveletet teszi hozzá.

### 8.1 Korlátok a kódból

* `MAX_STAFF = 500`. Egy import legfeljebb 500 − a meglévő dolgozók száma sort vehet fel. A fájl ennél többet
  tartalmazhat (a 3f-tervben 1000 sor / 1 MiB a parser korlátja), de akkor **semmi nem jön létre**, és az előnézet
  megmondja, mennyivel több.
* **Egyszerre legfeljebb 256 fel nem használt dolgozói kód** lehet (`MAX_OPEN_STAFF_CODES`). Egy 300 soros import
  kódokkal együtt ma nem férne bele. Ez nyitott döntés (8.4).
* Távoli admin: a kvóta 120 művelet / 10 perc / admin. Az `AdminStaffAdd` S szintű, és soronként egy hívás lenne.
  500 sor tehát legalább 42 percig tartana, és közben minden mást blokkolna.

### 8.2 Helyben (CLI `staff import`, helyi panel)

A terv szerint: egyetlen `admin.lock` alatt minden vagy semmi. Kvóta itt nincs, mert a helyi panel és a CLI nem a
távoli kapun át dolgozik.

> **3f-1 KÉSZ (2026-12-15), a tulajdonos pontosításával:** a teljes fájl ellenőrzése az írás előtt (hibás fájlnál
> semmi nem íródik), az írás viszont **50 soros kötegekben**, kötegenként egy `admin.lock` alatt, kötegen belül
> mindent vagy semmit (a zár így rövid ideig foglalt). Bemenet: csak vessző, csak `name` oszlop (szerep nem). Részletek:
> `docs/BUSINESS-MODE.md`, 3f-1.

### 8.3 Távolról (`twobsecret-admin --server`): kötegelt művelet

**Új művelet:** `AdminStaffImport { request_id, rows: [{ name, role? , group? }] (≤ 50), hours }`, a `admin-v1`
képesség mellett egy új al-képességgel (`admin-import-v1`).

* **Egy TOTP-kód egy importmenetre (döntés 2026-12-14):** a művelet **S szintű**, vagyis az 5 perces friss-kód
  ablakhoz kötött, mint az `AdminStaffAdd`. Az import elején az admin egyszer beírja a kódot, és amíg az ablak
  tart, minden köteg ezzel megy. Ha az ablak lejár, a következő köteg előtt az import megáll, és új kódot kér. Az
  addigi kötegek érvényesek maradnak, a folytatás a következő kötegtől indul. A felület a hátralévő időt és a
  hátralévő kötegek számát is mutatja.
* **Előnézet** a teljes fájlra, a szerver nélkül: a kliens az `AdminStaffList` alapján ellenőriz minden sort (név,
  ismétlődés a fájlban és a meglévőkkel, szerepkör). Ha bármi hibás, nem küld semmit.
* **Kötegenként minden vagy semmi:** a szerver egy kötegen belül egy `admin.lock` alatt vagy mind az 50 dolgozót
  felveszi a kódjaikkal, vagy egyiket sem. Közben újra ellenőrzi a neveket, mert az előnézet óta változhattak.
* **Kvóta:** egy köteg 1 egység a 120/10 perces kvótában. Ehhez jön az f2 szerinti importkorlát, ha a tulajdonos
  jóváhagyja (8.4). 500 sor így 10 köteg, egy vagy néhány kódbevitellel.
* **Idempotencia:** kötegenként saját `request_id`. Megszakadt kapcsolatnál ugyanazzal újrapróbálható (a 3d-2
  szabálya), és nem jön létre kétszer.
* **Ha a szerver elfogadta a köteget, de a kódfájl írása megszakadt (döntés 2026-12-14):** a kliens egy naplót vezet
  a kimenetfájl mellett (`<kimenet>.import-journal`, 0600). Ebben **nincsenek kódok**, csak kötegenként a
  `request_id`, a nevek és az állapot.
  1. A köteg elküldése **előtt** a napló `pending` sort kap (`fsync`).
  2. A válasz után a kódok a kimenetfájlba kerülnek (`fsync`), és csak ezután lesz a naplóban `done`.
  3. Ha egy `pending` köteg nem lett `done` (áramszünet, lemezhiba, betelt lemez, leállított program), az import
     a következő indításkor vagy azonnal, a hibánál:
     * 10 percen belül ugyanazzal a `request_id`-vel újrakéri a köteget. A 3d-2 idempotencia-tára a kész választ
       adja vissza, a kódokkal együtt. Hogy a tár a kódokat is visszaadja, a 3f első lépésében teszttel ellenőrizzük.
     * Ha ez nem megy (lejárt, vagy a szerver újraindult), az `AdminStaffList`-ből megállapítja, mely nevek jöttek
       létre, és **név szerint kiírja, kinek kell új kód**: „Ennek az 50 dolgozónak létrejött a fiókja, de a kódjuk
       nem került a fájlba: … Adj nekik új kódot (Új kód gomb, vagy `staff code`).” Felajánlja ezt egy lépésben is
       (`AdminStaffCode`, S szint, ugyanabban az ablakban). Az új kód a régit érvényteleníti, így az elveszett kód
       akkor sem használható, ha valahol megmaradt.
  4. A kimenetfájlt soha nem írja felül, csak hozzáír. A napló a sikeres befejezés után törlődik.
* **Folytatás:** az újraindított import a naplóból tudja, mely kötegek készültek el. A már felvett neveket „már
  létezik” jelöléssel kihagyja.
* **Csoport oszlop** (csak a 3e-2 után): a felvett dolgozók csoporthoz rendelése nem a kötegben történik, hanem a
  végén **egy** `AdminPublishGroups` hívással (Ú, egy kód). Így a csoportlista változata egyszer nő.
* Hibaszöveg a kvótánál: hány sor ment be, mennyi maradt, mikor folytatható, és hogy helyben (`--dir`, CLI) nincs
  korlát.

### 8.4 Döntések a 3f-hez (a tulajdonos 2026-12-15-én döntött: f1 = (i), f2 = (i))

* **(f1) 256 nyitott kód:** **(i)** az import a kódokat csak 256-ig adja ki, a többi dolgozó kód nélkül jön létre,
  és később `staff code`-dal kap kódot, vagy **(ii)** a `MAX_OPEN_STAFF_CODES` 512-re nő (ez szerveroldali változás).
  **Javaslat: (i).** Nem lazít meglévő korlátot, és a 256 feletti import ritka.
* **(f2) Az importkorlát 500 sor / 24 óra:** ez új, memóriában tartott szerveroldali számláló, ezért bekerül a
  `docs/SCALING.md` táblájába. **Javaslat: igen**, a törlési korlát mintájára.

**Teszttervet kiegészítő elemek:** egy kóddal több köteg az 5 perces ablakban; lejárt ablaknál az import megáll és új
kódot kér, az addigi kötegek megmaradnak; a kódfájl írása a köteg elfogadása után elbukik (szimulált írási hiba): a
napló `pending`, az újrakérés 10 percen belül ugyanazokat a kódokat adja, utána a jelentés név szerint listázza, kinek
kell új kód; 50 és 51 soros köteg, kvóta kimerülése a 3. kötegnél (az első kettő megvan, a kódok
a fájlban), ismételt `request_id`, név-ütközés az előnézet és a köteg között (a köteg egésze elutasítva), 24 órás
korlát, és a kimenetfájl jogosultsága és tartalma a megszakítás után.

---

## 9. Összefoglaló a döntésekhez

| # | Kérdés | Állapot |
|---|---|---|
| a | Előre-titkosság a v8-ban | **elfogadva:** `0x02` bejegyzés; csak akkor „előre-titkos”, ha minden bejegyzés `0x02` |
| b | Kulcsazonosító-jelzés | **elfogadva:** nincs (próbadekódolás); a `prekey_id` marad; **mérve:** legrosszabb eset 256-nál 27,8 ms (3.3) |
| c | Mikor v8 | **elfogadva:** csak 64 fölött; az olvasó 1–256 között elfogad, teszttel |
| d | Csoportméret | **javítva:** 128 tag, eszközszám küldés előtt látható, a túllépés hiba a számokkal, csonkítás nincs |
| e | Hálózat | **elfogadva:** `FetchPrekeys` (3e-2); szétosztás 3e-3 + SCALING; addig feltöltési összeg, megerősítés, `max_file_mb` |
| f1 | 256 nyitott kód | **elfogadva (2026-12-15): (i)**, kód csak 256-ig, a többi dolgozó kód nélkül jön létre |
| f2 | Importkorlát | **elfogadva (2026-12-15): (i)**, 500 sor / 24 óra / szerver, memóriában, SCALING-sorral |
