# 2BSecret Share: tervezet (v6 formátum + postaláda-szerver)

**Státusz:** tervezet. Nincs implementálva, és nem esett át külső biztonsági felülvizsgálaton. A kriptográfiai részletek (különösen a 5. fejezet) implementálás előtt formális modellezést és külső szakértői átnézést igényelnek.

**Cél:** egy fájl eljuttatása egyik eszközről a másikra úgy, hogy a szerver, a hálózat és (amennyire lehet) egy későbbi kulcskompromittálás sem tudja olvasni, minimális felhasználói lépéssel.

---

## 1. Fenyegetésmodell

**Védünk ellen:**

| Támadó | Amit nem érhet el |
| :--- | :--- |
| Teljesen rosszindulatú vagy feltört szerver | Fájltartalom, fájlnév, kulcsok. A szerver csak titkosított, azonos méretű blokkokat lát. |
| Hálózati támadó (lehallgatás, módosítás) | Ugyanez, plusz a kapcsolat nem hamisítható (kulcs-rögzítés). |
| „Most letárol, később visszafejt” (kvantumgép) | Minden kulcscsere hibrid: X25519 + ML-KEM-768. |
| Későbbi eszköz- vagy kulcslopás | A korábban lehallgatott fájlok (előre-titkosság, egyszer használatos kulcsokkal). |
| Hamis feladó | Minden fájl hibrid aláírást hordoz (Ed25519 + ML-DSA-65), a címzett ismert névjegyhez köti. |
| Kicserélt publikus kulcs | A meghívó ellenőrzi az ujjlenyomatot, kulcsváltozásnál az app megáll. |
| Ellopott, kikapcsolt eszköz | A privát kulcsok Argon2id + OS/hardver réteg mögött vannak. |

**Nem védünk ellen** (ezt őszintén ki kell mondani):

* Az eszközön futó rosszindulatú program vagy billentyűzetfigyelő, amíg az identitás fel van oldva.
* Gyenge jelszó. A program kikényszeríti a minimumot, de a jelszó az utolsó védelmi vonal.
* Metaadatok teljes elrejtése: a szerver látja az IP-címet, az időzítést és a (kerekített) méretet. Ez ellen az app mellett külső eszköz (saját VPN, Tor) véd, az appba nem építünk VPN-t.
* A felhasználó hibája: elveszett jelszó vagy elveszett eszköz mentés nélkül.

A „bombabiztos” nem létezik. A cél az, hogy a fenti listán belül minden támadáshoz kriptográfiai vagy az eszköz fizikai kompromittálását igénylő erőfeszítés kelljen.

## 2. Döntések összefoglalva

| Kérdés | Döntés | Indok |
| :--- | :--- | :--- |
| Mozog-e privát kulcs eszközök között? | **Soha** (kivéve a kifejezetten kért, jelszavas mentést) | Ami nem mozog, az nem szivároghat ki. |
| Több eszköz | **Eszközönként saját identitás**, a feladó minden címzett-eszköznek külön „slotot” készít | Egyszerűbb és biztonságosabb, mint közös kulcs párosítása. |
| Kulcscsere | **Hibrid X25519 + ML-KEM-768** (a meglévő v5 alapja) | Kvantumbiztos és klasszikus védelem együtt. |
| Előre-titkosság | **Egyszer használatos hibrid prekey-ek** (Signal PQXDH-szerű) | Később ellopott kulcs a régi fájlokat nem nyitja. |
| Feladó-hitelesítés | **Hibrid aláírás: Ed25519 + ML-DSA-65**, mindkettőnek érvényesnek kell lennie | Hosszú életű, ezért kvantumbiztosnak kell lennie. |
| Szállítás | **TLS 1.3 + szerverkulcs-rögzítés (pinning)**, CA nélkül is működik | LAN-on domain és Let's Encrypt nélkül is használható. |
| Postaláda-azonosító | **Véletlen 128 bites, rotálható**, nem az ujjlenyomatból számolt | Ne lehessen az identitást a szerveren követni. |
| Feltöltés jogosultsága | **Névjegyenkénti, visszavonható feltöltő-token** | Nincs nyílt feltöltő; nincs fiók. |
| Szerver | Kis Rust program, **nincs fiók, nincs felhasználói adat** | Kis támadási felület. |
| Linkes megosztás | **Nem része** | A linkkel bárki visszafejthet, ellentétes a céllal. |
| In-app VPN | **Elvetve** | Az E2E mellett nincs mit védenie, rendszergazdai jogot kér, NAT-gondok. |
| Közös identitás több eszközön | **Elvetve** | Privát kulcsot kellene mozgatni. |

## 3. Kulcsok és identitás

Minden eszköz generál:

| Kulcs | Algoritmus | Élettartam | Cél |
| :--- | :--- | :--- | :--- |
| **IK_sig** (identitás-aláíró) | Ed25519 + ML-DSA-65 | hosszú | Feladó-hitelesítés, prekey-aláírás |
| **SPK** (aláírt prekey) | X25519 + ML-KEM-768 | kb. 1 hét (rotálva) | Tartalék, ha elfogynak az egyszeriek |
| **OPK[ ]** (egyszer használatos prekey-ek) | X25519 + ML-KEM-768 | egy fájl | Előre-titkosság |
| **MAK** (postaláda-hitelesítő) | Ed25519 | hosszú | Belépés a postaládába (online hitelesítés, ezért elég a klasszikus) |

* Az SPK-t és az OPK-kat az IK_sig mindkét algoritmusával alá kell írni. A feladó ellenőrzi az aláírást, mielőtt használná.
* Az OPK-kból egy köteg (pl. 100) van fent. Ha 20 alá esik, az app feltölt újat.
* **Ujjlenyomat:** az IK_sig összes publikus kulcsából SHA-512/256 (256 bit). Megjelenítve Signal-féle „biztonsági szám” (60 számjegy) és QR-kód.
* Minden privát kulcs a jelenlegi kétrétegű védelemmel kerül lemezre (Argon2id + DPAPI/keyring), lehetőség szerint hardveres (TPM / Secure Enclave / StrongBox) csomagolóval kiegészítve.

## 4. Meghívó és névjegy hozzáadása

A meghívó (QR-kód vagy szöveges kód) tartalma:

```
version, server_url, server_spki_pin (SHA-256),
mailbox_id, upload_token (egyszer használatos, rövid lejáratú),
IK_sig publikus kulcsok (Ed25519 + ML-DSA-65), ujjlenyomat (256 bit)
```

1. B megjeleníti a meghívót. A meghívó a feltöltő-tokent is tartalmazza, ezért **csak azon a csatornán adható át, ahol B és A találkozik** (kamera, vagy bizalmas üzenet).
2. A beolvassa. Az app a QR-ból **automatikusan összeveti az ujjlenyomatot**, így nincs külön ellenőrzés. Kézi bevitelnél a biztonsági számot kell összehasonlítani.
3. A az első fájlja előtt egy „névjegy-elfogadás” üzenetet küld B postaládájába (A saját meghívójával, B-nek titkosítva). B appja a beolvasás után automatikusan felveszi A-t. **Egy beolvasással mindkét irány megvan.**
4. **Kulcsváltozás:** ha egy névjegy identitása megváltozik, az app megáll, és csak újabb ellenőrzés után folytatja. Csendes elfogadás nincs.
5. **Eszköz visszavonása:** a felhasználó kiveheti az elveszett eszközt a saját eszközlistájából, és a névjegyek szólnak a feladóknak, hogy többé ne készítsenek neki slotot.

## 5. A fájlüzenet (v6 formátum)

A v6 egy fájl, több címzett-eszköz. A jelenlegi v5 egycímzettes, ezért új verzió kell.

### 5.1 Szerkezet

```
[Külső fejléc (nyílt, de a titkosított részek AAD-ja)]
    MAGIC "2BRECIP\0", VERSION = 6, slot_count, chunk_size, padded_len

[Slotok, címzett-eszközönként]
    slot_tag     = H(címzett-eszköz azonosítója ‖ prekey_id) (rövid, nem hivatkozható identitásra)
    prekey_id
    eph_x_pub    (32 bájt)
    kem_ct       (1088 bájt, ML-KEM-768)
    wrapped_file_key = AES-256-GCM-SIV(header_key, véletlen nonce, file_key, AAD = külső fejléc ‖ slot_tag)

[Titkosított metaadat-blokk]   (file_key alatt, AES-256-GCM-SIV)
    sender_ik_fingerprint, eredeti fájlnév, chunk_count, msg_id, időbélyeg, fájlméret,
    sender_signature (Ed25519 + ML-DSA-65)

[Adat-chunkok]  1 MiB, AES-256-GCM-SIV, nonce a chunk sorszámából (mint v5), padding a végén
```

### 5.2 Kulcsszármaztatás slotonként

A feladó a címzett-eszköz egy OPK-ját használja (ha nincs, az SPK-t, ekkor ennek a fájlnak az előre-titkosságát a SPK rotációja korlátozza).

```
(kem_ct, ss_kem) = ML-KEM-768.Encaps(OPK.ek)
ss_x             = X25519(eph_x_priv, OPK.x_pub)
header_key       = HKDF-SHA256(
                      salt = eph_x_pub ‖ kem_ct ‖ OPK.x_pub ‖ H(OPK.ek) ‖ címzett_IK_ujjlenyomat,
                      ikm  = ss_x ‖ ss_kem,
                      info = "2BSecret v6 slot key")
```

A kombináló lépés a **publikus kulcsokat és a rejtjelezett szöveget is tartalmazza** (X-Wing-szerű kötés), így egy később felfedezett gyengeség sem engedi a részek átkötését.

### 5.3 Feladó-hitelesítés

* A `sender_signature` a következő adatokra készül, hibrid módon: tartomány-elválasztó szöveg ‖ külső fejléc ‖ az összes slot ‖ címzettek ujjlenyomatai ‖ a metaadat ‖ **a titkosított adat-chunkok SHA-256 lánchash-e**.
* A feladó identitása a titkosított blokkban van, ezért a szerver nem látja, ki küldte.
* A címzett a visszafejtés során számolja a lánchasht, és **az aláírás ellenőrzése után** véglegesíti a kimeneti fájlt. Ismeretlen feladó esetén az app alapból elutasít, vagy kifejezett jóváhagyást kér.

### 5.4 Előre-titkosság és az ára

* Sikeres visszafejtés és aláírás-ellenőrzés után a címzett **biztonságosan törli** az OPK privát felét. Ugyanarra a fájlra újabb visszafejtés nem lehetséges, ezért a felhasználónak el kell mentenie a kapott fájlt. Erről az app egyértelműen figyelmeztet.
* Aki újra is vissza akar tudni fejteni, annak két mód közül választ:
  * **Postaláda (alapértelmezett):** előre-titkos, egyszeri.
  * **Archív:** a címzett statikus kulcsára készül (a mostani v5 viselkedés), újra visszafejthető, de nincs előre-titkossága. Az app jelzi ezt.
* Az OPK-t csak sikeres visszafejtés után töröljük, lejárat után (pl. 30 nap) pedig a megmaradtat is. Egy hibás üzenet így nem éget el kulcsot.
* **Visszajátszás elleni védelem:** az OPK egyszer használatos, a törlése után ugyanaz az üzenet nem nyitható meg újra.

### 5.5 Méretrejtés

A tartalom **Padmé-paddinggel** kerül kerekítésre, így a szerver csak durva méretet lát (a kiszivárgó információ logaritmikusan kicsi).

## 6. Postaláda-szerver

Egy kicsi, felhasználófiók nélküli Rust szolgáltatás. Az eszközök kulcsa a „fiók”.

| Végpont | Jogosultság | Cél |
| :--- | :--- | :--- |
| `PUT /v1/m/{mid}/prekeys` | postaláda-tulajdonos (MAK aláírás) | SPK és OPK-k feltöltése |
| `POST /v1/m/{mid}/bundle` | névjegy feltöltő-tokenje | Egy címzett-bundle lekérése. A szerver **atomikusan** kiad egy OPK-t, és jelöli használtként. |
| `PUT /v1/m/{mid}/files/{fid}/{part}` | névjegy feltöltő-tokenje | Fájl feltöltése, újraindítható darabokban |
| `GET /v1/m/{mid}/files` | postaláda-tulajdonos | Érkezett fájlok listája |
| `GET /v1/m/{mid}/files/{fid}/{part}` | postaláda-tulajdonos | Letöltés |
| `DELETE /v1/m/{mid}/files/{fid}` | postaláda-tulajdonos | Nyugtázás, a szerver azonnal töröl |

* **Hitelesítés:** a tulajdonos kihívás-válasz aláírással lép be, amely a TLS-csatornához van kötve (exporter-kötés), így továbbítani nem lehet.
* **Feltöltő-token:** névjegyenként véletlen 256 bit, a szerver csak a hash-ét tárolja. Visszavonható. Kvóta és sebességkorlát tokenenként, így egy kompromittált névjegy sem tudja kimeríteni a kulcsokat vagy a tárat.
* **Tárolás:** csak átlátszatlan bájtok. Alapértelmezett lejárat 7 nap, nyugtázás után azonnali törlés. Nincs fájlnév, nincs felhasználónév.
* **Naplózás:** alapból nincs IP-napló.
* **Visszajátszás/elavult bundle:** az SPK és az OPK-k aláírása időbélyeget tartalmaz, a feladó elutasítja a N napnál régebbi bundle-t, így a szerver nem tud régi kulcsot ráerőltetni.
* **Működés:** nem root, csak olvasható fájlrendszer, Docker; LAN-módban öntanúsítvány + pin, domain-módban normál tanúsítvány + pin.

## 7. Szállítási réteg

* **TLS 1.3**, `rustls`, a kliens a meghívóban kapott **szerverkulcs-ujjlenyomatot (SPKI pin)** ellenőrzi. Domain-módban a CA-ellenőrzés mellett is érvényes a pin.
* Ha a rustls kriptoszolgáltatója támogatja, a **hibrid X25519 + ML-KEM TLS-kulcscsere** be van kapcsolva.
* A pin cseréje: a szerver két pint hirdet (aktuális és következő), így a rotáció nem szakítja meg a kapcsolatot.
* A TLS csak mélységi védelem: minden tartalom akkor is E2E titkosított, ha a TLS-t feltörnék.

## 8. Kliens oldali védelem

* **Jelszó:** minimum 12 karakter vagy erősségellenőrzés (zxcvbn ≥ 3), jelmondat-generátor.
* **Argon2id:** a jelenlegi 64 MiB / 3 / 4 helyett célérték kb. 1 másodperc feloldási idő, legalább 256 MiB; a paraméterek az identitásfájlban vannak, így a régiek is megnyílnak.
* **Memória:** `Zeroizing`, `mlock`/`VirtualLock`, core dump és Windows hibajelentés-dump tiltása, a feloldás csak a művelet idejére tart, **tétlenség esetén 5 perc után az app automatikusan zár**.
* **Fájlírás:** minden kulcsfájl atomikusan íródik (ideiglenes fájl + `fsync` + átnevezés).
* **Mentés:** az egyetlen kijárat a privát kulcsnak a **jelszóval védett, kifejezetten kért export** (Argon2id + AES-256-GCM-SIV), figyelmeztetéssel.
* **Biztonságos törlés előtt:** a kimeneti fájl `fsync`-je és próbadekódolás.
* **Naplózás:** titkos adat soha nem kerül naplóba, nincs telemetria.

## 9. Implementációs szabályok

* **Nincs saját primitív.** Csak auditált, széles körben használt komponensek: RustCrypto, `rustls`. Az `ml-kem` és az `ml-dsa` viszonylag új, ezért a hibrid felépítés kötelező, és a crate-ek állapotát (audit, ismert hibák) a kiadás előtt újra ellenőrizni kell.
* A protokoll külön crate-ben, `#![forbid(unsafe_code)]`-dal.
* Tesztvektorok, property-alapú tesztek, **fuzzolás** (`cargo-fuzz`) minden bemeneti elemzőre (fejléc, slotok, meghívó, szerverkérések).
* Összehasonlítások állandó idejűek (`subtle`), minden származtatásnál tartomány-elválasztó (`info`) szöveg.
* **Nincs visszaminősítés:** a kliens a minimális elfogadott verziót kikényszeríti, a v5-ös fájlok csak az „Archív” módban nyílnak.
* CI: `cargo audit`, `cargo deny`, `cargo vet`; `--locked` build; reprodukálható build, aláírt kiadások, SBOM.
* **A kiadás előtt:** a kézfogás formális modellezése (Tamarin vagy ProVerif), majd külső szakértői audit. Ennek elvégzése nélkül nem szabad „biztonságosként” hirdetni.

## 10. Megvalósítási fázisok

| Fázis | Tartalom | Szerver kell? |
| :--- | :--- | :--- |
| **0. Keményítés** (kész, 0.5.x utáni kiadatlan állapot) | Jelszóerősség, atomikus írás, mentés/export, `fsync` + próbadekódolás törlés előtt, Argon2id emelés, automatikus zárolás | nem |
| **1. Identitás és névjegyek** (kész, 0.6.0) | IK_sig (hibrid), meghívó (fájl, nem QR, lásd a 12. fejezetet), v6 formátum (többcímzetteses, feladó-aláírás, Padmé) a jelenlegi kézi fájlátadással; a kulcsváltozás-figyelés a 12. fejezet szerint egyszerűsödött | nem |
| **2. Postaláda** (kész, 0.7.0, lásd a 13. fejezetet) | Szerver, TLS + pinning, feltöltő-tokenek, küldés/fogadás felület (előkulcsok nélkül) | igen |
| **3. Előre-titkosság** | SPK/OPK kezelés, bundle-kiadás, törlés használat után | igen |
| **4. Lezárás** | Hardveres kulcstárolás, TLS PQ, formális modell, külső audit, aláírt csomagok | igen |

Az 1. fázis szerver nélkül is használható, és a 0. fázis már ma javítja a jelenlegi programot.

## 11. Ismert kockázatok és nyitott kérdések

* **Kulcsok elfogyása:** egy rosszindulatú névjegy kimerítheti az OPK-kat. Ellene a tokenenkénti sebességkorlát véd, a tartalék az SPK (gyengébb előre-titkosság az adott időszakra).
* **IK_sig ellopása:** a támadó a tulajdonos nevében küldhet. Helyreállítás: új identitás és minden névjegy újraellenőrzése.
* **Szerver mint metaadat-forrás:** IP, időzítés, durva méret. Saját szerveren (LAN vagy saját domain) ez a saját adatod.
* **Eszközvesztés:** a visszavonás csak akkor hatásos, ha a névjegyek értesülnek róla.
* **Ismeretlen a `ml-dsa` crate pontos kiforrottsága** a megvalósítás időpontjában; ez a 9. fejezetben szereplő ellenőrzés tárgya.
* Elvetett ötletek (ha később mégis felmerülnek): linkes megosztás, közös identitás több eszközön, beépített VPN, szerveroldali kulcskönyvtár bizalmi kulcsokkal.

## 12. Az 1. fázis tényleges megvalósítása (0.6.0): eltérések a tervtől

Az 1. fázis a fenti tervből szerver nélkül megvalósítható részt adja. Ahol a megvalósítás eltér a tervtől, itt az indoklás. A 3., 4., 5. fejezet a teljes (3. fázisig tartó) célállapotot írja le, ez a fejezet az aktuális kódot.

| Terv | Megvalósítva az 1. fázisban | Miért |
| :--- | :--- | :--- |
| Meghívó **QR-kód** vagy szöveges kód | Meghívó **fájl** (`.2binvite`), önaláírt | A négy publikus kulcs együtt kb. 3,2 KB (ML-KEM 1184 + ML-DSA 1952 + 2×32 bájt), ez meghaladja a QR-kód kapacitását (kb. 2,9 KB bináris adat a legnagyobb méretben). Szerver nélkül a meghívó nem is hordoz szerver-URL-t vagy tokent. A QR később, a 2. fázisban kerülhet vissza egy rövid, a kulcsokat csak ujjlenyomattal hivatkozó formában. |
| Ujjlenyomat: SHA-512/256 az IK_sig kulcsairól | **SHA-256, 256 bit, mind a négy publikus kulcs fölött** (X25519, ML-KEM, Ed25519, ML-DSA), tartomány-elválasztással és hossz-előtagokkal | Az identitás a teljes kulcskészlet; a v5 ujjlenyomat (128 bit, két kulcs) a régi fájlokhoz változatlan marad. |
| Biztonsági szám + QR automatikus egyeztetés | 60 számjegyes biztonsági szám (SHA-512 alapú, a két ujjlenyomatból, sorrendfüggetlenül), kézi egyeztetés, „megerősítettnek jelölés” | QR nincs, lásd fent. A névjegy alapból „nem megerősített”, és a felület ezt végig jelzi. |
| `slot_tag` + `prekey_id` a slotokban | **Nincs slot-azonosító:** a címzett a slotjait kipróbálással nyitja | A fájl így semmilyen címzett-azonosítót nem tartalmaz (jobb adatvédelem); a költség címzettenként egy ML-KEM-dekapszuláció (max. 64 slot). |
| OPK/SPK előkulcsok, előre-titkosság | **Még nincs:** a slotok a címzett tartós X25519 + ML-KEM kulcsaihoz kötöttek | Az előkulcsokhoz szerver kell (3. fázis). Az 1. fázis v6 fájljai ezért a v5-tel azonos előre-titkossági szinten vannak: ha a címzett privát kulcsa később kiszivárog, és a fájl megvan, visszafejthető. A slot kulcs-levezetése a címzett kulcsait már most tartalmazza (X-Wing-szerű kötés), így a 3. fázis csak a kulcsforrást cseréli. |
| `sender_signature` a metaadat-blokkban | Az aláírás a fájl **végén egy záradékban** van, a feladó publikus csomagja a lezárt metaadatban | Az aláírás a titkosított chunkok lánchash-e fölött készül, amit csak a chunkok kiírása után ismerünk; így a titkosítás egy menetben, memóriában tartott fájl nélkül megy. A visszafejtés a kimenetet ideiglenes fájlba írja, és csak a sikeres aláírás-ellenőrzés után teszi a helyére. |
| Aláírt adat: külső fejléc, slotok, metaadat, lánchash | Fejléc SHA-256 (slotokkal és a lezárt metaadattal együtt) ‖ a chunk-rekordok láncolt SHA-256-ja, tartomány-elválasztóval; mindkét aláírás (Ed25519 és ML-DSA-65) kell | A chunk AAD-ja ezen felül a fejléc-hash, a sorszám és az „utolsó chunk” jelző. |
| — (a tervben nincs) | **Kulcs-elköteleződés** a fejlécben (HKDF-ből levezetett érték a fájlkulcsról) | Többcímzetteses fájlnál egy rosszindulatú feladó különböző kulcsokat tehetne a különböző slotokba. A GCM-SIV nem kulcs-elkötelező, ezért az elköteleződés kényszeríti, hogy mindenki ugyanazt a kulcsot kapja. |
| — | **Lezárt metaadat 512 bájtos blokkokra kerekítve** | A fájlnév hossza és a hosszok számjegyei ne látsszanak a fejléc méretéből. |
| Padmé | Padmé, legalább 4096 bájt, legfeljebb 64 címzett | A kis fájlok mérete nem különböztethető meg. |
| Kulcsváltozás-figyelés: az app megáll és újabb ellenőrzést kér | A névjegy azonosítója az ujjlenyomat. **Egy új kulcsú partner új, ismeretlen identitásként jelenik meg**, és az „ismeretlen feladó” szabály (alapból elutasít) vonatkozik rá; a régi névjegy érintetlen marad | Csendes lecserélés így lehetetlen. Külön „ez a névjegy kulcsot váltott” üzenet és kulcs-migráció még nincs. |
| Névjegy-elfogadó üzenet a postaládába (4/3. pont) | Nincs, a meghívócsere kétirányú, kézi | Szerver nélkül nincs hová küldeni. A 2. fázisban jön. |
| Eszköz visszavonása | Nincs | Visszavonási lista és értesítés a postaládával együtt értelmes (2. fázis). |
| A titkosítás nem kér jelszót (v5) | **A v6 titkosítás kéri a mesterjelszót** | Az aláíráshoz a titkos aláíró kulcsot fel kell oldani. A régi identitások aláíró kulcsai ekkor jönnek létre (egyszeri, kör-ellenőrzött frissítés, a régi `identity.json` megmarad). |

### Amit az 1. fázis garantál

* **Hitelesség:** a visszafejtett fájlt a feladó mindkét aláíró kulcsa aláírta, és minden bájt (fejléc, slotok, chunkok sorrendje és tartalma) hiteles; módosítás, csonkolás, toldás, átrendezés, aláírás-csere kimutatható.
* **Egyezés:** minden címzett pontosan ugyanazt a tartalmat kapja (kulcs-elköteleződés).
* **Adatvédelem a megfigyelővel szemben:** a fájlból nem látszik a feladó, a címzettek, a fájlnév, a pontos méret.
* **Kvantum-ellenállás:** a kulcscsere és az aláírás is hibrid (klasszikus + posztkvantum), mindkét fél kell az érvényességhez.

### Amit az 1. fázis NEM garantál

* **Előre-titkosság:** lásd fent (3. fázis).
* **Letagadhatóság:** az aláírás bizonyíték a feladóra (nincs „deniability”).
* **A meghívócsere hitelessége** a biztonsági szám önálló egyeztetése nélkül: a meghívó önaláírt, tehát a közbeékelődő támadót csak az egyeztetés fogja meg.
* **Helyi támadó elleni védelem a névjegyek fájlján:** a `contacts.json` ujjlenyomatait a betöltés ellenőrzi, de a fájl nincs MAC-elve (4. fázis: a lista védelme az identitás kulcsával).
* **Külső audit, formális modell:** még nem történt (lásd a 9. fejezetet). A formátum új, ezért kiadás előtt független szakértői átnézés javasolt.

## 13. A 2. fázis tényleges megvalósítása (0.7.0): eltérések a tervtől

A 6. és 7. fejezet a végleges (3. fázisos) képet írja le. A 2. fázis ennek az előkulcsok nélküli része, néhány tudatos egyszerűsítéssel.

**Ami a terv szerint készült el**
* Fiók nélküli szerver, csak átlátszatlan bájtokat tárol, nincs fájlnév/feladó/címzett, alapból nincs IP-napló; alapértelmezett lejárat 7 nap.
* TLS 1.3 + a szerver kulcsának rögzítése (SPKI-SHA-256 pin); a pin a meghívóban és a szerver-kódban utazik.
* Tulajdonosi belépés kihívás-válasszal, az aláírás a **TLS exporter-értékhez kötött** (`EXPORTER-2BSP-auth-v1`), ezért másik kapcsolaton nem játszható vissza (teszt védi).
* Feltöltő-token: 256 bit véletlen, a szerver csak a tartomány-elválasztott SHA-256 hash-ét tárolja, visszavonható, napi fájl- és bájtkorlát tokenenként.
* Darabolt, folytatható feltöltés; letöltés darabonként; törlés nyugtázáskor (a kliens a sikeres visszafejtés után kéri).

**Eltérések és okaik**
* **Nem HTTP, hanem saját keretezés.** A terv `PUT/GET/DELETE /v1/...` végpontjai helyett hosszelőtagos JSON+test keret fut a TLS fölött (`proto.rs`). Indok: nincs HTTP-értelmező, fejléc-kezelés, átirányítás, chunked kódolás, amiben hiba lehetne; a támadási felület egyetlen szigorú elemző. Minden keret korlátozott (JSON 16 KiB, darab 4 MiB), ismeretlen mező/művelet hiba (az üres műveletek is `{}` struktúra-változatok, mert a serde a `deny_unknown_fields`-t egység-változatnál nem érvényesíti: ezt teszt fogta ki).
* **Nincs előkulcs-végpont** (`prekeys`, `bundle`): a 3. fázis dolga. A feladó a névjegy tartós kulcsaira titkosít, ezért az előre-titkosság még nincs.
* **Beléptetés egyszer használatos kóddal.** A planban a postaláda-létrehozás nem volt kidolgozva. Az üzemeltető `enroll` paranccsal egy `2bsrv1:` kódot ad (cím, pin, egyszer használatos, lejáró token). A kliens a kóddal generálja a MAK-ot, és regisztrálja a publikus felét; a kód a szerveren azonnal elhasználódik. A postaládák száma korlátozott, a hibás kódpróbálkozás lassul.
* **Öntanúsítvány mindig; domain-mód csak pin-nel.** A kliens nem használ CA-t (a pin kizárólagos), ezért a LAN- és a domain-mód ugyanaz; saját tanúsítvány megadható, de a pin a kulcsra szól, ezért a megújításnál ugyanazt a kulcsot kell használni. A „két pin hirdetése" a `config.json` `extra_pins` mezőjével és a szerver-kód több pinjével (legfeljebb 4) valósul meg.
* **Nincs hibrid PQ TLS.** A használt `ring` kriptoszolgáltatóban nincs hibrid X25519+ML-KEM TLS-csoport (tudomásom szerint ezt a rustls az `aws-lc-rs` szolgáltatóval kínálja, ami extra C/CMake függőséget jelentene a Windows keresztfordításnál, ezért most nem kapcsoltam be); a TLS csak mélységi védelem és a belépés kötése, a tartalom E2E hibrid PQ. Terv: 4. fázis.
* **A MAK csak az OS-réteggel védett.** A mesterjelszó-védett MAK-hoz minden lekérdezésnél jelszó kellene, ami a háttér-ellenőrzést kizárná. A MAK-kal csak a titkosított postaládát lehet listázni/letölteni/törölni; tartalmat nem. Ez a 11. fejezet „IK_sig ellopása" kockázatánál enyhébb, de dokumentált (lásd a README-t).
* **Meghívó v2 (aláírt postaláda-hivatkozás), nem QR.** A postaláda (cím, pinek, azonosító, feltöltő-token) a meghívóba kerül, és az aláírt üzenet része (új tartomány-elválasztó előtag: `2BSecret invite v2\0`), így nem cserélhető utólag, és a v1 aláírás nem használható v2-ként. A v1 meghívók változatlanul működnek (postaláda nélkül, kézi küldéssel). Egy névjegy postaládáját csak **újabb**, a névjegy által aláírt meghívó írhatja felül (visszajátszás ellen); a postaláda nélküli meghívó nem törli.
* **Meghívónként külön feltöltő-token** (a terv „névjegyenként"): a meghívó készítésekor még nem tudjuk, ki kapja, de a címke alapján a tulajdonos később azonosítja és visszavonja (`issued_tokens.json` helyi nyilvántartás + `Revoke`).
* **Egy titkosított fájl, több postaláda.** Több címzettnél a v6 fájl egyetlen példánya kerül mindegyik címzett postaládájába (a slotok száma amúgy is látszik a v6 fejlécben). A feltöltés címzettenként külön fut; ha valaki kimarad, a titkosított fájl a bemenet mellett megmarad (`.2brecip`), és az eredeti nem törlődik.
* **A „biztonságos törlés" sorrendje:** szerveres küldésnél az eredeti csak akkor törlődik, ha a titkosított fájl ellenőrzött (visszaolvasás, hash, aláírás) ÉS minden címzettnek sikeres a kézbesítés.
* **Ismeretlen feladó a letöltésnél:** a fájl letöltődik, de a visszafejtés a meglévő „ismeretlen feladó" párbeszédre vár; a szerveren marad, amíg a felhasználó nem törli.

**Védelmi tulajdonságok (mindegyiket teszt védi)**
* Pin-eltérésnél a kapcsolat a kézfogásnál megszakad, az alkalmazásszintű adat el sem indul.
* Rossz/visszavont/idegen postaládához tartozó token, rossz MAK, nem létező postaláda: ugyanaz az általános elutasítás; a hibázó IP lassul és 8 hiba után 10 percre tiltott (csak memóriában).
* Útvonalbejárás (`..`, `/`, nagybetűs vagy rossz hosszú azonosító) kizárt: minden azonosító pontosan 32 kisbetűs hex karakter, mielőtt a fájlrendszer elé kerülne.
* Hibás keret, túl nagy hossz, ismeretlen mező, nyers HTTP: a kapcsolat lezárul, a szerver él.
* Kvóták: fájlméret, postaláda, tokenenkénti napi fájlszám/bájt, függő feltöltések száma, egyidejű kapcsolatok, postaládák száma; az összes beállítható.
* Lejárat: lezárt fájl 7 nap, félbehagyott feltöltés 1 nap; a takarító 5 percenként fut, és a sérült bejegyzéseket is törli.
* Hiányos feltöltés nem zárható le; lezárt fájl nem módosítható; egy kérés testének mérete pontosan az elvárt darabméret.
* Egyidejű feltöltések sértetlenül megérkeznek; a félbeszakadt feltöltés lekérdezés után onnan folytatódik.

**Nyitott kockázatok a 2. fázis után**
* A szerver metaadat-megfigyelő (IP, időzítés, durva méret, feltöltésszám).
* A feltöltő-token bearer titok: kiszivárgott meghívóval kvótán belül lehet spammelni a postaládát (a `Revoke` kizárja; a fogadó ettől még csak ismert aláírótól fogad el fájlt).
* A szerver `lock` egyetlen mutex a metaadat-módosításokra (kis terhelésre szánt, egyszerű, nem skálázódó); nagy üzemeltetéshez adatbázis kellene.
* Nincs forgalom-elemzés elleni védelem (a Padmé a méretet takarja, az időzítést nem).
* A szerver és a kliens formális modellezése és külső audit még hátravan (9. fejezet).
* Az előre-titkosság és az egyszer használatos előkulcsok a 3. fázisban jönnek.


## 14. A 3. fázis tényleges megvalósítása (0.8.0): eltérések a tervtől

A 3. fázis a 3., 5.2., 5.4. és 6. fejezet előre-titkosságát valósítja meg egyszer használatos előkulcsokkal (one-time prekey, OPK). A v6 formátum és az eddigi API-k változatlanok.

**Ami a terv szerint készült el**
* A címzett **hibrid (X25519 + ML-KEM-768) egyszer használatos előkulcsokat** generál, mindegyiket a **hibrid aláíró kulcsával** (Ed25519 + ML-DSA-65) aláírja, és feltölti a saját postaládájába. A feladó a névjegy identitásával ellenőrzi az aláírást; a szerver nem hamisíthat és nem adhat ki más identitás nevében prekey-t.
* A feladó a postaládából egy prekey-t kér ki, a szerver **atomikusan kiadja és törli**; egyidejű kérések sosem kapják ugyanazt (teszt védi).
* A címzett a **sikeres, teljes ellenőrzés után** törli a használt prekey titkos felét (`secure_delete_file`); utána a fájl nem fejthető vissza, akkor sem, ha a tartós kulcs, a mesterjelszó és a teljes lemezállapot kiszivárog.
* A v7 fájl a v6 minden védelmét megtartja (titkosított metaadat, Padmé, kulcs-elköteleződés, láncolt chunk-AAD, hibrid aláírás, több címzett).

**Eltérések és okaik**
* **Nincs „signed prekey" (SPK) tartalék.** A terv egy hosszabb életű aláírt prekey-t is említ arra az esetre, ha az egyszer használatosak elfogynak. Ezt kihagytam: az SPK nem egyszer használatos, tehát kiszivárgása visszamenőleg minden hozzá titkosított fájlt feltárna, vagyis az előre-titkosságot rontaná. A tartalék helyett a feladó **szabályt** kap: `Required` (alapértelmezett: nincs prekey → nincs küldés), `Preferred` (tartós kulcsra, v6-ra esik vissza, és ezt jelzi), `Off`.
* **A v7 fájlban nincs saját slot a feladónak, és nincs tartós kulcsra szóló slot.** Ez szándékos: bármilyen, a tartós kulcsra szóló slot a tartós kulcs kiszivárgásakor visszafejthetővé tenné a fájlt. Következmény: a feladó a saját küldött v7 fájlját nem tudja megnyitni (az eredetit kell megőriznie), a `include_self` beállítás előre-titkos módban nem hat.
* **Új fájlformátum-verzió (v7), nem a v6 kiterjesztése.** A slot a prekey azonosítóját hordozza (`prekey_id`); a v6 fejléc ezt a mezőt nem engedi, a v7 fejléc kötelezően megköveteli, és a verzióbájt az aláírt üzenet része (`2BSIGv6\0` záradék, de a verzió az aláírt tartalomba is bekerül), így egy v7 fájl nem adható ki v6-nak és fordítva (teszt védi). A v7 slot külön tartomány-elválasztót használ, és a slot kulcsába beleszámít a címzett ujjlenyomata és a prekey azonosítója.
* **A prekey-ek titkos fele fájlonként a lemezen** (`prekeys/<id>.opk`), nem egyetlen tárban. Indok: egy prekey törlése így egyetlen fájl biztonságos törlése, nincs közös állapot, amit egy megszakadt írás megsérthetne. A fájl `2BOPK01\0` ‖ létrehozás ideje ‖ nonce ‖ AES-GCM-SIV(X25519 titok ‖ ML-KEM mag); a kulcs az identitás titkából HKDF-fel származik (`2BSecret prekey store key v1`), az AAD tartalmazza az azonosítót és az időt. Aki a mesterjelszót és az OS-réteget nem tudja kinyitni, a fájlokat sem tudja olvasni.
* **A prekey aláírt üzenete:** `2BSecret prekey v1\0` ‖ hosszelőtagos(tulajdonos ujjlenyomata) ‖ azonosító ‖ X25519 ‖ ML-KEM kulcs ‖ létrehozás ideje. A feladó legfeljebb **30 napos** (és legfeljebb 1 nap jövőbeli) prekey-t fogad el; a helyi titkos felet 45 napig őrizzük (a feladó elfogadási ideje + a szerver megőrzése, hogy a még úton lévő fájl ne vesszen el), a szerver 30 napig tárolja.
* **Utántöltés csak akkor, ha a mesterjelszó rendelkezésre áll.** Az aláíráshoz és a tár kulcsához kell, ezért a háttérellenőrzés (jelszó nélkül) nem generál. A GUI a `Check mailbox now` hívásakor (és az automatikus ellenőrzéskor, ha a jelszó be van írva) tölt: 20 alá esve legfeljebb 100-ra egészíti ki. Sikertelen feltöltésnél a most létrehozott helyi titkok törlődnek.
* **Egy postaláda legfeljebb 200 prekey-t tárol; egy feltöltő-token naponta legfeljebb 50-et kérhet ki** (`token_prekeys_per_day`; a régi konfigurációban hiányzó mezők alapértéket kapnak, ezt teszt védi). Ez korlátozza, hogy egy kiszivárgott meghívó a postaláda prekey-készletét kiürítse.
* **A kiadott prekey akkor is elvész, ha a küldés később meghiúsul** (hálózati hiba, megszakítás). Ez tudatos: a visszatétel visszajátszási és megosztási hibákat nyitna; az elveszett prekey csak egy felhasznált kvótaegység, a címzett pótolja.
* **Egy v7 fájl egy példánya kerül mindegyik postaládába** (mint a v6-nál), de minden címzetthez saját prekey-slot tartozik; egy címzett csak egyszer fejtheti vissza a fájlt, mert a slotja a saját prekey-ét használja fel.

**Védelmi tulajdonságok (mindegyiket teszt védi)**
* Visszajátszás: ugyanaz a v7 fájl másodszor nem fejthető vissza, még ha a támadó a címzett teljes, aktuális állapotát és a jelszavát is ismeri.
* Módosított slot, prekey-azonosító, törzs, aláírás-záradék, csonkolt vagy a verzióbájtjában átírt fájl: elutasítva, és a prekey **nem fogy el**; ugyanígy rossz jelszónál és ismeretlen feladónál. A hibátlan fájl ezután még megnyílik, és csak ekkor törlődik a kulcs.
* A feladó nem fogad el módosított, elavult, jövőbeli vagy más identitás nevében kiadott prekey-t, ismétlődő prekey-t egy fájlban, és üres címzett-listát.
* A feladó nem tudja megnyitni a saját v7 fájlját; a v6 fájl a tartós kulccsal továbbra is nyitható.
* Idegen vagy visszavont token, hamis token nem kérhet ki prekey-t; a postaládák prekey-készlete egymástól független; a hibás alakú, ismétlődő, jövőbeli és túl sok prekey feltöltése elutasított.

**Ismert korlátok a 3. fázis után**
* A szerver **visszatarthat** prekey-ket (szolgáltatás-megtagadás), vagy `Preferred` módban a visszaesést kényszerítheti ki; hamisítani nem tud. Ezért az alapértelmezés `Required`.
* A **fel nem használt prekey-ek** a titkos felükkel együtt a lejáratig (45 nap) a lemezen maradnak; akinek ez idő alatt hozzáférése van a géphez és a mesterjelszóhoz, a még el nem küldött fájlokra vonatkozó kulcsokat megszerezheti. A kompromittálódás gyanújánál a `discard_local_prekeys` és a szerveren a `ClearPrekeys` törli őket.
* A **törlés SSD-n fizikailag nem garantált** (kopásszabályozás, TRIM); az előre-titkosság ezért a „szoftveres" törlésre épül, nem hardveres garanciára.
* Aki a titkosított fájlt megszerezte, **és a kulcs törlése előtt** a gépet is birtokolta, még visszafejtheti (az előre-titkosság a későbbi kompromittálódás ellen véd).
* A kapott fájlt **csak egyszer** lehet visszafejteni: a visszafejtés után a kapott (kititkosított) fájl az egyetlen másolat. A GUI ezt kiírja.
* A TLS továbbra is klasszikus (PQ-TLS: 4. fázis); a tartalom hibrid post-quantum titkosítású.
* A formális modellezés, a hardveres kulcsok és a külső audit a 4. fázisra maradt.


## 15. A 4. fázis (0.8.1): belső biztonsági átvilágítás és fuzzolás

Ez **nem külső audit**: a kódot egy, a fejlesztéstől független átvilágító (külön ügynök, a kód ismerete nélkül, csak az olvasható forrással és a terv 12–14. fejezetével) és a saját fuzz-tesztek vizsgálták. Külső, emberi audit és a formális modell továbbra is hátravan.

**Találatok és kezelésük**
1. *(közepes-magas, javítva)* A `List` válasz egy 16 KiB-os keretben fér el (~180 fájl); egy feltöltő-kulcs apró fájlokkal ezt túllépve tartósan használhatatlanná tehette a tulajdonos postaládáját (a szerver a keret-hiba miatt lezárta a kapcsolatot, és törölni sem lehetett). Javítás: postaládánként legfeljebb 120 fájl (`max_files_per_mailbox`), plusz a válasz levágása a keretméretre egy régi, nagy korlátú konfigurációnál; a levágott rész a törlések után sorra elérhető (teszt védi).
2. *(közepes, javítva)* A kapcsolati időtúllépés minden egyes olvasásra vonatkozott, nem az egészre: egy bájtonként csorgó kapcsolat örökre életben maradt, és 64 ilyennel a szerver elérhetetlenné vált. Javítás: teljes határidők (kézfogás 10 s, kérés-keret 60 s, test 180 s) és IP-nkénti kapcsolatkorlát (`max_connections_per_ip`, alap 16).
3. *(közepes, javítva)* A kliens a szerver fájlleírásait ellenőrzés nélkül használta: egy rosszindulatú szerver nem hex azonosítóval a GUI-t összeomlaszthatta (a `panic = "abort"` miatt az egész program leállt), hamis mérettel gigabájtokat tölthetett le. Javítás: a `list` eldobja a szerkezetileg hibás bejegyzéseket, a letöltés is ellenőriz, a GUI nem szeletel ellenőrizetlen szöveget. A javítás tesztelése egy valódi, `u64::MAX` méretnél fellépő egész-túlcsordulást is felfedett (javítva).
4. *(közepes-alacsony, részben javítva)* Egy feltöltő-kulcs `UploadBegin` hívásokkal (adat nélkül) lefoglalhatta a postaláda teljes kvótáját. Javítás: a tokenenkénti napi bájtkorlát alapértéke 1 GiB (a postaláda 4 GiB-ja helyett). A már meglévő konfigurációkban a régi érték marad: ott érdemes a `token_bytes_per_day`-t a `max_mailbox_bytes` negyedére állítani.
5. *(alacsony-közepes, javítva)* A prekey-utántöltés minden hibánál törölte a helyi titkokat, miközben a szerveren a publikus felek már ott lehettek (elveszett válasz): az arra küldött fájlok visszafejthetetlenek lettek volna. Javítás: törlés csak a szerver egyértelmű elutasításakor; a szerver a köteget mindent-vagy-semmit alapon tárolja; a helyi (fel nem használt) prekey-ek száma korlátozott.
6. *(alacsony, javítva)* A feltöltési darab beillesztése (`rename`) a zár elengedése után történt, ezért egy lassan küldött darab felülírhatott egy közben lezárt fájlt. (A végpontok közötti hitelesítés ezt észlelte volna.) Javítás: újraellenőrzés a zár alatt a beillesztés előtt.
7. *(alacsony, javítva)* A kliens a szerver `size`/`parts` adatát nem vetette össze, és egy mindig „0 prekey"-t jelentő szerver végtelen helyi kulcsgenerálást válthatott ki. Javítva (lásd 3. és 5.).
8. *(alacsony, nem javítva, dokumentálva)* Az adminisztrációs parancsok (`enroll`, `delete-mailbox`) fájlzár nélkül írják az adatkönyvtárat a futó szerverrel egy időben; ritka versenyhelyzetben egy elhasznált beléptető-token visszakerülhet. Alacsony kockázat (az üzemeltető hívja, a token egyszer használatos és lejáró); megoldás: fájlzár (`flock`), későbbi kiadásra.
9. *(alacsony, javítva)* A takarítás az elfogadó szálon, a globális zár alatt futott. Javítás: külön szál.
10. *(alacsony, részben javítva)* A titkosított kimenet `File::create`-tel jött létre (szimbolikus linket követ). Javítás: `create_new`. A `hard_link` sikertelensége utáni `rename` tartalék ablaka (helyi támadó a kimeneti könyvtárban) megmaradt, mert a helyi támadó ellen a program amúgy sem véd (lásd 1. fejezet).

**Információs megjegyzések (nem javítva)**: a hibás belépések korlátozása IP-nkénti és csak elfogadáskor érvényesül (a kulcsok 256 bitesek, ezért ez nem kihasználható); `Preferred` módban a prekey-aláírás hibája ugyanúgy visszaesést okoz, mint a hiányzó prekey (a felület jelzi, hogy nincs előre-titkosság, az okot nem); a kiszolgáló visszajátszhat egy már felhasznált prekey-t (csak visszafejthetetlen fájl lesz belőle); az ML-KEM-mag néhány ideiglenes másolata nincs kinullázva.

**Fuzzolás**
* Mutációs tesztek (`cargo test`): a JSON-típusok és keretek 20 000–20 000 módosításon, a v6/v7 fejlécelemző minden bájt három bitjén, minden csonkolási hosszon, 3000 véletlen módosításon és a hosszelőtag szélső értékein (a hibátlan fájlt sosem tévesztik össze, a hibásat mindig elutasítják); 1500 módosított meghívó közül egy sem ad más identitást vagy nevet; az élő szerver 150 véletlen kerettel utána is kiszolgál.
* Lefedettség-vezérelt fuzz (`fuzz/`, `cargo-fuzz`, AddressSanitizer): `request_frame`, `v6_header`, `json_types`, `invite_file`; összesen kb. 6 M végrehajtás, hiba nélkül. A mutációs tesztek a CI-ben mindig futnak; a hosszabb fuzz-futtatás kézi.

**Ami még hátravan (nem része a 0.8.1-nek):** külső emberi audit, a protokoll formális modellje, hibrid PQ-TLS, hardveres kulcsok.
