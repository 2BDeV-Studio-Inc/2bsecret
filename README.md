_English below!_

# 2BSecret

A 2BSecret egy offline, címzetthez kötött (zero-trust) fájltitkosító: az egyik eszköz egy kiválasztott másik eszköznek titkosít egy fájlt, és csak az az eszköz tudja visszafejteni. Szerver nélkül, kézi fájlátadással is működik; ha kényelmesebb, a fájl egy **saját üzemeltetésű postaláda-szerveren** keresztül is eljuttatható, **előre-titkosággal** (a szerver csak átlátszatlan, titkosított bájtokat lát).

> **Állapot:** 0.8.x (a legutóbbi kiadás: 0.8.6). A program belső átvilágításon és fuzzoláson átesett (lásd a [SECURITY.md](SECURITY.md) fájlt), de **külső, független biztonsági audit és formális protokollmodell még nincs.** Ne használd olyan helyzetben, ahol egy esetleges hiba életveszélyt vagy jogi következményt jelentene, amíg ez nem történt meg.

**Letöltés:**

| Forrás | Mi található itt |
| :--- | :--- |
| **Saját CDN** (https://cdn.2bdevon.top/2bsecret/) | Az aktuális Linux kiadás: `twobsecret_<verzió>-1_amd64.deb` és az önálló `twobsecret` bináris, valamint az aláírt `latest.json`, amelyet az önfrissítés használ |
| **GitHub *Releases*** | A telepítők és a kiadási fájlok (Windows, Linux) |
| **Forráskód** | `cargo build --release --locked`, lásd a Fordítás szakaszt |

A CDN-ről letöltött fájl SHA-256 értékét érdemes ellenőrizni, a hash a `latest.json`-ben és a kiadási jegyzetekben szerepel. Debian/Ubuntu alatt: `sudo apt install ./twobsecret_<verzió>-1_amd64.deb`. A program új verziót is tud keresni, kizárólag kérésre (lásd az [Önfrissítés](#-önfrissítés) szakaszt).

## 🔐 Röviden: hogyan működik

* Minden eszköz saját **hibrid kulcspárt** generál: **X25519 + ML-KEM-768** (post-quantum). A két publikus kulcsból együtt számolódik az eszköz **32 karakteres (128 bites) ujjlenyomata**.
* A privát kulcs két, egymástól független rétegben védve kerül a lemezre: **Argon2id** (a helyben megadott mesterjelszóból, 256 MiB / 3 iteráció / 4 szál) és az operációs rendszer hitelesítő-tárolója (**DPAPI** Windowson, **Secret Service / Keychain** Linuxon/macOSon).
* A fájl tartalma 1 MiB-os darabokban, **AES-256-GCM-SIV**-vel titkosított, fájlonként új véletlen kulccsal.
* A fájlkulcs, a címzett ujjlenyomata, a darabszám és az eredeti fájlnév egy **titkosított (sealed) metaadat-blokkban** van; egy megfigyelő a `.2brecip` fájlból nem tudja meg, kinek szól és mi van benne.
* **0.6.0-tól:** az identitáshoz **hibrid aláíró kulcspár** (Ed25519 + ML-DSA-65) is tartozik, így a v6 fájlokat a feladó aláírja, a címzett pedig ellenőrzi, kitől jött. Egy fájl **több címzettnek** is szólhat, a méretét **Padmé-párnázás** takarja, a partnereket **névjegyek** és **meghívófájlok** kezelik. Mindez szerver nélkül működik.
* **0.7.0-tól:** opcionális **postaláda-szerver** (`twobsecret-server`): fiók nélküli, csak átlátszatlan bájtokat tároló, TLS 1.3 + szerverkulcs-rögzítés (pinning) mögött; a fájl a címzett postaládájába kerül.
* **0.8.0-tól:** **előre-titkosság (v7).** A címzett egyszer használatos hibrid előkulcsokat (X25519 + ML-KEM-768) tölt fel, a feladó egyet felhasznál, a címzett a sikeres visszafejtés után biztonságosan törli a használt titkos felet. Ezután a fájl akkor sem fejthető vissza, ha a tartós kulcs és a mesterjelszó később kiszivárog.
* **0.8.1:** belső biztonsági átvilágítás és fuzzolás (10 találat, 7 javítva, 2 részben, 1 dokumentálva).
* **0.8.2:** teljesen újraírt felület (fülek, mindig látható hibajelzés, beépített útmutató, zárolási átfedés) és **aláírt, kizárólag kérésre induló önfrissítés**.
* **0.8.3–0.8.4:** **névjegylista-pecsét** (a `contacts.json` kívülről való módosítását észleli), **visszavonási tanúsítványok** (`.2brevoke`), **parancssori használat** (`twobsecret encrypt|decrypt|…`), **folyamatjelző és megszakítás** a nagy fájloknál, **mappatitkosítás**, Linux asztali integráció (`.desktop`, MIME, Dolphin), **CI** (tesztek, `cargo-deny`/`cargo-audit`, CodeQL, fuzz célok) és a **kiadási kulcs cseréje** (a régi kulcs kiszivárgott, lásd a [SECURITY.md](SECURITY.md) fájlt).

## Használat

**Tipikus használat (v5, egy címzett, szerver nélkül)**

1. B eszközön: mesterjelszó megadása (és megerősítése), majd `Generate this device keypair`.
2. B eszközön: `Export my public key`, a JSON fájl elküldése az A eszközre.
3. A eszközön: `Import recipient public key`, B fájljának kiválasztása. **Az ujjlenyomatot érdemes egy másik csatornán (pl. telefonon) egyeztetni.**
4. A eszközön: fájl kiválasztása, `Encrypt for recipient`. (Opcionálisan az eredeti biztonságos törlése.)
5. A kapott `.2brecip` fájl elküldése B eszközre.
6. B eszközön: mesterjelszó, a fájl kiválasztása, `Decrypt on this device`.

> Az újabb felületen ugyanezek a lépések az **Identity** és a **Files** fülön érhetők el; a gombok feliratai kissé eltérhetnek (pl. `Create my identity`, `Encrypt for this recipient`, `Decrypt selected file`). A beépített **Guide** fül lépésről lépésre végigvezet.

A mesterjelszó bármikor cserélhető (`Change master password`); ez új sóval újra becsomagolja a privát kulcsot, de **nem változtatja meg** a kulcspárt és az ujjlenyomatot, így a címzetteknek nem kell újra importálniuk semmit.

**Megosztás névjegyekkel (0.6.0, v6, aláírt, több címzett, szerver nélkül)**

1. Mindkét félnél: mesterjelszó, a saját név megadása (`My name`), majd `Create my invite…`. A `.2binvite` fájl publikus, bármilyen csatornán elküldhető. Az első meghívó/titkosítás a régi identitásodhoz hozzáadja az aláíró kulcsokat (a kulcspár és az ujjlenyomat nem változik).
2. A másik fél `Import an invite…`: az aláírás ellenőrzése után a partner **nem megerősített** névjegyként megjelenik.
3. **Biztonsági szám egyeztetése egy másik csatornán** (telefon, személyesen): a névjegynél `Safety number`. Mindkét félnek ugyanazt a 60 számjegyet kell látnia. Ha egyezik: `They match — mark as verified`. Ez védi a meghívócserét a közbeékelődő támadótól.
4. Fájl kiválasztása, a címzettek bejelölése (egy vagy több), `Encrypt for selected contacts (save a file)`. Az `Also encrypt for myself` bejelölve a saját küldött fájljaidat is visszaolvashatod.
5. A címzettek a megszokott módon fejtik vissza a fájlt; a program kijelzi, kitől jött, és hogy a feladó megerősített-e. Ismeretlen feladónál a program rákérdez: hozzáadás névjegyként (`Add as contact and decrypt`), egyszeri visszafejtés (`Decrypt once, don't add`), vagy mégse.

**Megosztás postaládával (0.7.0 óta; előre-titkosan 0.8.0 óta, v7)**

1. **Az üzemeltető** (te vagy valaki, akiben megbízol) elindítja a szervert, és minden új felhasználónak ad egy egyszer használatos, lejáró `2bsrv1:` kódot (lásd a [Postaláda-szerver](#-postaláda-szerver-opcionális) szakaszt).
2. **A felhasználó** a **Server** fülön beilleszti a kódot és `Connect`: a program létrehozza a saját postaládáját és a belépő kulcsát. A kód a szerveren azonnal elhasználódik.
3. A meghívó ezután a postaláda-hivatkozást is tartalmazza (cím, szerverkulcs-ujjlenyomat, postaláda-azonosító, **ehhez a meghívóhoz tartozó** feltöltő-token). A meghívót a partner a szokásos módon importálja, a **biztonsági számot egyeztetni kell**.
4. Küldés: a **Server** fülön fájl és címzettek kiválasztása, `Send selected file to selected contacts`. A program a címzett postaládájából kér egy egyszer használatos előkulcsot (a szerver atomikusan kiadja és törli), ellenőrzi az aláírását, és v7 fájlt készít. Az előre-titkosság módja: **Required** (alap: ha nincs előkulcs, nem küld), **Preferred** (visszaesik a tartós kulcsra, ezt a felület jelzi), **Off**.
5. Fogadás: `Check mailbox now`, vagy `Check automatically every minute`. A `Receive` letölti és visszafejti a fájlt; sikeres ellenőrzés után a program törli a fájlt a szerverről és az előkulcs titkos felét a lemezről.
6. **Fontos:** a v7 fájlt **csak egyszer** lehet visszafejteni (ez az előre-titkosság ára), ezért a kapott, kititkosított fájl az egyetlen példány: mentsd el. A feladó a saját elküldött v7 fájlját sem tudja visszanyitni, tehát az eredetit érdemes megőrizni.
7. A feltöltő-token a `Revoke` gombbal visszavonható; egy kiszivárgott meghívó így kizárható.

**Parancssor, mappák, pecsét, visszavonás (0.8.3 óta)**

* **Parancssor:** `twobsecret init`, `encrypt <fájl|mappa> --to <név|ujjlenyomat>… [--self] [--delete-original] [--only-verified]`, `decrypt <fájl.2brecip> [--allow-unknown] [--extract]`, `invite --name <név> --out <fájl>`, `import-invite`, `contacts`, `inspect`. A jelszót a program kéri be (rejtve), vagy `--password-file <fájl>` / `TWOBSECRET_PASSWORD_FILE` adja; parancssori argumentumként **soha** nem adható meg, mert az látszana a folyamatlistában. Másik adatkönyvtár: `--device-dir`. Az `init` is csak erős jelszót fogad el.
* **Mappa titkosítása:** a `Files` fülön `Select folder…`, vagy `twobsecret encrypt <mappa> …`; a mappa tar-archívumba kerül (a szimbolikus linkeket kihagyja), és a visszafejtés `--extract` kapcsolóval (GUI: a visszafejtés után) ki is csomagolja. A kicsomagolás elutasítja az útvonalbejárást és a linkeket.
* **Folyamatjelző és megszakítás:** a titkosítás és a visszafejtés háttérben fut, a felületen folyamatjelző és `Cancel` gomb van; megszakításnál nem marad félkész kimenet.
* **Névjegylista-pecsét:** a `contacts.json` mellett egy operációs rendszer által védett pecsét (`contacts.seal`) van. Ha a listát kívülről módosítják, a program **nem tölti be, és a titkosítás is leáll**, amíg a `Contacts` fülön meg nem nézed a listát és kifejezetten el nem fogadod (`I checked the list — accept it`). Régi verzióról frissítéskor ez egyszer jelenik meg.
* **Visszavonás:** a `Contacts` fül `Revocation` részén előre készíthetsz egy saját `.2brevoke` tanúsítványt (a saját hibrid kulcsoddal aláírt, önmagát hitelesítő fájl); őrizd offline. Ha egy ismerősöd elveszti az eszközét, az ő tanúsítványát importálva a program többé nem titkosít arra a kulcsra, és a tőle érkező fájlról figyelmeztet. A visszavonási lista is pecsétes.
* **Linux asztali integráció:** a `packaging/linux/` mappában `.desktop` fájl, MIME-típus (`.2brecip`, `.2binvite`, `.2brevoke`), Dolphin szolgáltatásmenü és telepítő szkript van; a `.deb` ezeket is telepíti. Windowsra ilyen integráció (jobbklikk-menü, fájltársítás) ma nincs a repóban.

## 🖥️ A felület (GUI)

* **Fülek:** `Guide` (beépített útmutató magyarul és angolul), `Identity` (identitás, jelszó, mentés), `Contacts` (meghívók, névjegyek, biztonsági szám), `Files` (titkosítás, visszafejtés), `Server` (postaláda), `Settings` (beállítások, frissítés).
* **Mindig látható állapotsor:** minden művelet eredménye (siker, figyelmeztetés, **hiba**) színezve, a képernyő alján jelenik meg, nem kell görgetni. A hibák nem tűnnek el csendben.
* **Zárolás:** 5 perc tétlenség után, vagy a `Lock now` gombra a memóriában lévő jelszavak törlődnek. Zárolt állapotban a felület elhalványul, és **semmi sem kattintható a mesterjelszó mezőn, az `Identity` fülön és az útmutatón kívül**; fájlt titkosítani, névjegyet módosítani csak feloldás után lehet.
* **Folyamatjelző:** a hosszú műveleteknél (titkosítás, visszafejtés) sáv és `Cancel` gomb jelenik meg; a felület közben nem fagy le.
* **Fájl húzása** az ablakra kiválasztja a fájlt; a mentő ablakok automatikusan hozzáfűzik a megfelelő kiterjesztést (pl. `.2binvite`).

## 🔄 Önfrissítés

A program **csak kérésre** keres új verziót (`Settings` → `Updates` → `Check for updates`), és az **első használat előtt egyszeri beleegyezést** kér (`Allow and check`). Magától soha nem fordul a hálózathoz, és nem tölt le semmit.

* A kiadó egy **aláírt `latest.json` jegyzéket** tesz a saját CDN-re. Az aláírás **hibrid** (Ed25519 **és** ML-DSA-65), mindkettőnek érvényesnek kell lennie; a nyilvános kulcsok a programba vannak fordítva (`src/update_keys.rs`). Amíg itt nincs kulcs, a program minden frissítést elutasít.
* A jegyzék tartalmazza az **újdonságokat**, a **figyelmeztetéseket** (pl. fájlformátum-változás: az új verzió újabb formátumot ír, vagy régieket már nem olvas), és minden fájl **SHA-256 hash-ét és méretét**. A program ezt megmutatja a letöltés előtt.
* Védelmek: csak HTTPS (átirányítás nélkül, csak a jegyzék gépéről tölt le), **csak újabb verzió** fogadható el (visszaléptetés ellen), a jegyzék **lejár** (befagyasztás ellen), méret- és hash-ellenőrzés, futtatható-fájl fejléc-ellenőrzés.
* Linuxon a futó fájl helyben cserélődik (a régi verzió megszűnik, a jogosultság megmarad). Ha a program mappája nem írható (pl. `.deb` telepítés a `/usr/bin` alatt), a program a letöltött és ellenőrzött csomagot a Letöltések mappába teszi, és kiírja a telepítő parancsot (`sudo apt install …`). Windowson a régi fájl `.old` néven marad a következő indulásig, akkor törlődik.
* A szerver programot (`twobsecret-server`) az önfrissítés nem érinti.
* **Kulcscsere (0.8.4):** a 0.8.2-ben és 0.8.3-ban használt kiadási kulcs titkos fele véletlenül nyilvánossá vált, ezért a 0.8.4-től a program csak egy **új kulcsot** ismer. Az átmeneti időszakban (2027-01-31-ig) a jegyzéket még a régi kulccsal is aláírjuk, hogy a telepített régi példányok frissülni tudjanak; utána a régi kulcsot megsemmisítjük. Ha 0.8.2-t vagy 0.8.3-at használsz, **frissíts**, és lásd a [SECURITY.md](SECURITY.md) fájlt.
* **Kiadás (a kiadónak):** `twobsecret-release keygen|sign|verify|pubkeys`; a titkos `release.key` fájlt tartsd **offline**, a repón kívül. A teljes menetet az [UPDATES.md](UPDATES.md) írja le.

## 🖧 Postaláda-szerver (opcionális)

A `twobsecret-server` egy kicsi, fiók nélküli Rust program. Csak átlátszatlan, titkosított bájtokat tárol: nincs fájlnév, feladó, címzett vagy felhasználói adat, és alapból nincs IP-napló.

**Legegyszerűbb: `twobsecret-server setup`** (vezetett első beállítás, terminál kell). Végigkérdezi az adatmappát, a nyilvános címet (felajánlja a gép címeit), a portot, a figyelő címet, a tanúsítványt (önaláírt vagy saját PEM) és a módot (személyes vagy üzleti). Az összefoglaló jóváhagyásáig semmit nem ír, meglévő vagy nem üres mappát és symlinket soha nem ír felül, hiba esetén csak a saját ideiglenes mappáját törli. A végén kiírja a pint, az első egyszer használatos kódot (figyelmeztet, hogy a terminál görgetési előzményében marad) és a tűzfalhoz szükséges parancsot (nem futtatja). Üzleti módban a cégkulcsot és az első admint is létrehozza; részletek: [docs/BUSINESS-MODE.md](docs/BUSINESS-MODE.md). Szkriptekhez, terminál nélkül az alábbi parancsok valók (a `setup` ilyenkor 2-es kóddal kilép, és nem ír semmit).

```
twobsecret-server --dir ./2bsecret-server-data init --public szerver.example.com:7443
twobsecret-server --dir ./2bsecret-server-data enroll --hours 24
twobsecret-server --dir ./2bsecret-server-data run
```

* `init`: adatkönyvtár, beállítás és (ha nem adsz `--cert`/`--key` párost) önaláírt tanúsítvány. Kiírja a szerverkulcs-ujjlenyomatot (pin). Alapértelmezett figyelő: `0.0.0.0:7443` (TCP; nyisd meg a tűzfalon).
* `enroll`: egy új felhasználónak szóló, egyszer használatos, lejáró `2bsrv1:` kód (alapból 24 óra). A kód tartalmazza a címet és a pint, a felhasználónak semmi mást nem kell beírnia. Ezért bizalmas **és hiteles** csatornán add át (például személyesen): egy útközben megváltoztatott kód a támadó szerverére léptetne be.
* **„Már felhasznált” kód:** ha a kliens azt írja, hogy a kódot már felhasználták, pedig a felhasználó nem használta, valaki más léptetett be vele. Adj új kódot (`enroll`), és töröld a felesleges postaládát: a `list` kiírja a postaládák azonosítóit, a felhasználók a sajátjuk elejét a *Server* fülön látják (`mailbox 1a2b3c4d`). Amelyik egyikükhöz sem tartozik (jellemzően a legújabb: `ls -lt D/mailboxes`), azt a `delete-mailbox ID` törli a tartalmával együtt.
* `run`: indítás. Érdemes nem root felhasználóval futtatni. `status`, `pins`, `list`, `delete-mailbox ID` az üzemeltetéshez; a `status` csak számokat mutat.
* **Átvitel:** TLS 1.3 (`rustls`) és a szerver nyilvános kulcsának SHA-256 **pinje**; CA-t nem használ, ezért LAN-on, domain nélkül is működik. A belépés kihívás-válasz aláírással történik, amely a TLS-kapcsolathoz kötött (másik kapcsolaton nem játszható vissza). A szerver saját, hosszelőtagos JSON+test keretezést beszél (`2bsp/1`), HTTP-értelmező nélkül.
* **Alapértelmezett korlátok** (`config.json`-ban állíthatók): 64 postaláda, 4 GiB postaládánként, 2 GiB fájlonként, legfeljebb 120 fájl postaládánként, feltöltő-tokenenként 50 fájl és 1 GiB naponta, 200 előkulcs postaládánként (tokenenként 50 kiadás naponta), 64 egyidejű kapcsolat (IP-nként 16). A lezárt fájl 7 napig él (nyugtázáskor azonnal törlődik), a félbehagyott feltöltés 1 napig, az előkulcs 30 napig.
* **Hibás belépések:** a hibázó IP lassul, 8 hiba után 10 percre tiltott (csak memóriában).
* **Mit lát a szerver:** IP-címet, időzítést, durva méretet és feltöltésszámot. A tartalmat, a fájlnevet és a feladót nem. Ha ez neked is sok, saját szerveren (LAN, saját domain) ez az adat csak a tiéd; VPN/Tor használata az alkalmazáson kívüli megoldás.

<br>

# Összefoglaló: Változások a 0.3.0, a 0.4.0 és a jelenlegi (0.8.x / v5–v7) verzió között

Az alábbi összefoglaló a régi kód (0.3.0, fájlformátum v2), a köztes 0.4.0 (v4) és a jelenlegi, hibrid post-quantum kód (0.8.x, fájlformátum v5–v7) közötti különbségeket mutatja be.

A régi verzió jellemzői: csak Windows, DPAPI, `VERSION=2`, HKDF‑t használ, de számos biztonsági és funkcionális hiányossággal. A következő verziók ezeket orvosolták, platformfüggetlenné tették az alkalmazást, bevezették a hibrid, kvantumbiztos kulcscserét, a titkosított metaadat-blokkot, az aláírt több-címzettes fájlokat, a postaláda-szervert és az előre-titkosságot.

## 🔧 Főbb változások

_A „—” jelentése: az adott verzióhoz nincs adat / nem releváns._

| Terület | Régi verzió (0.3.0 / v2) | Köztes (0.4.0 / v4) | Jelenlegi (0.8.x / v5–v7) |
| :--- | :--- | :--- | :--- |
| **Verziószám / fájlformátum** | 0.3.0, fájlformátum v2 | 0.4.0, fájlformátum v4 | 0.8.x, fájlformátum v7 (egyszer használatos előkulcs, előre-titkosság) a szerveres küldésnél; v6 (aláírt, több címzett) a kézi fájlos megosztásnál; v5 (`2BRECIP` mágikus bájtok + `VERSION = 5`) az `Encrypt for recipient` gombbal; v3–v7 olvasható |
| **Platform** | Csak Windows (DPAPI) | Windows DPAPI + más OS keyring (cross‑platform) | Windows (DPAPI), Linux (Secret Service), macOS (Keychain); a `keyring` backendje platformonként explicit be van kapcsolva |
| **Kulcscsere** | X25519 | X25519 | **Hibrid X25519 + ML-KEM-768** (post-quantum); a header kulcsa mindkét kulcscseréből származik |
| **Kulcsvédelem** | DPAPI (user scope) | DPAPI (Windows) vagy AES‑256‑GCM‑SIV + OS keyring (Linux/macOS) | Kétrétegű: **Argon2id** mesterjelszó (256 MiB / 3 / 4, AES‑256‑GCM‑SIV wrap) + DPAPI / keyring; az X25519 és az ML-KEM kulcs egyben védett |
| **Header hitelesítés (AAD)** | Csak a `recipient_fingerprint` és `original_name` (nem teljes) | Teljes: tartalmazza az `ephemeral public key`-t, `chunk_size`-t, `chunk_count`-ot is | **Titkosított (sealed) metaadat-blokk**: fájlkulcs, címzett ujjlenyomata, darabszám, eredeti fájlnév; HKDF‑SHA256, az adott kulcscsere-példányhoz kötve |
| **Wrap nonce** | Statikus, csupa nulla (`WRAP_NONCE = [0u8;12]`) | Véletlenszerű, minden titkosításkor új | Véletlenszerű, minden titkosításkor új |
| **Chunk darabszám ellenőrzés** | Nincs | `chunk_count` a headerben, visszafejtéskor ellenőrzés | A darabszám a titkosított metaadatban van, visszafejtéskor ellenőrzött |
| **Chunk sorrend ellenőrzés** | Van (`nonce_from_index`) | Van (ugyanaz) | Van (ugyanaz); csonkolás és átrendezés az AEAD tag ellenőrzése előtt is kiderül |
| **Fájlnév sanitizálás** | Nincs (csak `file_name()` hívás) | `sanitize_filename()` – véd path traversal és veszélyes karakterek ellen | `sanitize_filename()` (veszélyes karakterek cseréje, vezető pont/szóköz levágása, 200 bájtos korlát) |
| **Memóriatakarítás** | Részleges (néhány `zeroize`) | Teljes (`Zeroizing` minden DPAPI/keyring kimenetre, `Secret` a fájlkulcsokra) | Teljes (`Zeroizing` a kulcsokra, jelszó‑ és header‑kulcsokra is) |
| **Hibakezelés GUI indításnál** | `fs::create_dir_all` `.unwrap()` helyett csendes hiba elnyomás | Kezelt hiba: státuszüzenetben jelzi, ha nem sikerült a könyvtár létrehozása | Kezelt hiba (ugyanaz) |
| **Output path generálás** | Egyszerű, nem törli a félig kész fájlokat | `FileCleanupGuard` – sikertelen művelet esetén automatikusan törli a kimenetet | `FileCleanupGuard` (ugyanaz) |
| **Side‑channel védelem** | Különböző hibaüzenetek (*„wrong recipient”*, *„tampered”*) | Egységes hibaüzenet a visszafejtésnél (*Decryption failed: ...*) | Egységes hibaüzenet (*Decryption failed: ...*) |
| **KDF** | v1 (SHA‑256) + v2 (HKDF) – visszafelé kompatibilis | Csak v4 (HKDF + bővített AAD) – de v3 fájlokat is olvas | HKDF‑SHA256 a header kulcshoz, Argon2id a jelszóból; v3 és v4 fájlokat is olvas |
| **Ujjlenyomat (fingerprint)** | X25519 kulcsból számolva | X25519 kulcsból számolva | v5: **32 hex karakter (128 bit)**, SHA‑256 az X25519 **és** az ML-KEM publikus kulcsból együtt (a régi 16 karakteres értéket is elfogadja). v6 névjegyeknél: **64 hex karakter (256 bit)** mind a négy publikus kulcs fölött |
| **Publikus kulcs importja** | — | — | Az ujjlenyomatot a kulcsokból **újraszámolja**, ellenőrzi a kulcshosszt (32 / 1184 bájt), eltérésnél elutasít; a fájl legfeljebb 64 KiB |
| **Meglévő identitás védelme** | — | — | A `Generate` **nem írja felül** a meglévő `identity.json`-t (`create_new` + `sync_all`) |
| **Keyring hibakezelés (Linux/macOS)** | — | — | Új védelmi kulcs **csak `NoEntry`** esetén jön létre; zárolt vagy elérhetetlen keyringnél hiba, a meglévő kulcs érintetlen marad; feloldáskor sosem jön létre új kulcs |
| **Jelszóerősség** | — | — | Új jelszavaknál (generálás, jelszócsere, mentés): legalább 12 karakter, minta-, sorozat- és gyakori szó-szűrés, becsült entrópia ≥ 64 bit; a meglévő jelszavak feloldását nem érinti |
| **Fájlírás (identitás, mentés)** | — | — | Atomikus: ideiglenes fájl + `fsync` + átnevezés; a kulcsfájlok Unixon 0600 jogosultságúak; generálásnál és jelszócserénél a lemezre írás előtt kör-ellenőrzés (a kulcs visszajön-e) |
| **Identitás-mentés** | — | — | Kifejezetten kért, külön jelszóval védett export (Argon2id + AES‑256‑GCM‑SIV), a kiírás után visszaellenőrzött; visszaállítás új mesterjelszóval, meglévő identitást nem ír felül. A 2-es mentési formátum az aláíró kulcsokat is tartalmazza (az aláíró publikus kulcsok az AAD részei); az 1-es mentések továbbra is visszaállíthatók |
| **Automatikus zárolás (GUI)** | — | — | 5 perc tétlenség után (vagy a `Lock now` gombra) a beírt jelszavak törlődnek a memóriából |
| **Eredeti biztonságos törlése** | — | — | A titkosított kimenet lemezre írva (`fsync`) és visszafejtéssel ellenőrizve (fejléc, darabszám, hossz, SHA‑256), csak ezután törlődik az eredeti |
| **Feladó-hitelesítés** | — | — | A v6 fájlokat a feladó **hibrid aláírással (Ed25519 + ML-DSA-65)** látja el a fejléc és az összes titkosított darab fölött; mindkét aláírás kell az érvényességhez. A v5 fájlokon továbbra sincs feladó-hitelesítés |
| **Aláíró kulcsok az identitásban** | — | — | Az identitás titka 160 bájt: X25519 ‖ ML-KEM seed ‖ Ed25519 seed ‖ ML-DSA seed, ugyanazon kétrétegű védelem alatt. Régi identitás az első mesterjelszó-megadáskor frissül (kulcspár és ujjlenyomat változatlan, a régi `identity.json` megmarad `identity.before-signing.json` néven, a csere előtt kör-ellenőrzéssel) |
| **Meghívó (`.2binvite`)** | — | — | Önaláírt fájl a négy publikus kulccsal és a névvel; mindkét aláírás, a kulcsok érvényessége és a szigorú szerkezet ellenőrzött; legfeljebb 64 KiB; publikus adat, bármilyen csatornán küldhető |
| **Névjegyek és megerősítés** | — | — | `contacts.json`: az azonosító a 256 bites ujjlenyomat; egy sérült, átírt vagy ismétlődést tartalmazó lista **hiba**, nem csendes kihagyás; 60 számjegyes, mindkét félnél azonos **biztonsági szám**; az új névjegy alapból „nem megerősített"; létező névjegyet egy újabb meghívó nem ír át |
| **Több címzett (v6)** | — | — | Legfeljebb 64 címzett fájlonként; címzettenként külön hibrid X25519 + ML-KEM-768 slot (a címzett kulcsaihoz kötve), véletlen sorrendben; **kulcs-elköteleződés**, így mindenki bizonyosan ugyanazt a fájlkulcsot kapja; a címzett kipróbálással találja meg a slotját, a fájlban nincs címzett-azonosító |
| **Fájlméret elrejtése (Padmé)** | — | — | A tartalom legalább 4096 bájtra, felette Padmé-szabály szerint (legfeljebb ~12% többlet) kerekített, így a titkosított méret csak durván árulkodik; a lezárt metaadat 512 bájtos blokkokra kerekített |
| **Darabok kötése (v6)** | — | — | Minden darab AAD-ja: a fejléc SHA-256-ja, a sorszám és az „utolsó darab" jelző; a darabok szigorú méret- és nonce-ellenőrzése; a záradék után a fájlnak véget kell érnie. Csonkolás, átrendezés, toldás, másik fejlécre cserélés észlelt |
| **Ismeretlen feladó** | — | — | Alapból csak ismert névjegytől fogad el fájlt; ismeretlennél a GUI felkínálja a hozzáadást vagy az egyszeri visszafejtést. A kimenet csak a teljes aláírás-ellenőrzés után kerül a végleges helyére, hibánál az ideiglenes fájl törlődik |
| **Windows jogosultság (manifest)** | — | `requireAdministrator` | `asInvoker` (nem kér rendszergazdai jogot) |
| **Függőségek** | `windows-dpapi`, `hmac` (saját HKDF) | Platformfüggő: `windows-dpapi` (Windows) vagy `keyring` (más), `hkdf` crate (standard) | `windows-dpapi` 0.2 (Windows); `keyring` 3.6.3 (`linux-native-sync-persistent` + `crypto-rust` Linuxon, `apple-native` macOS-en, OpenSSL nélkül); `hkdf`, `argon2`, `aes-gcm-siv`, `ml-kem` 0.3, `x25519-dalek` 2; 0.6.0-tól `ed25519-dalek` 2 és `ml-dsa` 0.1; 0.7.0-tól `rustls` 0.23 (`ring`, TLS 1.3), `rcgen` 0.14, `x509-parser` 0.18, `rustls-pki-types`; 0.8.2-től `ureq` 2.12 (önfrissítés); 0.8.3-tól `rpassword` és `tar` (parancssor, mappák) |
| **Kód szervezése** | Minden egy `main.rs` fájlban (GUI + logika) | Szétválasztva: `lib.rs` (logika) + `main.rs` (GUI belépési pont) | `lib.rs` (identitás, v5) + `sharing.rs` (aláírás, meghívó, névjegyek, v6/v7) + `prekey.rs` + `mailbox.rs` + `proto.rs` + `server.rs` + felület: `ui.rs`, `sharing_ui.rs`, `server_ui.rs`, `update_ui.rs` + `update.rs` + `main.rs` + `bin/twobsecret-server.rs`, `bin/twobsecret-release.rs` + `build.rs` (Windows erőforrások) + `fuzz/` |
| **Verziókezelés `build.rs`** | Statikus verzió (nem olvassa a `Cargo.toml`‑ból) | Automatikusan beolvassa a `CARGO_PKG_VERSION`‑t | A gyökérben lévő `build.rs` (`winres`, csak Windows-gazdagépen): ikon, verzióinfó a `Cargo.toml`‑ból, UTF-8 manifest (`asInvoker`, Windows 10/11) minden Windows-binárisba; más célon nem csinál semmit (bekötve 2026-12-17) |
| **Tesztek** | Nincsenek | `tests_windows_gui.rs`, `cross_platform.rs` (funkcionális + property‑alapú) | Ezek + v5 rossz címzett elutasítása, chunk‑átrendezés észlelése, többchunkos (> 1 MiB) körút, ujjlenyomat‑ és identitás‑védelmi tesztek, valamint a 0. fázis tesztjei: jelszóerősség, atomikus írás, mentés/visszaállítás és meghamisított mentés elutasítása, a törlés előtti ellenőrzés, a biztonságos törlés (időkorláttal), az automatikus zárolás; az 1. fázis tesztjei: Padmé-tulajdonságok, biztonsági szám, hibrid aláírás (mindkét fél kell), identitás-frissítés és mentés v2/v1, meghívó és névjegyek meghamisításának észlelése, v6 körút több címzettnek és sok méretre, 20 féle módosítási kísérlet észlelése (fejléc, darabok, aláírás, csonkolás, toldás, átrendezés), aláírás-csere, ismeretlen feladó szabálya, címzett-korlát; a 2–4. fázis tesztjei: szerver (kvóták, lejárat, tokenek, egyidejűség, TLS-exporterhez kötött belépés, pin-eltérés, útvonalbejárás, hibás keretek), előkulcsok (visszajátszás, módosított slot, elfogyás, ismeretlen feladó), v7 körút, mutációs fuzzolás és `cargo-fuzz` célok; a 0.8.2-ben az önfrissítés (aláírás, lejárat, visszaléptetés, hash) és a felület tesztjei |
| **Előre-titkosság (v7)** | — | — | Egyszer használatos hibrid előkulcsok (X25519 + ML-KEM-768), a címzett hibrid identitás-aláírásával hitelesítve; a fogadó a sikeres, teljes ellenőrzés után biztonságosan törli a használt titkos felet. Nincs slot a tartós kulcsra és a feladóra. Mód: `Required` (alap) / `Preferred` / `Off` |
| **Postaláda-szerver (0.7.0)** | — | — | `twobsecret-server`: fiók nélküli, csak átlátszatlan bájtokat tároló; TLS 1.3 + SPKI-pin (CA nélkül); a belépés kihívás-válasz, a TLS exporter-értékhez kötve; 256 bites feltöltő-tokenek (a szerver csak a hash-t tárolja, visszavonhatók); kvóták; 7 napos lejárat; alapból nincs napló |
| **Szállítási protokoll** | — | — | Saját hosszelőtagos JSON + test keretezés (ALPN `2bsp/1`) HTTP-értelmező nélkül; minden keret korlátozott (JSON 16 KiB, darab 4 MiB); szigorú azonosító-ellenőrzés (32 kisbetűs hex) |
| **Szerver-keményítés (0.8.1)** | — | — | Teljes határidők (kézfogás 10 s, kérés 60 s, test 180 s), IP-nkénti kapcsolatkorlát, hibás belépések lassítása és tiltása, postaládánkénti fájlszám-korlát; a kliens nem bízik a szerver fájlleírásaiban |
| **Fuzzolás és belső átvilágítás (0.8.1)** | — | — | Független belső átvilágítás (10 találat: 7 javítva, 2 részben, 1 dokumentálva), mutációs tesztek, `cargo-fuzz` (kb. 6 M végrehajtás, hiba nélkül). Nem külső audit |
| **Felület (GUI, 0.8.2)** | — | — | Fülek (`Guide`, `Identity`, `Contacts`, `Files`, `Server`, `Settings`), mindig látható színes állapotsor, beépített útmutató, fájlhúzás; zárolt állapotban a felület elhalványul és csak a mesterjelszó mező, az `Identity` fül és az útmutató használható |
| **Önfrissítés (0.8.2)** | — | — | Csak kérésre és egyszeri beleegyezéssel; hibrid (Ed25519 + ML-DSA-65) aláírású jegyzék; újdonság- és fájlformátum-figyelmeztetés; csak HTTPS, csak újabb verzió, lejáró jegyzék, hash/méret-ellenőrzés; Linuxon helyben cserél vagy kiírja a telepítő parancsot |
| **Névjegylista-pecsét (0.8.3)** | — | — | A `contacts.json` SHA-256 (tartomány-elválasztott) lenyomata operációs rendszer által védve (`contacts.seal`); eltérésnél vagy hiányzó pecsétnél a lista nem töltődik be, és a titkosítás leáll (fail-closed), amíg a felhasználó kifejezetten el nem fogadja |
| **Visszavonási tanúsítvány (0.8.3)** | — | — | `.2brevoke`: a saját hibrid kulccsal aláírt, önmagát hitelesítő fájl; importálás után a kulcsra nem titkosít a program, a tőle jövő fájlról figyelmeztet; pecsétes lista |
| **Parancssor és mappák (0.8.3)** | — | — | `init`, `encrypt`, `decrypt`, `invite`, `import-invite`, `contacts`, `inspect`; a jelszó sosem argumentum; mappa tar-archívumként (linkek kihagyva), kicsomagolásnál útvonalbejárás- és link-elutasítás |
| **Folyamatjelző és megszakítás (0.8.3)** | — | — | Szálhoz kötött folyamat/megszakítás-horog: a nyilvános kriptó-függvények aláírása nem változott; megszakításnál a kimenet nem marad félkész |
| **CI (0.8.3–0.8.4)** | — | — | GitHub Actions: tesztek Linuxon (`dbus-run-session` + `gnome-keyring`) és Windowson, `clippy` (helyesség/gyanús), `cargo-deny`, `cargo-audit`, CodeQL, `cargo-fuzz` célok, Dependabot |

## ✅ Amit az új verziók javítanak a régihez képest

### Biztonság
* **Feladó-hitelesítés (v6):** a fájlt a feladó hibrid aláírással látja el; a címzett csak akkor kap kimenetet, ha az aláírás és minden darab hiteles.
* **Több címzett, kulcs-elköteleződéssel:** egy fájl több embernek szólhat, és kriptográfiailag biztosított, hogy mindenki ugyanazt kapja.
* **Teljes header hitelesítés:** Már nem lehet észrevétlenül módosítani a `chunk_size`-t, az ephemeral public key-t vagy a `chunk_count`-ot.
* **Véletlen wrap nonce:** A régi fix nonce elméletileg gyengébb (bár a GCM‑SIV tolerálja, de nem ajánlott).
* **Fájlnév sanitizálás:** Kivédi a path traversal támadásokat (pl. `../../etc/passwd`).
* **Chunk darabszám ellenőrzés:** Érzékeli, ha a fájlt csonkították.
* **Memóriatakarítás:** A privát kulcs, fájlkulcs és egyéb érzékeny adatok garantáltan nullázódnak a `Zeroizing` segítségével.
* **Egységes hibaüzenet:** Csökkenti a side‑channel információszivárgást.
* **Hibrid, post-quantum kulcscsere:** Az X25519 mellé ML-KEM-768 került; a „most letárol, később visszafejt” típusú támadások ellen is véd. Mivel a két algoritmus együtt működik, az X25519 akkor is véd, ha az ML-KEM-ben hiba lenne.
* **Titkosított metaadat:** Az ujjlenyomat, a darabszám és a fájlnév nem látszik a `.2brecip` fájlból.
* **Kétrétegű kulcsvédelem:** Az Argon2id mesterjelszó és az OS hitelesítő-tár együtt kell a privát kulcs feloldásához.
* **Meghamisított publikus kulcs elleni védelem:** Importnál és használatkor az ujjlenyomat a kulcsokból újraszámolódik, így egy átírt kulcsú fájl nem adható el a valódi ujjlenyomattal.
* **Hosszabb ujjlenyomat:** 64 bitről 128 bitre nőtt, így célzott „hasonló ujjlenyomat” kereséssel szemben is elég tartalék marad.

### Platformfüggetlenség
* Linux és macOS rendszereken is működik (OS keyring + AES‑256‑GCM‑SIV a védelmi kulcs tárolására).
* A `keyring` backendje explicit be van kapcsolva; korábban backend nélkül az OS-szintű védelem Linuxon/macOS-en futásidőben nem működött.
* Nincs szükség OpenSSL-re (`libssl3`) a Linux csomaghoz.

### Megbízhatóság
* **`FileCleanupGuard`:** Sikertelen titkosítás/visszafejtés esetén nem marad szemét fájl.
* **Hibakezelés a könyvtár létrehozásánál:** Nem pánikol, hanem jelzi a problémát.
* **Az identitás nem veszhet el véletlenül:** a `Generate` nem írja felül a meglévő `identity.json`-t, és egy átmeneti keyring-hiba nem cseréli le a védelmi kulcsot.

### Karbantarthatóság
* A logika külön `lib.rs` fájlban van, a GUI csak a `main.rs`-ben – könnyebb tesztelni és újrafelhasználni.
* A verziószám a `Cargo.toml`-ból automatikusan bekerül az executable metaadatokba.
* A függőségek `Cargo.lock`-ban rögzítettek (`--locked` build), és RustSec advisory-audit is lefutott rajtuk.

### Postaláda és előre-titkosság (0.7.0–0.8.1)
* **Szerver nélkül is, szerverrel is:** a kézi fájlátadás ugyanúgy működik, a szerver csak kényelmi réteg.
* **Előre-titkosság:** a v7 fájl egy egyszer használatos kulcsra szól, amelyet a címzett használat után töröl; a későbbi kulcskiszivárgás a már lehallgatott fájlokat nem nyitja.
* **A szerver nem hamisíthat:** az előkulcsokat a címzett identitás-aláírása hitelesíti, a feladó ellenőrzi; a szerver legfeljebb visszatarthatja őket.
* **Minimális támadási felület:** nincs HTTP-értelmező, minden keret korlátozott, az azonosítók szigorúan ellenőrzöttek, a szerverből a fájlnév/feladó/címzett kimarad.
* **Fuzzolt elemzők:** a keretek, a JSON-típusok, a v6/v7 fejléc és a meghívó mutációs tesztekkel és `cargo-fuzz`-zal vizsgáltak.

### Felület és frissítés (0.8.2-től)
* **A hibák láthatók:** színezett, mindig látható állapotsor; nincs „néma” hiba.
* **Beépített útmutató** és egyszerűbb kezelés; zárolt állapotban semmi nem használható a jelszómezőn kívül.
* **Aláírt, kérésre induló önfrissítés** újdonság- és formátum-figyelmeztetéssel, visszaléptetés és befagyasztás elleni védelemmel.

## 📜 Változásnapló

### 0.8.3–0.8.4 (a 0.8.2 után): biztonsági rések, használhatóság, CI, kulcscsere
* **Új: névjegylista-pecsét** (`contacts.seal`) és kifejezett elfogadás; **új: visszavonási tanúsítványok** (`.2brevoke`, `revocations.json/.seal`).
* **Új: parancssori használat** (`init`, `encrypt`, `decrypt`, `invite`, `import-invite`, `contacts`, `inspect`) és **mappatitkosítás** (tar, linkek kihagyva, biztonságos kicsomagolás).
* **Új: folyamatjelző és megszakítás**, a titkosítás/visszafejtés háttérszálon fut.
* **Új:** Linux asztali integráció (`.desktop`, MIME, Dolphin) és Windows jobbklikk-menü szkript (**javítás, 2026-12-17:** a Windows-szkript nem került be a repóba); dokumentáció a kulcskezelésről (`docs/KEY-MANAGEMENT.md`).
* **Új: CI** (GitHub Actions: tesztek, `clippy`, `cargo-deny`, `cargo-audit`, CodeQL, fuzz célok, Dependabot). A `cargo update` kijavította az `ctutils` és `url` találatokat; a `webbrowser` (RUSTSEC-2026-0257) és a `curve25519-dalek` AVX-512 (RUSTSEC-2026-0620) jelzés dokumentált kivétel.
* **Kulcscsere:** a frissítés-aláíró kulcs titkos fele a nyilvános repóban volt; a 0.8.4 új kulcsot ismer, az átmeneti jegyzéket még a régi kulcs írta alá (`release.sh --transition-key`). A kiadó-szkript mostantól alapból a repón kívüli `~/release.key` fájlt használja.
* Új függőségek: `rpassword`, `tar`. `Cargo.lock` változott, használj `--locked` buildet.

### 0.8.2: új felület és önfrissítés
* **Új: a teljes felület újraírva** (`ui.rs`): fülek, mindig látható színezett állapotsor, beépített magyar/angol útmutató, fájlhúzás, zárolási átfedés (zárolva csak a jelszómező, az `Identity` fül és az útmutató használható).
* **Javítva:** a meghívó mentése/importálása (a mentő ablak hozzáfűzi a `.2binvite` kiterjesztést, az import nem szűr kiterjesztésre, a hibák kiíródnak).
* **Új: önfrissítés** (`update.rs`, `update_ui.rs`, `update_keys.rs`): aláírt jegyzék (Ed25519 + ML-DSA-65), csak kérésre és egyszeri beleegyezéssel, újdonság- és fájlformátum-figyelmeztetés, hash/méret-ellenőrzés, csak újabb verzió, lejáró jegyzék, Linuxon helyben cserélés vagy telepítő parancs kiírása.
* **Új: `twobsecret-release`** kiadó-eszköz (`keygen`, `sign`, `verify`), [UPDATES.md](UPDATES.md).
* Új függőség: `ureq` 2.12 (`tls`; behozza a `webpki-roots`-ot). A `Cargo.lock` frissült, használj `--locked` buildet.

### 0.8.1 (4. fázis: belső átvilágítás és fuzzolás)
* A belső átvilágítás 10 találatából 7 javítva, 2 részben, 1 dokumentálva. A legfontosabbak: a `List` válasz mérete miatt egy feltöltő-kulcs tartósan használhatatlanná tehette a tulajdonos postaládáját (postaládánként fájlszám-korlát); a kapcsolati időtúllépés teljes határidőkre cserélve (lassú, csorgó kapcsolatok nem foglalhatják le a szervert) és IP-nkénti kapcsolatkorlát; a kliens már nem bízik a szerver fájlleírásaiban (rosszindulatú szerver nem omlaszthatja össze, és nem tölthet le gigabájtokat); a tokenenkénti napi bájtkorlát alapértéke 1 GiB; a prekey-utántöltés nem töröl helyi titkot, csak egyértelmű szerver-elutasításkor; a feltöltési darab beillesztése a zár alatt ellenőrzött; a titkosított kimenet `create_new`-val jön létre.
* Fuzzolás: mutációs tesztek (JSON-típusok és keretek, a v6/v7 fejléc minden bájtára és csonkolására), valamint lefedettség-vezérelt `cargo-fuzz` (`request_frame`, `v6_header`, `json_types`, `invite_file`; összesen kb. 6 millió végrehajtás, hiba nélkül).
* Ez **nem külső audit.** A részleteket lásd a [SECURITY.md](SECURITY.md) fájlban.

### 0.8.0 (3. fázis: előre-titkosság, v7)
* **Új: v7 fájlformátum.** Egyszer használatos hibrid előkulcsok (X25519 + ML-KEM-768), a címzett hibrid aláírásával hitelesítve; a szerver atomikusan kiadja és törli őket; a fogadó a sikeres, teljes ellenőrzés után biztonságosan törli a titkos felet.
* A v7 a v6 minden védelmét megtartja (titkosított metaadat, Padmé, kulcs-elköteleződés, láncolt darab-AAD, hibrid aláírás, több címzett). A feladónak és a tartós kulcsnak nincs slotja, ezért a feladó a saját v7 fájlját nem tudja megnyitni.
* A prekey-ek titkos fele fájlonként a lemezen (`prekeys/<id>.opk`, AES-GCM-SIV alatt). A feladó legfeljebb 30 napos előkulcsot fogad el; a helyi titok 45 napig marad.
* Az előre-titkosság módja választható: `Required` (alap), `Preferred`, `Off`.
* Nincs „signed prekey” tartalék, tudatosan: az nem egyszer használatos, így kiszivárgása visszamenőleg feltárná a hozzá titkosított fájlokat.

### 0.7.0 (2. fázis: postaláda-szerver)
* **Új: `twobsecret-server`.** TLS 1.3 + SPKI-pin, fiók nélküli, csak átlátszatlan bájtok; kihívás-válasz belépés a TLS exporter-értékhez kötve; 256 bites feltöltő-tokenek (hash-tárolás, visszavonható, kvóta); darabolt, folytatható feltöltés; 7 napos lejárat; alapból nincs napló.
* **Új: meghívó v2** (aláírt postaláda-hivatkozás, külön tartomány-elválasztóval; a v1 meghívók továbbra is használhatók).
* **Új: beléptetés `2bsrv1:` kóddal** (`enroll`), szerver-fül a GUI-ban (küldés, ellenőrzés, fogadás, automatikus lekérdezés).
* Tudatos eltérések a tervtől: saját keretezés HTTP helyett, a TLS egyelőre klasszikus (nincs PQ-TLS), a belépő kulcs (MAK) csak az operációs rendszer védelmében van (a háttér-ellenőrzés miatt).

### 0.6.0 (v6 fájlformátum; az 1. fázis és a 0. fázis a 0.5.0 után)
* **Új: hibrid aláíró kulcsok** (Ed25519 + ML-DSA-65) az identitásban; az identitás titka 160 bájt. Régi identitás az első mesterjelszó-megadáskor frissül (X25519/ML-KEM kulcsok és ujjlenyomat változatlan; a régi fájl `identity.before-signing.json` néven megmarad).
* **Új: meghívófájl (`.2binvite`)**, önaláírt, szigorúan ellenőrzött; **névjegyek** (`contacts.json`) 256 bites ujjlenyomattal; **60 számjegyes biztonsági szám**; megerősített/nem megerősített állapot.
* **Új: v6 fájlformátum:** több címzett (legfeljebb 64), hibrid KEM slotok kulcs-elköteleződéssel, a feladó hibrid aláírása a teljes fájlon, Padmé-párnázás, a fejlécre kötött darabok, szigorú feldolgozás. Az `Encrypt for selected contacts` gomb írja; a `Decrypt on this device` automatikusan felismeri.
* **Új: ismeretlen feladó kezelése** (alapból csak névjegytől fogad el fájlt; hozzáadás vagy egyszeri visszafejtés). A kimenet csak a teljes ellenőrzés után kerül a helyére.
* Az identitás-mentés 2-es formátumú (az aláíró kulcsokkal); az 1-es mentések továbbra is visszaállíthatók.
* A GUI görgethető; új szakasz: `Share with contacts`.
* Új függőségek: `ed25519-dalek` 2, `ml-dsa` 0.1 (a `Cargo.lock` frissült, használj `--locked` buildet).
* Fejlesztői/teszt profil: a nehéz kriptó-crate-ek optimalizáltak (a tesztek gyorsabbak), a release build nem változott.
* Verzió: 0.6.0.

A 0.5.0 és a 0.6.0 között (0. fázis) változott:
* A `Generate` nem írja felül a meglévő identitást; az `identity.json` írása `create_new` + `sync_all`.
* Publikus kulcs import/betöltés/titkosítás: az ujjlenyomat újraszámolása a kulcsokból, kulcshossz-ellenőrzés, 64 KiB-os fájlméret-korlát.
* Az ujjlenyomat 128 bitesre (32 hex karakter) bővült; a régi 16 karakteres értékek továbbra is elfogadottak.
* Keyring: új védelmi kulcs csak `NoEntry` esetén; a feloldás sosem hoz létre új kulcsot.
* `build.rs`: `winres`-alapú manifest-beágyazás abszolút útvonallal, MinGW keresztfordítás támogatása; a `2bsecret-manifest.rc` fájlra már nincs szükség. **Javítás (2026-12-17):** a build-szkript nem volt bekötve (a `Cargo.toml`‑ban nem volt `build = …`), így a 0.6.0–0.8.6 Windows .exe-jében nincs manifest, ikon és verzióinfó. 2026-12-17-én bekötve: gyökér `build.rs`, UTF-8 manifest (`windows/app.manifest.in`), ikon és verzióinfó; a `winres` csak Windows-gazdagépen fut, Linuxról keresztfordított .exe-be nem kerül erőforrás (figyelmeztetés).
* **Javítva: a „biztonságos törlés” végtelen ciklusba esett.** A `secure_delete_file` második (nullázó) köre a puffer `zeroize()`-olása után 0 hosszú pufferrel dolgozott, ezért soha nem ért véget, és az „Securely delete original file” jelölőnégyzet lefagyasztotta a programot. Regressziós teszt védi.
* Az eredeti biztonságos törlése előtt a titkosított kimenet `fsync`-elve van, és visszafejtéssel ellenőrzött (fejléc, darabszám, hossz, SHA‑256); hiba esetén az eredeti érintetlen marad, a hibás kimenet törlődik.
* Új identitások Argon2id paramétere: 256 MiB / 3 / 4 (korábban 64 MiB). A régi identitások a tárolt paraméterekkel változatlanul megnyílnak (a paraméterek nélküli, még régebbi identitások a régi értékekkel), az első jelszócsere az újra emeli őket. A fájlból betöltött paraméterekre felső korlát van.
* Jelszóerősség-ellenőrzés új jelszavaknál (generálás, jelszócsere, mentési jelszó).
* Az `identity.json` és az exportok írása atomikus (ideiglenes fájl + `fsync` + átnevezés), Unixon 0600 jogosultsággal; generáláskor és jelszócserekor kör-ellenőrzés a lemezre írás előtt.
* Új: jelszóval védett identitás-mentés és visszaállítás (`Export identity backup…`, `Restore identity from backup…`).
* Új: automatikus zárolás 5 perc tétlenség után és `Lock now` gomb.
* README frissítve.

### v5 fájlformátum (hibrid, post-quantum)
* Hibrid X25519 + ML-KEM-768 kulcscsere, titkosított metaadat-blokk (HKDF‑SHA256, a kulcscsere-példányhoz kötve).
* A 0.3.0/v2 → 0.4.0/v4 közti változásokat lásd a fenti táblázatban.

### 0.5.0
* A `keyring` explicit backend-feature-ökkel (`linux-native-sync-persistent` + `crypto-rust`, illetve `apple-native`); a `libssl3` .deb-függőség elhagyva.
* Windows manifest: `requireAdministrator` helyett `asInvoker`.
* `anyhow` 1.0.104 (RUSTSEC-2026-0190 javítása). A további RustSec-találatok (pl. `quick-xml`, `memmap2`, `webbrowser`, `event-listener`, „unmaintained” jelzések) a GUI-stack tranzitív függőségei, az alkalmazás fenyegetésmodelljében támadó által kontrollált bemenetről nem elérhetők.
* Új tesztek: v5 rossz címzett elutasítása, chunk-átrendezés észlelése, többchunkos körút.
* `SECURITY.md` és README frissítve.

### 0.4.0 (v4) és 0.3.0 (v2)
* Lásd a fenti táblázat első két oszlopát.

## ⚠️ Visszafelé kompatibilitás
* Az újabb formátumú fájlok nem olvashatók a régebbi kliensekkel: a v5 fájlokat a v4-ig terjedő kliensek, a v6 fájlokat a 0.5.x és régebbi, a **v7 fájlokat a 0.7.x és régebbi** kliensek nem nyitják meg.
* A jelenlegi kliens **olvassa a v3–v7** fájlokat, és az alábbiakat írja: `Encrypt for recipient` → v5 (egy címzett, aláírás nélkül); `Encrypt for selected contacts (save a file)` → v6; küldés a szerveren át előre-titkosan → v7 (`Preferred`/`Off` módban v6).
* A régi identitások működnek; az aláíró kulcsok az első meghívó-készítéskor vagy v6/v7 titkosításkor kerülnek hozzá (mesterjelszó kell hozzá). Ezután az identitás titka 160 bájtos; a régi `identity.json` `identity.before-signing.json` néven megmarad.
* A régi 16 karakteres ujjlenyomatok (és az azokat tartalmazó v5 fájlok, exportált publikus kulcsok) továbbra is működnek; az export már a 32 karakteres értéket adja.
* A régi, 64 MiB-os Argon2 paraméterű identitások változatlanul megnyílnak; az első jelszócsere az új paraméterekre emeli őket.
* A régi (v1) meghívók és az 1-es mentési formátum továbbra is használható.
* Az önfrissítés jegyzéke megadja, mely fájlformátumot ír és olvas az új verzió; ha ez eltér a futó verziótól, a program a letöltés előtt **figyelmeztet**.
* Az identitás az operációs rendszer hitelesítő-tárához kötött (DPAPI felhasználói profil / keyring bejegyzés), ezért az `identity.json` önmagában **újratelepített rendszeren vagy másik felhasználói fiókban nem állítható vissza**. Készíts jelszavas mentést az `Export identity backup…` gombbal (visszaállítás: `Restore identity from backup…`), és jegyezd meg a mesterjelszót.

## 📦 Miben maradt a régi?
* A magas szintű kriptográfia: AES‑256‑GCM‑SIV a tartalomhoz, X25519 (immár az ML-KEM-768 mellett).
* A chunk‑olási mechanizmus (1 MiB blokkok, `nonce_from_index`) alapvetően ugyanaz.
* A GUI alapja továbbra is `eframe` / `egui` 0.27; a kezelőfelület a 0.8.2-ben teljesen újraírt (lásd fent).

## 🛠️ Fordítás

Szükséges: **Rust 1.88 vagy újabb** (a rögzített függőségek, pl. az `rcgen` 0.14, ezt kérik; a CI ellenőrzi). A kiadásokat a rögzített függőségekkel érdemes építeni (`--locked`).

**Windows** (Rust + Visual Studio Build Tools „Desktop development with C++” csomaggal):

```
cargo build --release --locked
```

A kész fájlok: `target\release\twobsecret.exe` (a program), `target\release\twobsecret-server.exe` (postaláda-szerver), `target\release\twobsecret-release.exe` (kiadó-eszköz, csak a kiadónak kell).

**Linux** (Debian/Ubuntu):

```
sudo apt install build-essential pkg-config libdbus-1-dev libgtk-3-dev
cargo build --release --locked
```

A kész fájlok: `target/release/twobsecret`, `target/release/twobsecret-server`, `target/release/twobsecret-release`.

**Csak a szerver, grafikus felület nélkül** (fej nélküli gép, tesztszerver, Termux): egui, OS-kulcstár, fájlválasztó és frissítő nélkül; csak C fordító kell (a `ring` miatt), grafikus rendszerkönyvtár nem.

```
cargo build --release --locked --no-default-features --features server --bin twobsecret-server
```

Ez a build csak a `twobsecret-server`-t adja, eszközidentitást (kliens) nem tud kezelni. Az alap build (`cargo build --release --locked`) és a `.deb` ettől nem változik.

Gyors próbaszerver a helyi hálózaton (ideiglenes adatmappa, cégkulcs, két tesztdolgozó, Anna és Béla, a kódjaikkal; Ctrl+C-re leáll és mindent töröl): `bash scripts/test-server.sh` (súgó: `--help`, kötelező kétlépcsős belépéssel: `--2fa`; önteszt valódi klienssel, ami beváltja Anna kódját: `--check --client`). A takarítás csak a saját ideiglenes mappáját törölheti (`TMPDIR` alatt, `2bsecret-testsrv.*`), minden más esetben hibával áll meg; ezt a `--self-test` ellenőrzi. Csak tesztre, éles szervernek nem való. Android telefonon (Termux): [docs/ANDROID-TEST-SERVER.md](docs/ANDROID-TEST-SERVER.md).

**`.deb` csomag** (csak Linuxon vagy WSL-ben, Windowson nem működik):

```
cargo install cargo-deb
cargo deb --locked
```

A csomag a `target/debian/` mappába kerül.

> A `Cargo.lock` a forráskód része: a `--locked` build ezt várja el, ezért **ne** tedd a `.gitignore`-ba.

**Forráskód felépítése** (`src/`): `lib.rs` (identitás, v5, GUI-állapot) · `sharing.rs` (aláírás, meghívó, névjegyek, v6/v7) · `prekey.rs` (előkulcsok) · `mailbox.rs` (szerver-kliens) · `proto.rs` (protokoll, keretek) · `server.rs` (szerver) · `ui.rs`, `sharing_ui.rs`, `server_ui.rs`, `update_ui.rs` (felület) · `update.rs`, `update_keys.rs` (önfrissítés) · `main.rs` (belépési pont) · `bin/twobsecret-server.rs`, `bin/twobsecret-release.rs` · a gyökérben: `build.rs` (Windows-erőforrások), `windows/app.manifest.in`, `fuzz/` (`cargo-fuzz` célok).

## 🧪 Tesztelés

```
cargo test --release --locked
```

* **Használj `--release` módot:** az Argon2 (256 MiB) hibakereső buildben nagyon lassú, a teljes futás perceket vesz igénybe; release módban gyors.
* Jelenleg 99 egység- és 36 integrációs teszt fut. A régi tesztfájlok (`tests/tests_windows_gui.rs`, `tests/cross_platform.rs`) változatlanok. A tesztek lefedik a titkosítást és a tulajdonságokat (v5–v7 körút, módosítás-észlelés, csonkolás, átrendezés, aláírás-csere), a jelszóerősséget, az atomikus írást, a mentést, a biztonságos törlést, az ismeretlen feladót, a szervert (kvóták, lejárat, tokenek, egyidejűség, visszajátszás, útvonalbejárás, hibás keretek), az előkulcsokat (visszajátszás, módosított slot, ismeretlen feladó, elfogyás), az önfrissítést (aláírás, lejárat, visszaléptetés, hash, kiterjesztés-ellenőrzés) és a felületet (minden fül minden állapotban kirajzolható), a pecsétet, a visszavonást és a parancssort (fájl- és mappakörút).
* A kulcstárat igénylő tesztek automatikusan kihagyják magukat, ha az operációs rendszer hitelesítő-tára nem érhető el. Teljes futtatáshoz kell egy működő Secret Service / Keychain / DPAPI. Fej nélküli Linuxon ehhez `dbus-run-session` és `gnome-keyring-daemon` kell.
* **CI:** a `.github/workflows` mappa munkafolyamatai minden változtatásnál futtatják a teszteket, a függőség-auditot és a CodeQL-t; a `fuzz/` célok (`cargo-fuzz`) kézzel indíthatók.
* **Fuzzolás:** a mutációs tesztek a `cargo test` részei. A lefedettség-vezérelt futtatás kézi: `cargo +nightly fuzz run request_frame` (a `fuzz/` mappából; célok: `request_frame`, `v6_header`, `json_types`, `invite_file`).
* **Kézi próba két felhasználóval egy gépen:** két külön profil indítható különböző adatkönyvtárral, pl. `XDG_DATA_HOME=~/test-alice ./target/release/twobsecret` és `XDG_DATA_HOME=~/test-bob ./target/release/twobsecret`, mellé egy helyi `twobsecret-server` a `127.0.0.1` címen.
* **Frissítés kipróbálása helyben:** a `TWOBSECRET_UPDATE_URL` környezeti változóval (csak HTTPS vagy loopback HTTP); lásd az [UPDATES.md](UPDATES.md) fájlt.

## 🚧 Ismert korlátok és tervek

**Fájlformátum és kulcskezelés**
* **A v5 fájlokon továbbra sincs feladó-hitelesítés:** bárki, aki ismeri a publikus kulcsodat, készíthet neked érvényes v5 fájlt (ugyanez az `age` modellje). A v6/v7 fájlokat a feladó aláírja.
* **A meghívó önaláírt, ezért a kulcscserét csak a biztonsági szám egyeztetése védi.** Ha nem egyezteted egy másik csatornán, egy közbeékelődő támadó cserélheti a meghívót. A „nem megerősített" jelzés ezért látható a felületen.
* **Az előre-titkosság csak a szerveres (v7) úton van meg.** A kézi, fájlos megosztás (v6, v5) a tartós kulcsokhoz kötött: ha később kiszivárog a privát kulcs, és a fájl megvan, visszafejthető.
* **A v7 fájl csak egyszer fejthető vissza**, és a feladó a sajátját sem tudja megnyitni (szándékos). A fogadónak el kell mentenie a kapott fájlt.
* **A fel nem használt előkulcsok** a titkos felükkel együtt a lejáratig (45 nap) a lemezen maradnak; akinek ez idő alatt hozzáférése van a géphez és a mesterjelszóhoz, a még el nem küldött fájlokra vonatkozó kulcsokat megszerezheti. Gyanú esetén a helyi előkulcsok eldobhatók.
* **Egy szerver visszatarthat előkulcsokat** (szolgáltatás-megtagadás); `Preferred` módban emiatt visszaesés kényszeríthető ki. Hamisítani nem tud. Ezért az alapérték `Required`.
* **Az aláírás letagadhatatlan:** a feladó aláírása bizonyíték arra, hogy ő küldte a fájlt (nincs „deniability").
* **A `contacts.json` integritását (0.8.3 óta) pecsét védi,** de a pecsét az operációs rendszer védelmére épül: aki a te felhasználódként fut a gépen (és eléri a DPAPI/keyringet), a pecsétet is újra tudja írni. Külső módosítás (másik fiók, lemezre írás, szinkronizáló eszköz) viszont észlelt, és nem töltődik be.
* **A feladó megadott neve nem hitelesített:** a névjegy címkéje számít, a fájlban lévő név csak tájékoztató; az azonosítás az ujjlenyomaton alapul.
* **A visszavonás előzetes tanúsítványon alapul:** a `.2brevoke` fájlt a kulcs tulajdonosának **még a baj előtt** el kell készítenie és eljuttatnia a partnereinek; ha nincs ilyen, a partnereknek továbbra is kézzel kell törölniük a névjegyet. (A feltöltő-tokenek külön visszavonhatók.)
* **Az ML-DSA aláírás determinisztikus változatú** (FIPS 204 megengedi); a tartomány-elválasztás az aláírt üzenet előtagjában van. Az `ml-kem`, az `ml-dsa` és az `ed25519-dalek` crate-ek viszonylag újak, de a hibrid felépítés miatt a klasszikus és a post-quantum rész is szükséges.
* **A jelszóerősség-ellenőrzés egyszerű heurisztika** (hossz, ismétlődő blokk, sorozat, rövid beépített lista a leggyakoribb szavakról és billentyűsorokról, a számjegyekkel és jelekkel kiegészített alakjukkal együtt, becsült entrópia), nem egy teljes becslő (pl. zxcvbn); csak a grafikus felületen és a parancssori `init`-nél kényszerített. A privát kulcs védelme végső soron a jelszón múlik.
* **A DPAPI/keyring nem véd** az ugyanazon felhasználóként futó rosszindulatú programtól, ott csak a mesterjelszó véd. A kulcs nem TPM-hez/hardverhez kötött.
* **A mentés kézi:** az `Export identity backup…` gombbal kell elkészíteni és biztonságos helyen tartani; a mentés külön jelszóval védett, ezért az is legyen erős.
* **Biztonságos törlés:** a `secure_delete_file` kétszer felülírja a fájlt (véletlen bájtok, majd nullák), ami a fájlrendszer-szintű visszaállítás ellen hatásos, de kopásszabályozós SSD-n fizikai szinten nem garantált; az előre-titkosság ezért szoftveres törlésre épül.

**Szerver és hálózat**
* **A szerver metaadat-megfigyelő:** látja az IP-címet, az időzítést, a durva méretet és a feltöltések számát. A Padmé a méretet takarja, az időzítést nem; forgalomelemzés ellen nincs védelem.
* **A TLS klasszikus** (nincs hibrid post-quantum TLS-csoport a használt `ring` szolgáltatóban). A tartalom ettől függetlenül hibrid post-quantum titkosítású; a TLS mélységi védelem és a kapcsolat-hitelesítés.
* **A postaláda belépő kulcsa (MAK) csak az operációs rendszer rétegével védett**, mert a háttér-ellenőrzéshez jelszó nélkül kell elérni. Vele a titkosított postaláda listázható, letölthető és törölhető, tartalmat nem lehet megnyitni.
* **A feltöltő-token bearer titok:** egy kiszivárgott meghívóval kvótán belül lehet „spammelni” a postaládát (a `Revoke` kizárja; a fogadó ettől még csak ismert aláírótól fogad el fájlt).
* **Egyetlen zár a szerver metaadatain:** kis terhelésre szánt, nem skálázódó; nagy üzemeltetéshez adatbázis kellene. Az adminisztrációs parancsok (`enroll`, `delete-mailbox`) fájlzár nélkül írják az adatkönyvtárat a futó szerverrel egy időben (ritka versenyhelyzet, alacsony kockázat).

**Önfrissítés**
* **A titkos kiadási kulcs a gyenge pont:** aki megszerzi, hamis frissítést írhat alá. **A 0.8.2-ben és 0.8.3-ban használt kulcs titkos fele nyilvános volt a repóban, ezért kicseréltük (0.8.4);** a 0.8.2 és 0.8.3 példányok a régi kulcsban továbbra is megbíznak, amíg 0.8.4-re vagy újabbra nem frissítenek. A támadónak ehhez a CDN-re is írnia kellene tudnia. Az új kulcsot a repón kívül, offline tartjuk; elvesztése esetén nem adható ki frissítés.
* A frissítő **Windowson** kevésbé kipróbált: az automatikus tesztek Linuxon futnak, a Windows-ág (`.old` átnevezés) kézi próbát igényel.
* A frissítés nem kérdez rá a kulcsok cseréjére: kulcscsere új kiadással történik, amelyet a régi kulccsal írtak alá (a 0.8.4 így jött létre).
* Az önfrissítés a CDN-nek elárulja az IP-címet és a program verzióját (`User-Agent`), mást nem.

**Tervek**
* Külső, független biztonsági audit és a protokoll **formális modellje** (Tamarin/ProVerif).
* **Hibrid post-quantum TLS** (a kriptoszolgáltató cseréjével).
* **Hardveres kulcstárolás** (TPM / Secure Enclave).
* Olcsó, kis teljesítményű eszközön (pl. ESP32) futó szerver demó.
* Az `ml-kem` és `ml-dsa` crate-ek állapotának folyamatos követése, `cargo audit` a kiadások előtt.

## 🛡️ Biztonsági bejelentés és licenc
Biztonsági hibát **ne nyilvános issue-ban** jelents: lásd a [SECURITY.md](SECURITY.md) fájlt (e-mail: info@2bdevon.top, vagy GitHub privát advisory). Támogatott verzió: 0.8.4 és újabb (legutóbb 0.8.6). **A 0.8.2 és 0.8.3 kiadások frissítési aláíró kulcsa kiszivárgott, lásd a [SECURITY.md](SECURITY.md) fájlt; frissíts 0.8.5-re vagy újabbra.**

Licenc: MIT (lásd a [LICENSE](LICENSE) fájlt), © 2026 2BDeV Studio Inc.

<br>

---

# English Summary: 2BSecret

2BSecret is an offline, recipient-locked (zero-trust) file encryptor: one device encrypts a file for a chosen other device, and only that device can decrypt it. It works without any server, by handing files over manually; if that is more convenient, the file can also travel through a **self-hosted mailbox server**, with **forward secrecy** (the server only ever sees opaque, encrypted bytes).

> **Status:** 0.8.x (latest release: 0.8.6). The program has been through an internal review and fuzzing (see [SECURITY.md](SECURITY.md)), but there is **no external, independent security audit and no formal protocol model yet.** Do not rely on it where a failure could endanger lives or carry legal consequences until that has happened.

**Download:**

| Source | What is there |
| :--- | :--- |
| **Own CDN** (https://cdn.2bdevon.top/2bsecret/) | The current Linux release: `twobsecret_<version>-1_amd64.deb` and the standalone `twobsecret` binary, plus the signed `latest.json` used by self-update |
| **GitHub *Releases*** | Installers and release files (Windows, Linux) |
| **Source code** | `cargo build --release --locked`, see *Building* |

Check the SHA-256 of a file downloaded from the CDN; the hash is in `latest.json` and in the release notes. On Debian/Ubuntu: `sudo apt install ./twobsecret_<version>-1_amd64.deb`. The app can also look for a new version, strictly on request (see *Self-update*).

## 🔐 In short: how it works

* Every device generates its own **hybrid keypair**: **X25519 + ML-KEM-768** (post-quantum). Both public keys are hashed together into a **32-character (128-bit) fingerprint**.
* The private key is stored on disk under two independent layers: **Argon2id** (derived from a locally set master password, 256 MiB / 3 passes / 4 lanes) and the operating system's credential store (**DPAPI** on Windows, **Secret Service / Keychain** on Linux/macOS).
* File content is encrypted in 1 MiB chunks with **AES-256-GCM-SIV** under a random per-file key.
* The file key, the recipient fingerprint, the chunk count and the original filename live inside an **encrypted (sealed) metadata block**; an observer of a `.2brecip` file cannot tell who it is for or what it contains.
* **Since 0.6.0:** each identity also carries a **hybrid signing key pair** (Ed25519 + ML-DSA-65), so v6 files are signed by the sender and the recipient can verify who sent them. A file can be addressed to **several recipients**, its size is hidden by **Padmé padding**, and partners are managed with **contacts** and **invite files**. All of this works without any server.
* **Since 0.7.0:** an optional **mailbox server** (`twobsecret-server`): account-less, stores only opaque bytes, behind TLS 1.3 with server-key pinning; the file goes into the recipient's mailbox.
* **Since 0.8.0:** **forward secrecy (v7).** The recipient uploads one-time hybrid prekeys (X25519 + ML-KEM-768), the sender consumes one, and the recipient securely deletes the used secret half after a successful decryption. Afterwards the file cannot be decrypted even if the long-term key and the master password leak later.
* **0.8.1:** internal security review and fuzzing (10 findings: 7 fixed, 2 partly, 1 documented).
* **0.8.2:** a completely rewritten interface (tabs, always-visible error indicator, built-in guide, lock overlay) and **signed, on-request-only self-update**.
* **0.8.3–0.8.4:** a **contacts seal** (detects outside modification of `contacts.json`), **revocation certificates** (`.2brevoke`), **command-line use** (`twobsecret encrypt|decrypt|…`), a **progress bar and cancel** for large files, **folder encryption**, Linux desktop integration (`.desktop`, MIME, Dolphin), **CI** (tests, `cargo-deny`/`cargo-audit`, CodeQL, fuzz targets) and the **release-key rotation** (the old key leaked, see [SECURITY.md](SECURITY.md)).

## Usage

**Typical flow (v5, one recipient, no server)**

1. On device B: enter a master password (and confirmation), then click `Generate this device keypair`.
2. On device B: click `Export my public key` and send the JSON file to device A.
3. On device A: click `Import recipient public key` and choose B's file. **Compare the fingerprint over a separate channel (e.g. by phone).**
4. On device A: select a file and click `Encrypt for recipient`. (Optionally securely delete the original.)
5. Send the resulting `.2brecip` file to device B.
6. On device B: enter the master password, select the file and click `Decrypt on this device`.

> In the newer interface the same steps live on the **Identity** and **Files** tabs; button labels differ slightly (e.g. `Create my identity`, `Encrypt for this recipient`, `Decrypt selected file`). The built-in **Guide** tab walks you through them step by step.

The master password can be changed at any time (`Change master password`); this re-wraps the private key with a fresh salt but does **not** change the keypair or fingerprint, so recipients never need to re-import anything.

**Sharing with contacts (0.6.0, v6, signed, multi-recipient, no server)**

1. Both sides: enter the master password and your name (`My name`), then click `Create my invite…`. The `.2binvite` file is public and can travel over any channel. The first invite or encryption adds the signing keys to your existing identity (key pair and fingerprint stay the same).
2. The other side clicks `Import an invite…`: after the signature check the partner appears as a **not verified** contact.
3. **Compare the safety number over a separate channel** (phone, in person): click `Safety number` on the contact. Both of you must see the same 60 digits. If they match, click `They match — mark as verified`. This protects the invite exchange against a man in the middle.
4. Select a file, tick the recipients (one or more), click `Encrypt for selected contacts (save a file)`. With `Also encrypt for myself` ticked you can also reopen your own sent files.
5. Recipients decrypt as usual; the app shows who sent the file and whether the sender is verified. For an unknown sender the app asks: add as contact (`Add as contact and decrypt`), decrypt once (`Decrypt once, don't add`), or cancel.

**Sharing through a mailbox (since 0.7.0; with forward secrecy since 0.8.0, v7)**

1. **The operator** (you, or someone you trust) starts the server and gives every new user a one-time, expiring `2bsrv1:` code (see *Mailbox server*).
2. **The user** pastes the code on the **Server** tab and clicks `Connect`: the app creates their own mailbox and login key. The code is consumed on the server immediately.
3. From then on the invite also carries the mailbox reference (address, server key pin, mailbox id, an upload token **specific to that invite**). The partner imports the invite as usual; the **safety number must be compared**.
4. Sending: on the **Server** tab choose the file and recipients and click `Send selected file to selected contacts`. The app asks the recipient's mailbox for a one-time prekey (the server hands it out and deletes it atomically), verifies its signature, and builds a v7 file. Forward-secrecy mode: **Required** (default: no prekey, no send), **Preferred** (falls back to the long-term key; the UI says so), **Off**.
5. Receiving: `Check mailbox now`, or `Check automatically every minute`. `Receive` downloads and decrypts; after a successful verification the app deletes the file from the server and the prekey's secret half from disk.
6. **Important:** a v7 file can be decrypted **only once** (the price of forward secrecy), so the decrypted result is the only copy: save it. The sender cannot reopen their own sent v7 file either, so keep the original.
7. An upload token can be revoked with `Revoke`; a leaked invite can be shut out this way.

**Command line, folders, seal, revocation (since 0.8.3)**

* **Command line:** `twobsecret init`, `encrypt <file|folder> --to <name|fingerprint>… [--self] [--delete-original] [--only-verified]`, `decrypt <file.2brecip> [--allow-unknown] [--extract]`, `invite --name <name> --out <file>`, `import-invite`, `contacts`, `inspect`. The password is prompted (hidden) or supplied via `--password-file <file>` / `TWOBSECRET_PASSWORD_FILE`; it can **never** be given as a command-line argument, because it would show up in the process list. Another data directory: `--device-dir`. `init` also accepts only a strong password.
* **Encrypting a folder:** `Select folder…` on the `Files` tab, or `twobsecret encrypt <folder> …`; the folder goes into a tar archive (symbolic links are skipped) and decryption with `--extract` (GUI: after decrypting) unpacks it. Unpacking rejects path traversal and links.
* **Progress and cancel:** encryption and decryption run in the background, with a progress bar and a `Cancel` button in the UI; a cancelled run leaves no half-written output.
* **Contacts seal:** next to `contacts.json` there is a seal protected by the operating system (`contacts.seal`). If the list is modified from outside, the app **does not load it and encryption stops** until you review the list on the `Contacts` tab and explicitly accept it (`I checked the list — accept it`). Updating from an older version shows this once.
* **Revocation:** in the `Revocation` section of the `Contacts` tab you can prepare your own `.2brevoke` certificate in advance (a file signed with your own hybrid key that authenticates itself); keep it offline. If a contact loses their device, importing their certificate makes the app stop encrypting to that key and warn about files coming from it. The revocation list is sealed too.
* **Linux desktop integration:** the `packaging/linux/` folder has a `.desktop` file, MIME types (`.2brecip`, `.2binvite`, `.2brevoke`), a Dolphin service menu and an install script; the `.deb` installs them too. Windows has no such integration (context menu, file association) in the repository today.

## 🖥️ The interface (GUI)

* **Tabs:** `Guide` (built-in guide in Hungarian and English), `Identity` (identity, password, backup), `Contacts` (invites, contacts, safety number), `Files` (encrypt, decrypt), `Server` (mailbox), `Settings` (settings, updates).
* **Always-visible status bar:** the result of every action (success, warning, **error**) is colour-coded and shown at the bottom of the window, no scrolling needed. Errors do not vanish silently.
* **Locking:** after 5 minutes of inactivity, or via `Lock now`, the passwords in memory are cleared. While locked, the UI is dimmed and **nothing is clickable except the master-password field, the `Identity` tab and the guide**; encrypting files or editing contacts is possible only after unlocking.
* **Progress bar:** long operations (encrypting, decrypting) show a bar and a `Cancel` button; the UI does not freeze meanwhile.
* **Dropping a file** onto the window selects it; save dialogs append the right extension automatically (e.g. `.2binvite`).

## 🔄 Self-update

The app looks for a new version **only on request** (`Settings` → `Updates` → `Check for updates`) and asks for a **one-time consent** before the first use (`Allow and check`). It never contacts the network on its own and never downloads anything by itself.

* The publisher (you) puts a **signed `latest.json` manifest** on your own CDN. The signature is **hybrid** (Ed25519 **and** ML-DSA-65); both must verify, and the public keys are compiled into the app (`src/update_keys.rs`). While no key is set there, the app rejects every update.
* The manifest carries the **release notes**, **warnings** (e.g. a file-format change: the new version writes a newer format or no longer reads old ones) and the **SHA-256 and size** of every file. The app shows all of it before downloading.
* Protections: HTTPS only (no redirects, downloads only from the manifest's host), **only newer versions** are accepted (anti-rollback), the manifest **expires** (anti-freeze), size and hash checks, executable-header check.
* On Linux the running file is replaced in place (the old version disappears, permissions are kept). If the app's folder is not writable (e.g. a `.deb` install under `/usr/bin`), the app saves the verified package to the Downloads folder and prints the install command (`sudo apt install …`). On Windows the old file stays as `.old` until the next start, then it is removed.
* The server program (`twobsecret-server`) is not touched by self-update.
* **Key rotation (0.8.4):** the secret half of the release key used by 0.8.2 and 0.8.3 accidentally became public, so from 0.8.4 the app knows only a **new key**. During the transition (until 2027-01-31) the manifest is still signed with the old key as well so that installed old copies can update; after that the old key is destroyed. If you run 0.8.2 or 0.8.3, **please update**, and see [SECURITY.md](SECURITY.md).
* **Releasing (for the publisher):** `twobsecret-release keygen|sign|verify`; keep the secret `release.key` **offline**. The full procedure is in [UPDATES.md](UPDATES.md). Keep the secret `release.key` **offline**, outside the repository.

## 🖧 Mailbox server (optional)

`twobsecret-server` is a small, account-less Rust program. It stores only opaque, encrypted bytes: no filenames, senders, recipients or user data, and no IP log by default.

**Easiest: `twobsecret-server setup`** (guided first-time setup, needs a terminal). It asks for the data directory, the public address (it offers the machine's addresses), the port, the listen address, the certificate (self-signed or your own PEM) and the mode (personal or business). Nothing is written until you confirm the summary; an existing or non-empty directory and a symbolic link are never overwritten, and on an error only its own temporary directory is removed. At the end it prints the pin, the first one-time code (with a warning that it stays in the terminal's scrollback) and the firewall command you need (it does not run it). In business mode it also creates the organisation key and the first admin; details (Hungarian): [docs/BUSINESS-MODE.md](docs/BUSINESS-MODE.md). For scripts, without a terminal, use the commands below (`setup` then exits with code 2 and writes nothing).

```
twobsecret-server --dir ./2bsecret-server-data init --public server.example.com:7443
twobsecret-server --dir ./2bsecret-server-data enroll --hours 24
twobsecret-server --dir ./2bsecret-server-data run
```

* `init`: data directory, configuration and (unless you pass a `--cert`/`--key` pair) a self-signed certificate. Prints the server key pin. Default listener: `0.0.0.0:7443` (TCP; open it in the firewall).
* `enroll`: a one-time, expiring `2bsrv1:` code for one new user (24 hours by default). It contains the address and the pin; the user types nothing else. So hand it over on a confidential **and authentic** channel (e.g. in person): a code altered on the way would enrol the user on an attacker's server.
* **"Already used" code:** if the app says the code was already used although the user did not use it, someone else enrolled with it. Issue a new code (`enroll`) and delete the extra mailbox: `list` prints the mailbox ids, and each user sees the start of their own on the *Server* tab (`mailbox 1a2b3c4d`). The one that belongs to nobody (usually the newest: `ls -lt D/mailboxes`) is removed with its contents by `delete-mailbox ID`.
* `run`: start the server. Preferably run it as a non-root user. `status`, `pins`, `list`, `delete-mailbox ID` are for operation; `status` shows counts only.
* **Transport:** TLS 1.3 (`rustls`) plus a SHA-256 **pin** of the server's public key; no CA is used, so it works on a LAN without a domain. Login is a challenge-response signature bound to the TLS connection (it cannot be replayed on another connection). The server speaks its own length-prefixed JSON+body framing (`2bsp/1`), with no HTTP parser.
* **Default limits** (adjustable in `config.json`): 64 mailboxes, 4 GiB per mailbox, 2 GiB per file, at most 120 files per mailbox, 50 files and 1 GiB per upload token per day, 200 prekeys per mailbox (50 issued per token per day), 64 concurrent connections (16 per IP). A sealed file lives 7 days (deleted at once when acknowledged), an unfinished upload 1 day, a prekey 30 days.
* **Failed logins:** the failing IP is slowed and banned for 10 minutes after 8 failures (in memory only).
* **What the server sees:** the IP address, timing, rough size and number of uploads. Not the content, the filename or the sender. On a server you run yourself (LAN, own domain) that data is only yours; a VPN/Tor is a solution outside the app.

<br>

# Summary: Changes between 0.3.0, 0.4.0 and the current (0.8.x / v5–v7) version

Below is a comparison between the old code (0.3.0, file format v2), the intermediate 0.4.0 (v4) and the current hybrid post-quantum code (0.8.x, file formats v5–v7). The old version was Windows‑only, DPAPI, format v2, with several security gaps. The following versions fixed those, added cross‑platform support, and then introduced hybrid post-quantum key exchange, the encrypted metadata block, signed multi-recipient files, the mailbox server and forward secrecy.

## 🔧 Key changes

_"—" means no data for that version / not applicable._

| Area | Old version (0.3.0 / v2) | Intermediate (0.4.0 / v4) | Current (0.8.x / v5–v7) |
| :--- | :--- | :--- | :--- |
| **Version / file format** | 0.3.0, file format v2 | 0.4.0, file format v4 | 0.8.x, file format v7 (one-time prekeys, forward secrecy) when sending through the server; v6 (signed, multi-recipient) for manual file sharing; v5 (`2BRECIP` magic bytes + `VERSION = 5`) via `Encrypt for recipient`; v3–v7 can be read |
| **Platform** | Windows only (DPAPI) | Windows (DPAPI) + Linux/macOS (keyring) | Windows (DPAPI), Linux (Secret Service), macOS (Keychain); the `keyring` backend is explicitly enabled per platform |
| **Key exchange** | X25519 | X25519 | **Hybrid X25519 + ML-KEM-768** (post-quantum); the header key is derived from both exchanges |
| **Key protection** | DPAPI (user scope) | DPAPI on Windows, AES‑256‑GCM‑SIV + OS keyring on others | Two layers: **Argon2id** master password (256 MiB / 3 / 4, AES‑256‑GCM‑SIV wrap) + DPAPI / keyring; X25519 and ML-KEM key material protected together |
| **Header authentication (AAD)** | Only `recipient_fingerprint` + `original_name` | Full: includes ephemeral public key, `chunk_size`, `chunk_count` | **Sealed (encrypted) metadata block**: file key, recipient fingerprint, chunk count, original filename; HKDF‑SHA256, bound to the specific key-exchange instance |
| **Wrap nonce** | Static all‑zero | Random per encryption | Random per encryption |
| **Chunk count check** | None | `chunk_count` in header, verified on decrypt | Chunk count stored in the encrypted metadata, verified on decrypt |
| **Chunk order check** | Yes (`nonce_from_index`) | Yes (same) | Yes (same); truncation and reordering are detected even before the AEAD tag check |
| **Filename sanitisation** | None (only `file_name()`) | `sanitize_filename()` – prevents path traversal | `sanitize_filename()` (replaces dangerous characters, strips leading dots/spaces, 200-byte limit) |
| **Memory cleanup** | Partial (some `zeroize`) | Full (`Zeroizing` for all DPAPI/keyring outputs, `Secret` for file keys) | Full (`Zeroizing` for keys, password-derived and header keys too) |
| **Error handling on startup** | Ignores `fs::create_dir_all` error | Shows warning in status bar | Handled (same) |
| **Output cleanup** | None (partial files left) | `FileCleanupGuard` deletes on failure | `FileCleanupGuard` (same) |
| **Side‑channel** | Different error messages | Uniform error message for decryption failures | Uniform error message (*Decryption failed: ...*) |
| **KDF** | v1 (SHA‑256) + v2 (HKDF) – backwards compat | Only v4 (HKDF + extended AAD), but reads v3 files | HKDF‑SHA256 for the header key, Argon2id for the password; also reads v3 and v4 files |
| **Fingerprint** | Derived from the X25519 key | Derived from the X25519 key | v5: **32 hex characters (128 bit)**, SHA‑256 over the X25519 **and** ML-KEM public keys together (the old 16-character value is still accepted). v6 contacts: **64 hex characters (256 bit)** over all four public keys |
| **Public key import** | — | — | Fingerprint is **recomputed** from the keys, key lengths are checked (32 / 1184 bytes), mismatches are rejected; file size capped at 64 KiB |
| **Existing identity protection** | — | — | `Generate` **never overwrites** an existing `identity.json` (`create_new` + `sync_all`) |
| **Keyring error handling (Linux/macOS)** | — | — | A new protection key is created **only on `NoEntry`**; a locked or unavailable keyring is an error and the stored key stays untouched; unlocking never creates a new key |
| **Password strength** | — | — | For new passwords (generate, change, backup): at least 12 characters, pattern / sequence / common-word filters, estimated entropy ≥ 64 bit; unlocking existing passwords is unaffected |
| **File writes (identity, backup)** | — | — | Atomic: temporary file + `fsync` + rename; key files are 0600 on Unix; generation and password change run a round-trip self-check (does the key come back?) before writing to disk |
| **Identity backup** | — | — | Explicitly requested, separately password-protected export (Argon2id + AES‑256‑GCM‑SIV), re-verified after writing; restore with a new master password, never overwrites an existing identity. Backup format 2 also contains the signing keys (the signing public keys are part of the AAD); format 1 backups can still be restored |
| **Auto-lock (GUI)** | — | — | After 5 minutes of inactivity (or on `Lock now`) the typed passwords are cleared from memory |
| **Secure delete of the original** | — | — | The encrypted output is synced to disk (`fsync`) and verified by decrypting it (header, chunk count, length, SHA‑256) before the original is deleted |
| **Sender authentication** | — | — | v6 files carry the sender's **hybrid signature (Ed25519 + ML-DSA-65)** over the header and all encrypted chunks; both signatures are required. v5 files still have no sender authentication |
| **Signing keys in the identity** | — | — | The identity secret is 160 bytes: X25519 ‖ ML-KEM seed ‖ Ed25519 seed ‖ ML-DSA seed, under the same two-layer protection. An old identity is upgraded the first time the master password is entered (key pair and fingerprint unchanged, the old `identity.json` is kept as `identity.before-signing.json`, round-trip checked before the swap) |
| **Invite (`.2binvite`)** | — | — | Self-signed file with the four public keys and a name; both signatures, key validity and the strict structure are checked; 64 KiB limit; public data that can travel over any channel |
| **Contacts and verification** | — | — | `contacts.json`: the identifier is the 256-bit fingerprint; a damaged, altered or duplicated list is an **error**, not silently skipped; a 60-digit **safety number** that is identical on both sides; a new contact starts as "not verified"; a later invite never overwrites an existing contact |
| **Multiple recipients (v6)** | — | — | Up to 64 recipients per file; one hybrid X25519 + ML-KEM-768 slot per recipient (bound to the recipient's keys), in random order; a **key commitment** guarantees everyone gets the same file key; the recipient finds its slot by trial, so the file contains no recipient identifier |
| **Hiding the file size (Padmé)** | — | — | Content is padded to at least 4096 bytes and above that by the Padmé rule (at most ~12% overhead), so the encrypted size reveals only coarse information; the sealed metadata is rounded to 512-byte blocks |
| **Chunk binding (v6)** | — | — | Each chunk's AAD: the SHA-256 of the header, the index and a "last chunk" flag; strict size and nonce checks; the file must end after the trailer. Truncation, reordering, appending and moving chunks under another header are detected |
| **Unknown sender** | — | — | By default only files from known contacts are accepted; for an unknown sender the GUI offers to add them or to decrypt once. The output reaches its final location only after the full signature check; on failure the temporary file is removed |
| **Windows privileges (manifest)** | — | `requireAdministrator` | `asInvoker` (no administrator rights requested) |
| **Dependencies** | `windows-dpapi`, custom `hmac` | Platform‑specific: `windows-dpapi` (Windows) or `keyring` (others), uses `hkdf` crate | `windows-dpapi` 0.2 (Windows); `keyring` 3.6.3 (`linux-native-sync-persistent` + `crypto-rust` on Linux, `apple-native` on macOS, no OpenSSL); `hkdf`, `argon2`, `aes-gcm-siv`, `ml-kem` 0.3, `x25519-dalek` 2; since 0.6.0 also `ed25519-dalek` 2 and `ml-dsa` 0.1; since 0.7.0 `rustls` 0.23 (`ring`, TLS 1.3), `rcgen` 0.14, `x509-parser` 0.18, `rustls-pki-types`; since 0.8.2 `ureq` 2.12 (self-update); since 0.8.3 `rpassword` and `tar` (command line, folders) |
| **Code organisation** | All in one `main.rs` | Separated `lib.rs` (logic) + `main.rs` (GUI entry) | `lib.rs` (identity, v5) + `sharing.rs` (signing, invite, contacts, v6/v7) + `prekey.rs` + `mailbox.rs` + `proto.rs` + `server.rs` + interface: `ui.rs`, `sharing_ui.rs`, `server_ui.rs`, `update_ui.rs` + `update.rs` + `main.rs` + `bin/twobsecret-server.rs`, `bin/twobsecret-release.rs` + `build.rs` (Windows resources) + `fuzz/` |
| **Version in `build.rs`** | Hardcoded | Reads `CARGO_PKG_VERSION` automatically | Root `build.rs` (`winres`, Windows hosts only): icon, version info from `Cargo.toml`, UTF-8 manifest (`asInvoker`, Windows 10/11) in every Windows binary; does nothing on other targets (wired up 2026-12-17) |
| **Tests** | None | `tests_windows_gui.rs`, `cross_platform.rs` (functional + property-based) | Those + v5 wrong-recipient rejection, chunk-reorder detection, multi-chunk (> 1 MiB) round trip, fingerprint and identity-protection tests, plus the Phase 0 tests: password strength, atomic writes, backup/restore and tampered-backup rejection, verification before delete, secure delete (with a timeout), auto-lock; the Phase 1 tests: Padmé properties, safety number, hybrid signature (both halves required), identity upgrade and backup v2/v1, detection of tampered invites and contacts, v6 round trip to several recipients over many sizes, detection of 20 kinds of tampering (header, chunks, signature, truncation, appending, reordering), signature swapping, the unknown-sender policy, the recipient limit; Phase 2–4 tests: server (quotas, expiry, tokens, concurrency, TLS-exporter-bound login, pin mismatch, path traversal, malformed frames), prekeys (replay, modified slot, exhaustion, unknown sender), v7 round trips, mutation fuzzing and `cargo-fuzz` targets; in the 0.8.2 self-update (signature, expiry, rollback, hash) and interface tests |
| **Forward secrecy (v7)** | — | — | One-time hybrid prekeys (X25519 + ML-KEM-768) authenticated by the recipient's hybrid identity signature; the receiver securely deletes the used secret half after a successful, complete verification. No slot for the long-term key or the sender. Mode: `Required` (default) / `Preferred` / `Off` |
| **Mailbox server (0.7.0)** | — | — | `twobsecret-server`: account-less, stores only opaque bytes; TLS 1.3 + SPKI pin (no CA); challenge-response login bound to the TLS exporter value; 256-bit upload tokens (the server stores only the hash, revocable); quotas; 7-day expiry; no log by default |
| **Transport protocol** | — | — | Own length-prefixed JSON + body framing (ALPN `2bsp/1`) with no HTTP parser; every frame bounded (JSON 16 KiB, part 4 MiB); strict identifier validation (32 lowercase hex characters) |
| **Server hardening (0.8.1)** | — | — | Total deadlines (handshake 10 s, request 60 s, body 180 s), per-IP connection limit, slowing and banning of failed logins, per-mailbox file-count limit; the client does not trust the server's file descriptions |
| **Fuzzing and internal review (0.8.1)** | — | — | Independent internal review (10 findings: 7 fixed, 2 partly, 1 documented), mutation tests, `cargo-fuzz` (about 6 M executions, no failures). Not an external audit |
| **Interface (GUI, 0.8.2)** | — | — | Tabs (`Guide`, `Identity`, `Contacts`, `Files`, `Server`, `Settings`), always-visible colour-coded status bar, built-in guide, file drop; while locked the UI is dimmed and only the master-password field, the `Identity` tab and the guide are usable |
| **Self-update (0.8.2)** | — | — | On request only, with one-time consent; manifest with a hybrid (Ed25519 + ML-DSA-65) signature; release-note and file-format warnings; HTTPS only, newer versions only, expiring manifest, hash/size checks; replaces in place on Linux or prints the install command |
| **Contacts seal (0.8.3)** | — | — | A domain-separated SHA-256 digest of `contacts.json`, protected by the operating system (`contacts.seal`); on a mismatch or a missing seal the list is not loaded and encryption stops (fail-closed) until the user explicitly accepts it |
| **Revocation certificate (0.8.3)** | — | — | `.2brevoke`: a file signed with one's own hybrid key that authenticates itself; once imported the app no longer encrypts to that key and warns about files from it; sealed list |
| **Command line and folders (0.8.3)** | — | — | `init`, `encrypt`, `decrypt`, `invite`, `import-invite`, `contacts`, `inspect`; the password is never an argument; a folder goes in as a tar archive (links skipped), unpacking rejects path traversal and links |
| **Progress and cancel (0.8.3)** | — | — | A thread-local progress/cancel hook: the public crypto function signatures did not change; a cancelled run leaves no half-written output |
| **CI (0.8.3–0.8.4)** | — | — | GitHub Actions: tests on Linux (`dbus-run-session` + `gnome-keyring`) and Windows, `clippy` (correctness/suspicious), `cargo-deny`, `cargo-audit`, CodeQL, `cargo-fuzz` targets, Dependabot |

## ✅ What the new versions fix

### Security
* **Sender authentication (v6):** the sender signs the file with a hybrid signature; the recipient only gets output if the signature and every chunk authenticate.
* **Several recipients with a key commitment:** one file can be addressed to several people, and it is cryptographically ensured that everyone gets the same content.
* **Full header authentication:** Prevents undetected modification of critical fields.
* **Random wrap nonce:** Better practice than static nonce.
* **Filename sanitisation:** Thwarts path traversal.
* **Chunk count check:** Detects truncated files.
* **Proper memory cleanup:** `Zeroizing` used for all sensitive data.
* **Uniform error message:** Reduces side‑channel leakage.
* **Hybrid post-quantum key exchange:** ML-KEM-768 next to X25519 protects against "harvest now, decrypt later" attacks. Because both algorithms are combined, X25519 still protects the data even if a flaw were found in ML-KEM.
* **Encrypted metadata:** The fingerprint, chunk count and filename are not visible in the `.2brecip` file.
* **Two-layer key protection:** The Argon2id master password and the OS credential store are both required to unlock the private key.
* **Protection against tampered public keys:** The fingerprint is recomputed from the keys on import and on use, so a file with swapped keys cannot pass as the genuine fingerprint.
* **Longer fingerprint:** Raised from 64 to 128 bits, leaving enough margin against targeted "look-alike fingerprint" searches.

### Cross‑platform
* Works on Linux and macOS using OS keyring + AES‑256‑GCM‑SIV for the protection key.
* The `keyring` backend is now explicitly enabled; previously, with no backend, OS-level protection failed at runtime on Linux/macOS.
* No OpenSSL (`libssl3`) needed for the Linux package.

### Reliability
* **`FileCleanupGuard`:** No leftover partial files on errors.
* Handles directory creation failure gracefully.
* **The identity cannot be lost by accident:** `Generate` never overwrites an existing `identity.json`, and a transient keyring error no longer replaces the protection key.

### Maintainability
* Logic separated into `lib.rs` – easier to test and reuse.
* Version automatically embedded from `Cargo.toml`.
* Dependencies are pinned in `Cargo.lock` (`--locked` builds) and have been run through a RustSec advisory audit.

### Mailbox and forward secrecy (0.7.0–0.8.1)
* **With or without a server:** manual file handover works as before; the server is only a convenience layer.
* **Forward secrecy:** a v7 file is locked to a one-time key that the recipient deletes after use; a later key leak does not open files that were already intercepted.
* **The server cannot forge:** prekeys are authenticated by the recipient's identity signature and verified by the sender; the server can at most withhold them.
* **Minimal attack surface:** no HTTP parser, every frame is bounded, identifiers are strictly validated, and filename/sender/recipient never reach the server.
* **Fuzzed parsers:** frames, JSON types, the v6/v7 header and the invite are covered by mutation tests and `cargo-fuzz`.

### Interface and updates (since 0.8.2)
* **Errors are visible:** a colour-coded, always-visible status bar; no "silent" failures.
* **Built-in guide** and simpler handling; while locked, nothing but the password field is usable.
* **Signed, on-request self-update** with release-note and file-format warnings, rollback and freeze protection.

## 📜 Changelog

### 0.8.3–0.8.4 (after 0.8.2): security gaps, usability, CI, key rotation
* **New: contacts seal** (`contacts.seal`) with explicit acceptance; **new: revocation certificates** (`.2brevoke`, `revocations.json/.seal`).
* **New: command-line use** (`init`, `encrypt`, `decrypt`, `invite`, `import-invite`, `contacts`, `inspect`) and **folder encryption** (tar, links skipped, safe unpacking).
* **New: progress bar and cancel**, encryption/decryption run on a background thread.
* **New:** Linux desktop integration (`.desktop`, MIME, Dolphin) and a Windows context-menu script (**correction, 2026-12-17:** the Windows script never made it into the repository); key-management documentation (`docs/KEY-MANAGEMENT.md`).
* **New: CI** (GitHub Actions: tests, `clippy`, `cargo-deny`, `cargo-audit`, CodeQL, fuzz targets, Dependabot). `cargo update` fixed the `ctutils` and `url` advisories; the `webbrowser` (RUSTSEC-2026-0257) and `curve25519-dalek` AVX-512 (RUSTSEC-2026-0620) notices are documented exceptions.
* **Key rotation:** the secret half of the update-signing key had been in the public repository; 0.8.4 knows a new key, and the transitional manifest was still signed with the old one (`release.sh --transition-key`). The release script now defaults to `~/release.key`, outside the repository.
* New dependencies: `rpassword`, `tar`. `Cargo.lock` changed, use a `--locked` build.

### 0.8.2: new interface and self-update
* **New: the whole interface rewritten** (`ui.rs`): tabs, always-visible colour-coded status bar, built-in Hungarian/English guide, file drop, lock overlay (while locked only the password field, the `Identity` tab and the guide are usable).
* **Fixed:** saving/importing the invite (the save dialog appends `.2binvite`, the import does not filter by extension, errors are shown).
* **New: self-update** (`update.rs`, `update_ui.rs`, `update_keys.rs`): signed manifest (Ed25519 + ML-DSA-65), on request only and with one-time consent, release-note and file-format warnings, hash/size verification, newer versions only, expiring manifest, in-place replacement on Linux or a printed install command.
* **New: `twobsecret-release`** publisher tool (`keygen`, `sign`, `verify`), [UPDATES.md](UPDATES.md).
* New dependency: `ureq` 2.12 (`tls`; pulls in `webpki-roots`). `Cargo.lock` changed, use a `--locked` build.

### 0.8.1 (Phase 4: internal review and fuzzing)
* Of the 10 findings of the internal review, 7 were fixed, 2 partly, 1 documented. The most important: the size of the `List` reply let one upload key permanently disable the owner's mailbox (now a per-mailbox file-count limit); connection timeouts replaced by total deadlines (slow-drip connections can no longer tie up the server) plus a per-IP connection limit; the client no longer trusts the server's file descriptions (a malicious server can neither crash it nor make it download gigabytes); the default per-token daily byte limit is 1 GiB; prekey top-up deletes local secrets only on a clear server rejection; the upload part rename is re-checked under the lock; the encrypted output is created with `create_new`.
* Fuzzing: mutation tests (JSON types and frames, every byte and truncation of the v6/v7 header) and coverage-guided `cargo-fuzz` (`request_frame`, `v6_header`, `json_types`, `invite_file`; about 6 million executions in total, no failures).
* This is **not an external audit.** Details are in [SECURITY.md](SECURITY.md).

### 0.8.0 (Phase 3: forward secrecy, v7)
* **New: v7 file format.** One-time hybrid prekeys (X25519 + ML-KEM-768) authenticated by the recipient's hybrid signature; the server hands them out and deletes them atomically; after a successful, complete verification the receiver securely deletes the secret half.
* v7 keeps every v6 protection (sealed metadata, Padmé, key commitment, chained chunk AAD, hybrid signature, multiple recipients). There is no slot for the sender and none for the long-term key, so the sender cannot open their own v7 file.
* The prekeys' secret halves live as one file each on disk (`prekeys/<id>.opk`, under AES-GCM-SIV). The sender accepts prekeys at most 30 days old; the local secret is kept for 45 days.
* The forward-secrecy mode is selectable: `Required` (default), `Preferred`, `Off`.
* There is deliberately no "signed prekey" fallback: it is not one-time, so its leak would retroactively expose every file encrypted to it.

### 0.7.0 (Phase 2: mailbox server)
* **New: `twobsecret-server`.** TLS 1.3 + SPKI pin, account-less, opaque bytes only; challenge-response login bound to the TLS exporter value; 256-bit upload tokens (hash stored, revocable, quota); chunked, resumable upload; 7-day expiry; no log by default.
* **New: invite v2** (signed mailbox reference, separate domain separator; v1 invites remain usable).
* **New: enrollment with a `2bsrv1:` code** (`enroll`), a Server tab in the GUI (send, check, receive, auto-poll).
* Deliberate deviations from the design: own framing instead of HTTP, TLS is still classical (no PQ-TLS), the login key (MAK) is protected by the OS layer only (because of background checks).

### 0.6.0 (v6 file format; Phase 1 and Phase 0 after 0.5.0)
* **New: hybrid signing keys** (Ed25519 + ML-DSA-65) in the identity; the identity secret is 160 bytes. An old identity is upgraded the first time the master password is entered (X25519/ML-KEM keys and fingerprint unchanged; the old file is kept as `identity.before-signing.json`).
* **New: invite file (`.2binvite`)**, self-signed and strictly validated; **contacts** (`contacts.json`) with a 256-bit fingerprint; a **60-digit safety number**; verified / not verified state.
* **New: v6 file format:** multiple recipients (up to 64), hybrid KEM slots with a key commitment, the sender's hybrid signature over the whole file, Padmé padding, chunks bound to the header, strict parsing. Written by `Encrypt for selected contacts`; `Decrypt on this device` detects it automatically.
* **New: unknown-sender handling** (by default only files from contacts are accepted; add or decrypt once). The output reaches its place only after full verification.
* Identity backup uses format 2 (with the signing keys); format 1 backups can still be restored.
* The GUI is scrollable; new section: `Share with contacts`.
* New dependencies: `ed25519-dalek` 2, `ml-dsa` 0.1 (`Cargo.lock` was updated, use `--locked` builds).
* Dev/test profile: the heavy crypto crates are optimized (tests run faster); the release build is unchanged.
* Version: 0.6.0.

Changed between 0.5.0 and 0.6.0 (Phase 0):
* `Generate` no longer overwrites an existing identity; `identity.json` is written with `create_new` + `sync_all`.
* Public key import/load/encrypt: fingerprint recomputed from the keys, key lengths validated, 64 KiB file size cap.
* Fingerprint extended to 128 bits (32 hex characters); old 16-character values are still accepted.
* Keyring: a new protection key is created only on `NoEntry`; unlocking never creates a new key.
* `build.rs`: `winres`-based manifest embedding with an absolute path, MinGW cross-compile support; `2bsecret-manifest.rc` is no longer needed. **Correction (2026-12-17):** the build script was not wired up (no `build = …` in `Cargo.toml`), so the 0.6.0–0.8.6 Windows .exe has no manifest, icon or version info. Wired up on 2026-12-17: root `build.rs`, UTF-8 manifest (`windows/app.manifest.in`), icon and version info; `winres` runs on Windows hosts only, so an .exe cross-compiled from Linux gets no resources (a warning says so).
* **Fixed: "secure delete" fell into an infinite loop.** The second (zeroing) pass of `secure_delete_file` worked with a zero-length buffer after `zeroize()` emptied it, so it never ended and the "Securely delete original file" checkbox froze the app. A regression test covers it.
* Before the original is securely deleted, the encrypted output is `fsync`ed and verified by decrypting it (header, chunk count, length, SHA‑256); on failure the original stays untouched and the bad output is removed.
* Argon2id parameters for new identities: 256 MiB / 3 / 4 (was 64 MiB). Older identities still open with their stored parameters (even older ones without stored parameters use the old values); the first password change upgrades them. Parameters loaded from a file have an upper bound.
* Password strength check for new passwords (generate, change, backup password).
* Writing `identity.json` and exports is atomic (temporary file + `fsync` + rename) with 0600 permissions on Unix; generation and password change run a round-trip self-check before writing to disk.
* New: password-protected identity backup and restore (`Export identity backup…`, `Restore identity from backup…`).
* New: automatic lock after 5 minutes of inactivity and a `Lock now` button.
* README updated.

### v5 file format (hybrid, post-quantum)
* Hybrid X25519 + ML-KEM-768 key exchange, encrypted metadata block (HKDF‑SHA256, bound to the key-exchange instance).
* For the changes between 0.3.0/v2 and 0.4.0/v4, see the table above.

### 0.5.0
* `keyring` with explicit backend features (`linux-native-sync-persistent` + `crypto-rust`, and `apple-native`); the `libssl3` .deb dependency was dropped.
* Windows manifest: `asInvoker` instead of `requireAdministrator`.
* `anyhow` 1.0.104 (fixes RUSTSEC-2026-0190). The remaining RustSec hits (e.g. `quick-xml`, `memmap2`, `webbrowser`, `event-listener`, "unmaintained" notices) are transitive dependencies of the GUI stack and are not reachable with attacker-controlled input in this application's threat model.
* New tests: v5 wrong-recipient rejection, chunk-reorder detection, multi-chunk round trip.
* `SECURITY.md` and README updated.

### 0.4.0 (v4) and 0.3.0 (v2)
* See the first two columns of the table above.

## ⚠️ Backward compatibility
* Files of a newer format cannot be read by older clients: v5 files not by clients up to v4, v6 files not by 0.5.x and older, **v7 files not by 0.7.x and older**.
* The current client **reads v3–v7** and writes: `Encrypt for recipient` → v5 (one recipient, no signature); `Encrypt for selected contacts (save a file)` → v6; sending through the server with forward secrecy → v7 (v6 in `Preferred`/`Off` mode).
* Old identities keep working; the signing keys are added on the first invite or v6/v7 encryption (the master password is needed). After that the identity secret is 160 bytes; the old `identity.json` is kept as `identity.before-signing.json`.
* Old 16-character fingerprints (and the v5 files and exported public keys that contain them) keep working; export now produces the 32-character value.
* Identities with the old 64 MiB Argon2 parameters open unchanged; the first password change raises them to the new parameters.
* Old (v1) invites and backup format 1 remain usable.
* The update manifest states which file formats the new version writes and reads; if they differ from the running version, the app **warns** before downloading.
* The identity is bound to the OS credential store (DPAPI user profile / keyring entry), so `identity.json` alone **cannot be restored on a reinstalled system or under another user account**. Make a password-protected backup with `Export identity backup…` (restore: `Restore identity from backup…`) and remember the master password.

## 📦 What stayed the same
* The high-level cryptography: AES‑256‑GCM‑SIV for content, X25519 (now alongside ML-KEM-768).
* The chunking mechanism (1 MiB blocks, `nonce_from_index`) is essentially the same.
* The GUI is still built on `eframe` / `egui` 0.27; the interface itself was completely rewritten in 0.8.2 (see above).

## 🛠️ Building

Requires **Rust 1.88 or newer** (the pinned dependencies, e.g. `rcgen` 0.14, need it; CI checks it). Build releases with the pinned dependencies (`--locked`).

**Windows** (Rust + Visual Studio Build Tools with "Desktop development with C++"):

```
cargo build --release --locked
```

Outputs: `target\release\twobsecret.exe` (the app), `target\release\twobsecret-server.exe` (mailbox server), `target\release\twobsecret-release.exe` (publisher tool, only the publisher needs it).

**Linux** (Debian/Ubuntu):

```
sudo apt install build-essential pkg-config libdbus-1-dev libgtk-3-dev
cargo build --release --locked
```

Outputs: `target/release/twobsecret`, `target/release/twobsecret-server`, `target/release/twobsecret-release`.

**Server only, without the graphical interface** (headless machine, test server, Termux): no egui, OS keyring, file dialog or updater; only a C compiler is needed (for `ring`), no graphics libraries.

```
cargo build --release --locked --no-default-features --features server --bin twobsecret-server
```

This build produces only `twobsecret-server` and cannot handle device identities (client). The default build (`cargo build --release --locked`) and the `.deb` are unchanged.

Quick test server on the local network (temporary data directory, organisation key, two test employees, Anna and Béla, with their codes; Ctrl+C stops it and deletes everything): `bash scripts/test-server.sh` (help: `--help`; with required two-factor login: `--2fa`; self-test with the real client, which redeems Anna's code: `--check --client`). Cleanup can only delete its own temporary directory (under `TMPDIR`, `2bsecret-testsrv.*`) and stops with an error otherwise; `--self-test` checks this. For testing only, not for production. On an Android phone (Termux): [docs/ANDROID-TEST-SERVER.md](docs/ANDROID-TEST-SERVER.md) (Hungarian).

**`.deb` package** (Linux or WSL only, does not work on Windows):

```
cargo install cargo-deb
cargo deb --locked
```

The package ends up in `target/debian/`.

> `Cargo.lock` is part of the source: `--locked` builds require it, so do **not** put it in `.gitignore`.

**Source layout** (`src/`): `lib.rs` (identity, v5, GUI state) · `sharing.rs` (signing, invite, contacts, v6/v7) · `prekey.rs` (prekeys) · `mailbox.rs` (server client) · `proto.rs` (protocol, framing) · `server.rs` (server) · `ui.rs`, `sharing_ui.rs`, `server_ui.rs`, `update_ui.rs` (interface) · `update.rs`, `update_keys.rs` (self-update) · `main.rs` (entry point) · `bin/twobsecret-server.rs`, `bin/twobsecret-release.rs` · at the root: `build.rs` (Windows resources), `windows/app.manifest.in`, `fuzz/` (`cargo-fuzz` targets).

## 🧪 Testing

```
cargo test --release --locked
```

* **Use `--release`:** Argon2 (256 MiB) is very slow in a debug build and a full run takes minutes; in release mode it is fast.
* Currently 99 unit and 36 integration tests run. The original test files (`tests/tests_windows_gui.rs`, `tests/cross_platform.rs`) are unchanged. The tests cover encryption and its properties (v5–v7 round trips, tamper detection, truncation, reordering, signature swapping), password strength, atomic writes, backup, secure deletion, the unknown-sender rule, the server (quotas, expiry, tokens, concurrency, replay, path traversal, malformed frames), prekeys (replay, modified slot, unknown sender, exhaustion), self-update (signature, expiry, rollback, hash, extension check) and the interface (every tab renders in every state), the seal, revocation and the command line (file and folder round trips).
* Tests that need the key store skip themselves automatically when the OS credential store is not available. A full run needs a working Secret Service / Keychain / DPAPI. On headless Linux that means `dbus-run-session` and `gnome-keyring-daemon`.
* **CI:** the workflows in `.github/workflows` run the tests, the dependency audit and CodeQL on every change; the `fuzz/` targets (`cargo-fuzz`) are started by hand.
* **Fuzzing:** the mutation tests are part of `cargo test`. Coverage-guided runs are manual: `cargo +nightly fuzz run request_frame` (from the `fuzz/` folder; targets: `request_frame`, `v6_header`, `json_types`, `invite_file`).
* **Manual test with two users on one machine:** start two profiles with different data directories, e.g. `XDG_DATA_HOME=~/test-alice ./target/release/twobsecret` and `XDG_DATA_HOME=~/test-bob ./target/release/twobsecret`, plus a local `twobsecret-server` on `127.0.0.1`.
* **Trying an update locally:** with the `TWOBSECRET_UPDATE_URL` environment variable (HTTPS or loopback HTTP only); see [UPDATES.md](UPDATES.md).

## 🚧 Known limitations and plans

**File format and key handling**
* **v5 files still have no sender authentication:** anyone who knows your public key can craft a valid v5 file for you (the same as the `age` model). v6/v7 files are signed by the sender.
* **The invite is self-signed, so only comparing the safety number protects the key exchange.** If you do not compare it over a separate channel, a man in the middle can swap the invite. That is why the "not verified" marker is shown in the UI.
* **Forward secrecy exists only on the server (v7) path.** Manual file sharing (v6, v5) is bound to the long-term keys: if the private key leaks later and the file was kept, it can be decrypted.
* **A v7 file can be decrypted only once**, and the sender cannot open their own (deliberate). The receiver must save the resulting file.
* **Unused prekeys** stay on disk with their secret halves until they expire (45 days); anyone with access to the machine and the master password in that window can obtain the keys for files not yet sent. If you suspect compromise, the local prekeys can be discarded.
* **A server can withhold prekeys** (denial of service); in `Preferred` mode that can force a downgrade. It cannot forge them. Hence the default is `Required`.
* **The signature is non-repudiable:** the sender's signature is proof that they sent the file (no deniability).
* **`contacts.json` is protected by a seal (since 0.8.3),** but the seal rests on the operating system's protection: malware running as your own user (with access to DPAPI/keyring) can rewrite the seal too. Outside modification (another account, a write to disk, a sync tool) is detected, though, and the list is not loaded.
* **The sender's stated name is not authenticated:** the contact's label counts, the name in the file is informational; identification rests on the fingerprint.
* **Revocation relies on a certificate prepared in advance:** the key's owner must create the `.2brevoke` file **before** trouble and get it to their partners; without one, partners still have to delete the contact by hand. (Upload tokens can be revoked separately.)
* **The ML-DSA signature is the deterministic variant** (allowed by FIPS 204); domain separation is in the signed message prefix. The `ml-kem`, `ml-dsa` and `ed25519-dalek` crates are relatively new, but thanks to the hybrid construction both the classical and the post-quantum part are required.
* **The password-strength check is a simple heuristic** (length, repeated blocks, sequences, a short built-in list of the most common words and keyboard rows, also with digits or symbols added, estimated entropy), not a full estimator (e.g. zxcvbn), and it is enforced in the GUI and in the command-line `init` only. The protection of the private key ultimately depends on the password.
* **DPAPI/keyring does not protect** against malware running as the same user; only the master password does. The key is not bound to a TPM/hardware.
* **Backup is manual:** make it with `Export identity backup…` and keep it safe; the backup is protected by a separate password, so make that strong too.
* **Secure delete:** `secure_delete_file` overwrites the file twice (random bytes, then zeros), which works against file-system level recovery but is not guaranteed physically on wear-levelled SSDs; forward secrecy therefore rests on software deletion.

**Server and network**
* **The server is a metadata observer:** it sees the IP address, timing, rough size and number of uploads. Padmé hides size, not timing; there is no protection against traffic analysis.
* **TLS is classical** (the `ring` provider in use has no hybrid post-quantum TLS group). The content is hybrid post-quantum encrypted regardless; TLS is defence in depth and connection authentication.
* **The mailbox login key (MAK) is protected by the OS layer only**, because background checks must reach it without a password. With it the encrypted mailbox can be listed, downloaded and deleted, but no content can be opened.
* **The upload token is a bearer secret:** with a leaked invite one can "spam" the mailbox within quota (`Revoke` shuts it out; the receiver still accepts files only from known signers).
* **A single lock on the server's metadata:** meant for light load, not scalable; heavy operation would need a database. The admin commands (`enroll`, `delete-mailbox`) write the data directory without a file lock while the server is running (rare race, low risk).

**Self-update**
* **The secret release key is the weak point:** whoever obtains it can sign a malicious update. **The secret half of the key used by 0.8.2 and 0.8.3 was public in the repository, so it was replaced (0.8.4);** 0.8.2 and 0.8.3 copies keep trusting the old key until they update to 0.8.4 or newer, and an attacker would also need write access to the CDN. The new key is kept offline, outside the repository; if it is lost no update can be published.
* The updater is **less exercised on Windows**: the automated tests run on Linux, the Windows branch (`.old` rename) needs a manual check.
* Key rotation happens through a new release signed with the old key; the app has no other key-change mechanism.
* Self-update reveals your IP address and the app version (`User-Agent`) to the CDN, nothing else.

**Plans**
* An external, independent security audit and a **formal model** of the protocol (Tamarin/ProVerif).
* **Hybrid post-quantum TLS** (by changing the crypto provider).
* **Hardware key storage** (TPM / Secure Enclave).
* A demo of the server on a cheap, low-power device (e.g. ESP32).
* Keep tracking the state of the `ml-kem` and `ml-dsa` crates; run `cargo audit` before releases.

## 🛡️ Security reports and license
Please **do not report security bugs in a public issue**: see [SECURITY.md](SECURITY.md) (email: info@2bdevon.top, or a GitHub private advisory). Supported versions: 0.8.4 and later (latest 0.8.6). **The update-signing key of the 0.8.2 and 0.8.3 releases leaked, see [SECURITY.md](SECURITY.md); please update to 0.8.5 or newer.**

License: MIT (see the [LICENSE](LICENSE) file), © 2026 2BDeV Studio Inc.
