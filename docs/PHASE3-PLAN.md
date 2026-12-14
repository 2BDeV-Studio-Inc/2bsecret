# Vállalati mód, 3. fázis: megvalósítási terv (jóváhagyásra)

Állapot: **jóváhagyva 2026-12-12.** Részenként valósul meg, külön commitokban, minden commit előtt zöld tesztekkel.
A teljes 3. fázis a **0.9.0** verzióba kerül. A részek nem emelnek verziót; a verzióemelést akkor jelezzük, amikor az
állapot kiadásra kész.

**Elfogadott alapértelmezések**
* Helyi feloldás: **PIN + bors** (OS-kulcstárból), **legalább 6 számjegy**, a **mesterjelszó tartalék** marad.
* TOTP-munkamenet: **12 óra, abszolút, csak memóriában**, a házirendben **1–72 óra** között állítható.

**Megállási pontok**
* A 3a végén jelentés, a 3b csak külön indításra kezdődik.
* A 3d előtt: **jogosultsági mátrix** (melyik szerep melyik műveletet hívhatja), jóváhagyásra.
* A 3e előtt: **külön terv** bájtszintű v8 formátummal, a v5/v6/v7 érintetlenségének bizonyításával és a
  hosszkorlátokkal, jóváhagyásra. Alap: `docs/BUSINESS-ROADMAP.md` 3. fázis, és a 2. fázis valós kódja
(`src/org.rs`, `src/server_org.rs`, `src/mailbox.rs`).

## Közös szabályok mind a hat részre

* **Protokoll:** csak új műveletek. A meglévő kérések és válaszok mezői nem változnak. Minden rész egy új képességet
  jelent be a `Ping` válaszában (`proto::SERVER_CAPS`): `totp-v1`, `policy-v1`, `admin-v1`, `groups-v1`. A kliens
  ezt nézi meg, mielőtt az új műveletet elküldené, ahogy most az `org-v1`-nél. Új válaszmezőt csak új művelet
  válaszában küldünk, mert a régi kliensek `Response`-a `deny_unknown_fields`.
* **Aláírt dokumentumok:** az új aláírt dokumentumok (házirend, csoportok) **külön fájlok, saját változatszámmal**,
  és nem a meglévő v1 pillanatkép bővítései. A `SnapshotBody` `deny_unknown_fields` és `v = 1`, ezért ha bővítenénk,
  a 2. fázisú kliensek fail-closed elutasítanák a teljes könyvtárat. Közös séma: `org_id`, szigorúan növekvő
  `version`, `issued_unix`, a rögzített gyökérkulcs-horgonnyal ellenőrzött hibrid aláírás, saját tartományelválasztó
  (`2BSecret-OrgPolicy-v1`, `2BSecret-OrgGroups-v1`).
* **Helyi állapot:** a kliens `org.json`-ja (`OrgState`, `deny_unknown_fields`, `version 1`) `version 2`-re lép,
  egyirányú migrációval. A pecsét marad (`ORG_SEAL_DOMAIN`).
* **Minden új parserhez:** egységteszt, módosítás-teszt, fuzz cél (`fuzz/fuzz_targets/`), és a felületen
  „minden állapotban kirajzolható” teszt.
* **Dokumentáció részenként:** `docs/BUSINESS-MODE.md`, `SECURITY.md` (fenyegetésmodell), `CLAUDE.md`, és a roadmap
  állapotjelölése.

---

## 3a. TOTP a szerver felé

> **Állapot: KÉSZ (2026-12-12).** Eltérések a tervtől: a kötelezőség jelzőfájl (`totp/required`), nem `config.json`-mező, így a futó szerver újraindítás nélkül látja; a szerver munkamenet-jegyei csak memóriában vannak (`sessions.json` nincs). Leírás: `docs/BUSINESS-MODE.md`, 3a.

**Cél:** egy ellopott eszköz (MAK-kulcs) önmagában ne elég a szerverhez. A TOTP a **szerver felé** azonosít, a
helyi privát kulcsot nem védi (azt a 3b védi).

**Adatmodell (szerver)**
* `totp/<staff_id>.json`, dolgozónként, mert a dolgozó minden eszköze egy hitelesítő-bejegyzést használ:
  `{ v, secret_enc_b64, confirmed, last_step, fails, locked_until, created_unix }`.
* A titkosító kulcs **a szerverkulcsból levezetett** (döntés: tulajdonos): HKDF-SHA256 a szerver TLS-kulcsából,
  saját tartománnyal, AES-256-GCM-SIV, a `staff_id`-hoz kötött AAD-vel. A fájl a kulcs azonosítóját (`kid`) is
  tárolja: ha a szerverkulcs megváltozik (például egy új tanúsítványnál), a program ezt felismeri, és érthető hibát
  ad („Reset 2FA szükséges”), nem csendes hibát. **Őszintén:** a TLS-kulcs és a TOTP-fájlok ugyanazon a lemezen
  vannak, ezért ez csak egy kiszivárgott adatmentés ellen véd (ha a kulcsfájl nincs benne), a feltört szerver ellen
  nem. Az E2E kulcsokat ez nem érinti.
* `sessions.json`: munkamenet-jegyek; csak a jegy SHA-256-ja, a postaláda és a lejárat van tárolva.
* `config.json`: `require_totp: bool` (alapból false). A 3c után ezt az aláírt házirend is megjeleníti, de a
  **kényszerítés mindig a szerveren** történik.

**Protokoll (új műveletek, képesség: `totp-v1`)**
| Kérés | Mikor | Válasz |
|---|---|---|
| `TotpStatus {}` | MAK-belépés után | `totp_required`, `totp_enrolled`, `step_up` (érvényes-e a munkamenet) |
| `TotpEnrollBegin {}` | belépés után; csak ha még nincs megerősített titok, vagy az admin törölte | `totp_secret_b32`, `totp_uri` (`otpauth://totp/2BSecret:<név>?…`) |
| `TotpEnrollFinish { code }` | az első kód megerősítése | `session_ticket_b64`, `session_expires_unix` |
| `TotpVerify { code }` | belépés után, ha nincs érvényes jegy | ugyanaz, mint fent |
| `AuthTicket { ticket_b64 }` | a MAK-belépés után, a jegy újrahasznosítására | `step_up = true`, ha a jegy érvényes |

* **Paraméterek:** SHA-1, 30 mp, 6 számjegy (ezt minden hitelesítő-alkalmazás tudja), ±1 lépés tűrés. A belső
  függvény általános (SHA-1/SHA-256, 6–8 számjegy), hogy az RFC-tesztvektorokkal ellenőrizhető legyen.
* **Állandó idejű összehasonlítás** a kódoknál (`subtle`), és a tűrésablak mindhárom lépését mindig kiszámoljuk.
* **Visszajátszás ellen:** csak a `last_step`-nél nagyobb időlépés fogadható el, dolgozónként. Így egy kód a
  tűrésablakon belül sem használható kétszer, másik eszközről sem.
* **Zárolás:** dolgozónként 5 hibás próba után 15 perc. Zárolt állapotban a szerver **nem ellenőrzi** a kódot, és
  ugyanazt a választ adja jó és rossz kódra, így a zárolás alatt beküldött kódokból nem derül ki semmi a titokról. Ehhez jön a meglévő IP-nkénti lassítás. TOTP-t csak sikeres
  MAK-belépés után lehet próbálni, ezért MAK nélkül a zárolás nem váltható ki.
* **Kapu:** ha `require_totp` be van kapcsolva, és a dolgozónak nincs érvényes munkamenete, a szerver `E_UNAUTHORIZED`
  hibával utasítja el az adatműveleteket (lista, letöltés, saját és tagsági feltöltés, előkulcsok, tokenek, céges
  műveletek). A vendégek tokenes feltöltése nem változik.
* **Munkamenet-jegy:** véletlen 256 bit, a postaládához kötve, a lejárati idő a tulajdonos döntése (lent). A kliens
  csak memóriában tartja, ezért a program újraindítása után új kód kell.
* **Új eszköz:** ha a dolgozónak már van TOTP-je, az új eszköz a kódbeváltás után az első adatművelet előtt kódot kér.
* **Admin:** a felületen „Reset 2FA”, a CLI-ben `staff totp-reset NÉV`: törli a titkot és a munkameneteket.

**Kliens:** a Server fülön „Two-factor login” blokk. A beállításkor megjeleníti a base32 titkot és az `otpauth://`
hivatkozást (QR-kód nincs), és bekéri az első kódot. Ha a szerver kódot kér, egy kódbekérő jelenik meg; az
automatikus háttérszinkron ilyenkor nem kérdez, csak jelez.

**Tesztterv**
* Az RFC 6238 B. függelékének tesztvektorai (SHA-1, 8 számjegy, T = 59, 1111111109, 1111111111, 1234567890,
  2000000000, 20000000000), valamint 6 számjegyre csonkítás.
* Tűrésablak: −1, 0 és +1 lépés elfogadva, ±2 elutasítva. Ugyanaz a kód másodszor elutasítva, másik eszközről is.
* Zárolás az 5. hiba után, feloldás 15 perc után, a számláló nullázódik siker után.
* A kapu minden adatműveletre (táblázatos teszt), a vendégtoken kivétel. Lejárt és más postaládához tartozó jegy
  elutasítva.
* Végponttól-végpontig: beállítás → kód → küldés; új eszköz kódot kér; „Reset 2FA” után új beállítás kell.
* Régi szerver (nincs `totp-v1`): a kliens nem kér kódot. Fuzz: TOTP-fájl, jegyfájl.

**Kockázatok:** a feltört szerver kiadhatja a TOTP-titkokat (ez elfogadott, a TOTP csak a szerver felé véd).
Óraeltérés (±30 mp tűrés; a hibaüzenet utal az órára). Kizárás: elveszett telefon esetén admin-reset kell. A
`sessions.json` nőhet (lejáratkor takarítunk, a meglévő 5 perces takarítás része).

**Méret:** közepes, kb. 1200–1500 sor tesztekkel. Új közvetlen függőségek: `hmac`, `sha1`, `data-encoding`
(base32); mindhárom már szerepel a `Cargo.lock`-ban, átmenetileg.

---

## 3b. Helyi feloldás: PIN + OS-kulcstár mint bors

> **Állapot: KÉSZ (2026-12-12).** A jóváhagyáskori pontosítások szerint: vállalati módban alapértelmezett, személyesben opcionális; csak számjegyes PIN (6–12); a számláló MAC-kel védett fájl + kulcstár-tükör, a nagyobbik számít; **10** hibás PIN után a PIN-burok és a bors törlődik, a mesterjelszó tovább visz (újra-beléptetés nem kell, mert a mesterjelszós burkolás mindig megvan). A fájlok neve `pin_unlock.json` és `pin_state.json`. Leírás: `docs/BUSINESS-MODE.md`, 3b.

**Cél:** a napi feloldás egy rövid PIN-nel menjen, a mesterjelszó helyett, és a privát kulcs védelme ettől ne
essen le az „OS-kulcstár egyedül” szintre.

**Adatmodell (kliens)**
* `unlock.json`: `{ v, argon2 paraméterek, salt_b64, wrapped_b64, created_unix }`. A `wrapped` az a feloldott
  identitás-titok, amit most a mesterjelszó nyit, egy második burokban:
  `K_pin = HKDF-SHA256(Argon2id(PIN, salt) ‖ bors, info = "2BSecret PIN unlock v1")`, AES-256-GCM-SIV-vel.
* **Bors:** 32 véletlen bájt az OS-kulcstárban, külön bejegyzésben (`twobsecret-pin-pepper`). Windowson DPAPI.
* `unlock_state.json`: a hibás próbák száma, pecsételve, mint a névjegylista.
* A mesterjelszó **megmarad**. Kell a PIN beállításához, és ez a tartalék út. A PIN csak egy második kulcs ugyanahhoz
  a titokhoz.

**Működés**
* PIN: legalább 6 számjegy, vagy tetszőleges, legalább 6 karakteres szöveg. Az ismétlődő és sorozatos PIN-t
  (`111111`, `123456`) elutasítjuk.
* **Hibás-próba számláló a lemezen** (pecsételt `unlock_state.json`), így újraindítással nem nullázható. N hibás PIN
  után (alap 5) az `unlock.json` törlődik, és **az eszköz zárol: újra kell beléptetni.** A mesterjelszó tartalék
  marad az elfelejtett PIN esetére, de a zárolást nem oldja fel. (A pontos zárolási állapotot a 3b indításakor
  rögzítjük.) A számláló csak a programon belüli próbálkozás ellen véd; a fájlokat másoló támadó ellen a bors véd.
* Az automatikus zárolás (most fix 5 perc) után PIN-nel lehet feloldani. A 3c-ben ezt az `autolock_minutes` állítja.
* Protokollt nem érint.

**Őszinte biztonsági modell.** A `SECURITY.md`-nek a 3b-vel együtt ki kell mondania: **bors nélkül a PIN-nek nincs
értelme.** Hat számjegy offline (Argon2id-del is) gyorsan végigpróbálható, ezért a PIN-burok csak a kulcstárból
származó borssal együtt ad védelmet. Ha a bors nem érhető el, a PIN nem használható.
* **Ellopott, kikapcsolt gép:** a borshoz a támadónak az OS-kulcstár kell, vagyis a bejelentkezési jelszó. Ezt
  nem tudja megkerülni.
* **Kártevő a felhasználó munkamenetében:** megszerzi a borsot, és offline próbálgathatja a PIN-t. Hat számjegy
  10⁶ Argon2id-próbát jelent (256 MiB, kb. 0,5 mp/próba), ez egy magon napokig tart, sok magon gyorsabb. Ilyenkor
  a próbálkozás-korlát nem véd, mert a támadó a fájlokat másolja. **A PIN tehát gyengébb, mint egy erős
  mesterjelszó, de erősebb, mint az „OS-kulcstár egyedül”**, mert azt a kártevő azonnal kiolvassa.
* A PIN-burok egy **második út** ugyanahhoz a titokhoz. A védelem a kettő közül a gyengébb, ezért a PIN
  kikapcsolható, és a 3c házirendje meg is tilthatja (`unlock_min`).

**Tesztterv:** kör (beállítás → zárolás → PIN-feloldás), rossz PIN, 5 hiba után a burok törlődik és a mesterjelszó
működik, hiányzó vagy más bors esetén a feloldás hibát ad (fail closed), módosított `unlock.json` és
`unlock_state.json` elutasítva, gyenge PIN elutasítva. Valódi kulcstárral, a meglévő `KEYSTORE_LOCK` mintával.
Felület: a PIN-beállítás és a feloldás minden állapotban kirajzolható.

**Kockázatok:** a második kulcsút miatt nagyobb a támadási felület (a fenti modell). Kulcstár-hiba esetén a PIN
nem használható, ilyenkor a mesterjelszó kell, és erről érthető üzenet szól. A Windows (DPAPI) ága kézi próbát
igényel.

**Méret:** közepes, kb. 600–800 sor.

---

## 3c. Aláírt házirend (`OrgPolicy v1`)

**Állapot: KÉSZ 2026-12-13** (nem commitolva a jelentéskor). Eltérések a tervtől: a könyvtár minden újraaláírása a házirendet
is újraaláírja (a visszatartás elleni elavulás-jelzéshez); a `policy.version` fájl a változatszám visszaesését akadályozza;
a `keystore_only` a kliensben egyelőre úgy viselkedik, mint a `pin`. Részletek: `docs/BUSINESS-MODE.md` 3c.

**Adatmodell:** egy külön aláírt dokumentum, a szerveren `policy.json`:
`{ format, v, org_id, version, issued_unix, settings: { min_client_version, unknown_sender: Refuse|Warn,
fs_policy: Required|Preferred, unlock_min: Pin|KeystoreOnly|MasterPassword, autolock_minutes,
totp_every_hours, max_file_mb, retention_days, allow_guests, max_directory_age_days,
secure_delete_original } }`. Minden mező kötelező, és van tartományellenőrzés (például `max_directory_age_days`
1–30, `totp_every_hours` 1–72).

**Protokoll (képesség: `policy-v1`):** `PolicyGet { since }` → a test a házirend, ha újabb, különben üres. A
kiadás most helyi admin művelet (`org policy set …` és az admin felület, cégkulcs-jelszóval); távolról majd
`AdminPolicyPublish` (3d).

**Kényszerítés**
* **Szerver** (ami tőle függ): `allow_guests` (tokenes feltöltés), `max_file_mb`, `retention_days`,
  `totp_every_hours` (a jegy lejárata). A szerver a házirendet nem írja alá, csak beolvassa, és csak a saját
  gyökérkulcsával ellenőrzött házirendet fogadja el.
* **Kliens:** `unknown_sender`, `fs_policy`, `unlock_min`, `autolock_minutes`, `secure_delete_original` alapértéke,
  `max_directory_age_days` (ez váltja a fix 7 napot), `min_client_version` (régebbi kliens: figyelmeztet, és csak
  a fogadást engedi).
* **A felület megmutatja** az érvényes házirendet. A dokumentáció kimondja: *a házirend becsületes klienseket köt,
  nem DLP.*

**Kliens állapot:** az `org.json` `version 2`, új mezők `policy_version` és `policy`, a meglévő horgonnyal
ellenőrizve. Ha nincs házirend, a mostani alapértékek érvényesek.

**Tesztterv:** kör, módosított mező, idegen kulccsal aláírt, régebbi változat (visszajátszás), tartományon kívüli
érték, ismeretlen mező: mind elutasítva. A szerver a hamis házirendet nem tölti be. A `min_client_version`
viselkedése. Végponttól-végpontig: `allow_guests = false` után a vendégtoken elutasítva, `max_directory_age_days = 2`
után a kliens 2 napnál figyelmeztet. Fuzz: a házirend parsere.

**Kockázatok:** a szerver visszatarthatja az újabb házirendet; ez ellen ugyanaz az elavulás-jelzés véd, mint a
könyvtárnál. Egy hibás házirend a teljes céget érinti (például a `Required` FS régi kliensekkel), ezért az admin
felület aláírás előtt összefoglalja a változást.

**Méret:** közepes, kb. 900–1100 sor.

---

## 3d. Távoli adminisztráció (`Admin*` műveletek)

**Jogosultsági mátrix (JÓVÁHAGYVA 2026-12-13):** `docs/PHASE3D-PERMISSIONS.md`. Ahol az alábbi vázlattól eltér
(cégkulcs csak az admin gépén, kétszintű TOTP, napló helyett számláló, sebességkorlát, három rész), az az irányadó.

**Alapelv:** a **cégkulcs soha nem megy a szerverre**. A panel távoli módban is helyben oldja fel, helyben ír alá,
és csak a kész aláírt dokumentumot küldi fel. A szerver ellenőrzi az aláírást a saját nyilvános cégkulcsával, és
megnézi, hogy a változatszám nagyobb-e.

**Ki az admin:** akinek az érvényes `OrgCert`-je `role = admin` (a mező már létezik), aktív dolgozó, és van
érvényes TOTP-munkamenete (a 3a után a TOTP itt kötelező). Az első admint helyben kell kijelölni
(`staff role NÉV admin`, ez a `staff.json` új mezője), és a következő aláírásnál `admin` szerepkörű tanúsítványt kap.

**Protokoll (képesség: `admin-v1`), minden kérés MAK-belépés és TOTP után:**
`AdminStaffList`, `AdminStaffAdd { name, hours }` → kód, `AdminStaffCode { staff_id, hours }`,
`AdminStaffSetDisabled { staff_id, disabled }`, `AdminStaffRemove { staff_id }`, `AdminStaffSetRole { staff_id, role }`,
`AdminDevices {}` (a beküldött igénylések ujjlenyomattal), `AdminApprove { mailbox_id, fingerprint }` (ez csak a
jóváhagyást rögzíti), `AdminPublishDirectory {}` (test: az aláírt pillanatkép), `AdminPublishPolicy {}` (test: az
aláírt házirend), `Admin2faReset { staff_id }`.

**Átalakítás:** a `server_org::plan()` most a fájlokból dolgozik. Ezt egy tiszta függvénnyé alakítjuk
(állapot → terv), hogy a helyi és a távoli panel ugyanazt használja. A távoli panel az `AdminStaffList` és az
`AdminDevices` válaszából tervez, helyben aláír, majd feltölt.

**Panel:** `twobsecret-admin --server CÍM --device-dir D`. Az admin saját eszközének identitásával lép be, a TOTP-t
bekéri, és a helyi mód (`--dir`) változatlan marad. (Megvalósítva 3d-3: `--server` cím nélkül; a cím és a rögzített
szerverkulcs az eszköz profiljából jön, lásd `docs/BUSINESS-MODE.md`.)

**Tesztterv:** jogosulatlan hívások táblázatosan (nem admin, letiltott admin, TOTP nélkül, lejárt munkamenet,
`member` szerepkör, régi tanúsítvány) → `E_UNAUTHORIZED`. Hamis vagy régebbi aláírt pillanatkép, illetve házirend
feltöltése elutasítva, a fájl nem változik. A versenyhelyzet (helyi és távoli admin egyszerre) az `admin.lock`-kal
kezelt. Külön kvóta az `Admin*` műveletekre. Végponttól-végpontig: távoli felvétel → kód → jóváhagyás → a kolléga
látja.

**Kockázatok:** egy ellopott admin eszköz TOTP-vel letilthat dolgozókat és kódokat adhat ki. Hamis kollégát
viszont nem tud igazolni, mert ahhoz a cégkulcs jelszava kell. Ez kerül a fenyegetésmodellbe. Az eddig csak
helyben elérhető műveletek most a hálózaton is elérhetők, ezért mindegyik a közös jogosultság-ellenőrzésen megy át
(egy helyen, nem műveletenként). A napló a 4. fázisban jön; addig csak minimális, metaadat-mentes számláló van.

**Méret:** nagy, kb. 2000–2500 sor (a protokoll, a panel távoli módja és a `plan()` átalakítása).

---

## 3e. Csoportok és a v8 fájlformátum (256 címzett)

**Csoportok:** külön aláírt dokumentum, a szerveren `groups.json`: `{ format, v, org_id, version, issued_unix,
groups: [{ id, name, members: [staff_id] }] }`. Legfeljebb 128 csoport, a nevekre ugyanaz a szabály, mint a
dolgozónevekre. Protokoll: `GroupsGet { since }` (képesség: `groups-v1`). Kiadás helyben, a 3d után
`AdminPublishGroups`.

**Küldés csoportnak:** a küldés pillanatában érvényes tagok minden érvényes eszköze, plusz a küldő saját többi
eszköze. Ha ez több, mint 256 címzett, a program nem küld, és megmondja, hány címzett lett volna.

**v8 formátum:** a v6 és a v7 közös utódja.
* A fejlécben címzettenként típusbájt: statikus hibrid kulcs (mint a v6), vagy egyszer használatos előkulcs (mint a
  v7). Így egy fájl vegyesen is címezhető, ha egyes tagoknak nincs előkulcsa (`fs_policy = Preferred`).
* `MAX_RECIPIENTS_V8 = 256`. A metaadat-korlát 64 KiB helyett 1 MiB, mert egy címzett-slot kb. 1,2 KiB (ML-KEM
  rejtjelszöveg és burok).
* Ugyanaz az aláírási és tartományelválasztási séma, mint a v6/v7-nél, új tartománnyal (`2BSecret-v8`).
* **A v8-at csak 64-nél több címzettnél használjuk.** Alatta marad a v6/v7, így a 0.8.x kliensek a fájlok többségét
  továbbra is olvassák. A v5/v6/v7 olvasása és írása változatlan, a `tests/cross_platform.rs` és a
  `tests/tests_windows_gui.rs` API-ja érintetlen.
* `inspect` és a CLI: a v8 fejléc kiírása; a régi kliens érthető hibát ad („újabb fájlformátum, frissíts”).

**Tesztterv:** v8 kör 1, 65, 256 és 257 (elutasítva) címzettel, vegyes slottípusokkal. Az összes meglévő
módosítás-teszt (fejléc, darabok, aláírás, csonkolás, toldás, átrendezés, slotcsere) v8-ra is. Proptest a fejléc
parserére, új fuzz cél (`v8_header`). Csoport: tagságváltozás küldés közben (a küldés pillanatának állapota
számít), letiltott tag kimarad, hamis és régebbi `groups.json` elutasítva. Teljesítmény: 256 címzett fejlécének
előállítása és ellenőrzése mért időben (az ML-KEM miatt).

**Kockázatok:** **ez a legkockázatosabb rész**, mert új kriptográfiai formátum. Ezért külön átnézés kell, és a
külső audit hatókörébe is bekerül. A 0.8.x kliensek a 64-nél több címzettű fájlt nem olvassák, ezért a
`min_client_version` házirenddel együtt kell kiadni. Nagy fejléc mellett a darabolás és a hosszkorlátok gondos
ellenőrzést igényelnek.

**Méret:** nagy, kb. 2000–2500 sor (a formátum kb. fele).

---

## 3f. CSV-import

**Felület és parancssor:** az admin panelen *Import CSV…*, a CLI-ben `staff import FÁJL.csv [--hours 72] --out kodok.csv`.

**Bemenet:** UTF-8 (BOM megengedett), elválasztó `,` vagy `;`, első sor fejléc. Kötelező a `name` oszlop, opcionális
a `group` (csak a 3e után) és a `role`. Saját, RFC 4180 szerinti egyszerű parser (idézőjelek, beágyazott
elválasztó), legfeljebb 1000 sor és 1 MiB, ezért új függőség nem kell.

**Működés**
1. **Előnézet:** minden sor ellenőrzése (a nevekre ugyanaz a szabály, mint a `staff add`-nál), ismétlődés a fájlon
   belül és a meglévő dolgozókkal, hibás sorok listája.
2. Ha van hiba, **semmi nem jön létre** (minden vagy semmi), egyetlen `admin.lock` alatt.
3. **Kimenet:** a kódokat tartalmazó fájl 0600 jogosultsággal, rövid lejárattal (alap 72 óra), és látható
   figyelmeztetéssel, hogy titkos. Meglévő fájlt nem ír felül.
4. **Képletbefecskendezés ellen:** a kimenetben a `=`, `+`, `-` és `@` kezdetű mezők elé `'` kerül, mert a fájlt
   valaki Excelben nyitja meg.

A `.gitignore`-ba bekerül a `*.csv`.

**Tesztterv:** érvényes import, BOM, `;` elválasztó, idézett mező, ismétlődés, túl hosszú név, vezérlőkarakter, 1001
sor, nem UTF-8 bemenet → elutasítva, és ilyenkor nem jön létre semmi. Kimenet: a jogosultság 0600, képletes nevek
escape-elve, meglévő fájl nincs felülírva. Fuzz: a CSV-parser.

**Kockázatok:** a kódokat tartalmazó fájl kiszivárgása. Ez ellen a rövid lejárat és az egyszeri használat véd, és
a kód csak a szerverhez ad hozzáférést, a cégkönyvtárba nem, mert ahhoz az admin jóváhagyása kell.

**Méret:** kicsi, kb. 400–500 sor.

---

## Sorrend és függőségek

3a → 3b → 3c → 3d → 3e → 3f, mindegyik külön kiadható. A 3c előtt a 3a és a 3b beállításai helyiek (szerver
`config.json`, kliens beállítás). A 3c után az aláírt házirendből jönnek, visszafelé kompatibilisen. A 3d a 3a-ra
épül, mert az admin műveletekhez TOTP kell. A 3e-nek a csoportok miatt a 3c `min_client_version`-je kell.

| Rész | Méret | Új képesség | Új aláírt dokumentum | Fájlformátum |
|---|---|---|---|---|
| 3a TOTP | közepes | `totp-v1` | – | – |
| 3b PIN | közepes | – | – | – |
| 3c Házirend | közepes | `policy-v1` | `OrgPolicy v1` | – |
| 3d Távoli admin | nagy | `admin-v1` | – | – |
| 3e Csoportok + v8 | nagy | `groups-v1` | `OrgGroups v1` | **v8** |
| 3f CSV | kicsi | – | – | – |

## Nyitott döntések (a tulajdonos dönt)

### 1. Alapértelmezett helyi feloldás: PIN + bors, vagy csak OS-kulcstár?
**Javaslat: PIN + bors az alapértelmezett**, legalább 6 számjeggyel, és a mesterjelszó mint tartalék.
**Indoklás:** a „csak OS-kulcstár” mellett a felhasználó munkamenetében futó kártevő azonnal hozzáfér a kulcshoz.
PIN mellett offline próbálgatnia kell (10⁶ Argon2id-próba), és ellopott, kikapcsolt gépnél a bors nélkül el sem
kezdheti. A PIN a kényelemben alig rosszabb. A „csak OS-kulcstár” maradjon választható, de csak ha a házirend
(`unlock_min = KeystoreOnly`) kifejezetten engedi.

### 2. A TOTP-hez kötött munkamenet ideje
**Javaslat: 12 óra, abszolút (nem csúszó), csak memóriában**, és a házirendben 1–72 óra között állítható.
**Indoklás:** 12 óra lefed egy munkanapot, így naponta egyszer kell kódot beírni. A háttérszinkron 15 percenként fut,
ezért ennél jóval rövidebb idő állandó kódbekérést jelentene. Csúszó lejárat mellett egy folyamatosan futó program
soha nem kérne kódot, ezért abszolút. Csak memóriában tartjuk, így az újraindítás és az ellopott, kikapcsolt gép is
új kódot kér. A helyi zárolást (3b) ez nem váltja ki: a jegy a szerver felé szól, a kulcsot a PIN védi.
