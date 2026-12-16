# Vállalati mód: 2., 3., 4. és 5. fázis (megvalósítási terv Claude Code-nak)

Állapot: az **1. fázis kész** (0.8.5): dolgozók felvétele névvel, egyszer használatos kód, letiltás/törlés,
`twobsecret-admin` (helyi), `server staff ...` parancsok, `admin.lock`. Lásd `docs/BUSINESS-MODE.md`.
A **2. fázis kész** (2026-12-12, a 0.8.5 utáni fejlesztés); az egyes pontok állapotát lásd lent, a 2. fázis elején.

Cél: egy cég bármelyik dolgozója, **fájlimportálás és ujjlenyomat-egyeztetés nélkül**, névvel kereshet
kollégát, és neki titkosíthat; a szerver továbbra sem lát tartalmat. A személyes mód változatlan marad.

## 0. Közös szabályok (minden fázisra érvényes)

1. **Visszafelé kompatibilitás.** A v5/v6/v7 fájlok továbbra is visszafejthetők. A `tests/cross_platform.rs` és
   `tests/tests_windows_gui.rs` nyilvános API-ja nem törhet. A jelszóerősség csak a GUI-ban és a CLI `init`-ben kényszerített.
2. **Protokoll: csak új műveletek, meglévő kérések mezői nem változnak.** A `proto` tesztek (`requests_reject_unknown_ops_and_fields`)
   elutasítják az ismeretlen művelet- és mezőneveket, ezért egy meglévő kérés bővítése eltörné a régi szervert/klienst.
   Új képességekhez új `op` kell, és a `Ping` válasza (additív mezőként) jelezze a szerver képességeit (`caps`).
   Az ALPN (`2bsp/1`) marad, a kliens a hiányzó képességet szépen kezelje ("a szerver nem támogatja").
3. **Mindent aláírt, tartományelválasztott üzenet védjen** (`2BSecret-<Név>-v1` előtaggal), hibrid aláírással
   (Ed25519 **és** ML-DSA-65, mindkettő kell). Fail-closed: ha valami nem ellenőrizhető, a művelet leáll.
4. **Tesztek:** minden új parser/protokollüzenethez egységteszt + tamper-teszt + `fuzz/` cél (`cargo-fuzz`), az UI-hoz
   "minden állapotban kirajzolható" teszt. `cargo test --release --locked`, `cargo deny`, `cargo audit` zöld maradjon.
5. **Adatmigráció:** a meglévő adatkönyvtárak (fázis 1) frissítés után tovább működjenek. Új fájlok `serde(default)`-tal olvasandók.
6. **Dokumentáció fázisonként:** `docs/BUSINESS-MODE.md` frissítése, `SECURITY.md` fenyegetésmodell-szakasz, `CHANGELOG` a README-ben.
7. **Titkok:** kulcsfájlokat soha ne olvass/logolj; az aláíró (kiadási) kulcsok kezelése a `CLAUDE.md` szerint.
8. **Kisebb lépések, külön commit** (a push a tulajdonosé). Minden lépés végén a tesztek lefutnak.

Ajánlott munkamód: fázisonként egy tervezési kör (`/plan` vagy "írd le a terved, ne kódolj"), jóváhagyás, majd lépésenként megvalósítás.

---

## 2. fázis: cégkönyvtár és céges aláírású azonosítók (a nagy ugrás)

> **Állapot (2026-12-12): KÉSZ.** A pontok mellett jelölve, mi készült el és miben tér el a megvalósítás a tervtől.
> A tényleges működés leírása: `docs/BUSINESS-MODE.md`. A forrás a kód: `src/org.rs`, `src/server_org.rs`, és a
> `src/mailbox.rs` cégkönyvtár része. Ami szándékosan későbbre maradt: a gyorsmód (2.3/4: nincs), és a gyökérváltás eszköze (4. fázis; a formátum kész).

### Cél
A dolgozók nyilvános kulcsait a **cég** hitelesíti, nem az egyes felhasználók egymásnak. Egy kolléga megkeresése névvel
történik, a kulcs hitelességét a cég aláírása adja. A szerver nem hamisíthat kulcsot.

### 2.1 Szervezeti gyökérkulcs (Org Root Key)
**[KÉSZ]** `org init`. Eltérés: a jelszóval titkosított kulcs a szerver adatkönyvtárában van (`org.key.json`), de a futó szerver nem oldja fel. A több gyökérkulcs a formátumban kész: legfeljebb 4 (`MAX_ROOTS`), keresztaláírással, a kliens horgonya ujjlenyomat-lista. A gyökérváltás eszköze a 4. fázisban jön.
- Hibrid aláíró kulcspár (Ed25519 + ML-DSA-65), `twobsecret-server org-init` hozza létre.
- A **privát rész sosem kerül a szerverfolyamatba.** Jelszóval védett fájl (Argon2id + AES-256-GCM-SIV), az admin gépén;
  a szerver csak a nyilvános részt ismeri. Az admin felület kéri a jelszót, és csak a művelet idejére tartja memóriában (`zeroize`).
- Biztonsági mentés: ugyanaz a séma, mint a `docs/KEY-MANAGEMENT.md`; az `org-init` kiírja az **org ujjlenyomatot**
  (`org_id` = SHA-256 a nyilvános kulcsokról, rövidítve megjelenítve).
- Később (4. fázis) gyökérváltás keresztaláírással; a formátum eleve támogassa a **több gyökérkulcsot** (lista).

### 2.2 Tanúsítvány (`OrgCert v1`)
**[KÉSZ]** A mezők a terv szerintiek, 12 hónapos érvényességgel. Kanonikus JSON helyett az aláírás a pontos JSON-bájtokra vonatkozik. Az ujjlenyomat 256 bites, és most minden tanúsítvány `member` szerepkörű.
Kanonikus, determinisztikus szerializáció (a repo meglévő JSON-szabályait kövesd, rendezett mezők), tartalma:
`v, org_id, staff_id, display_name, device_id, serial, not_before, not_after, role (member|admin)` és az eszköz **teljes nyilvános
kulcscsomagja** (X25519, ML-KEM-768, Ed25519, ML-DSA-65 nyilvános részek, valamint a 128 bites ujjlenyomat).
Aláírás: a gyökérkulcs hibrid aláírása a `2BSecret-OrgCert-v1` tartományelválasztóval. Érvényesség alapból 12 hónap.
Ellenőrzés: aláírás, `org_id`, idő (a kliens órájához tűréssel), nincs a visszavonási listában, az ujjlenyomat egyezik a kulcsokkal.

### 2.3 Beléptetés jóváhagyással
**[KÉSZ, gyorsmód nélkül]** `v2` kód `org_fp`-vel, `SubmitIdentity` (aláírt `IdentityClaim`), ujjlenyomatos jóváhagyás. A saját tanúsítvány a pecsételt `org.json`-ban van. A 4. pont (delegált kiadókulcs) szándékosan nincs.
1. A dolgozó a kóddal csatlakozik (fázis 1). Az új `ServerCode` mező (`org`: org_id + gyökér nyilvános kulcs hash) a kód
   **integritásával** kerül a klienshez, így az első kapcsolatnál a kliens rögzíti az org gyökerét ("pinning").
2. A kliens helyben létrehozza az identitást, majd az új `SubmitIdentity` művelettel elküldi a nyilvános csomagot
   (a MAK-kal hitelesített kapcsolaton). A szerver `pending` állapotban tárolja, a dolgozóhoz kötve.
3. **Admin jóváhagy:** az admin felület "Pending" listája mutatja a nevet, az eszközt és az ujjlenyomatot; az admin
   (feloldott gyökérkulccsal) aláírja az `OrgCert`-et, és a szerver közzéteszi. (Alapértelmezett, ajánlott mód.)
4. Opcionális "gyors mód": delegált **kiadó-kulcs** (Issuing Key) a szerveren, a gyökér által rövid lejáratra (pl. 90 nap)
   aláírva, csak érvényes beléptető kóddal érkezett identitásra jogosít. A tanúsítványlánc mélysége így 2; a kliens
   a delegációt is ellenőrzi. Ezt csak az alapmód kész és tesztelt állapota után építsd meg, külön kapcsolóval, és a dokumentáció
   mondja ki a kompromisszumot (a szerver feltörése ilyenkor a delegáció lejártáig hamis identitást tud kiadni).
5. A kliens a tanúsítványt a kapcsolódáskor lekéri és eltárolja (lemezen **pecsételve**, mint a `contacts.seal`).

### 2.4 Címtár-pillanatkép (Directory Snapshot)
**[KÉSZ]** `DirSnapshot{ since: u64 }` (0 = nincs még), `DirGet`, szigorúan növekvő változat. Elavulás: 7 nap után figyelmeztetés, és kollégának csak megerősítéssel küld. Elutasítás nincs. A `max_directory_age` állítása a 3. fázis házirendjével jön. A `DirGet` kliensfüggvénye (`fetch_staff_certs`) kész és tesztelt, a felület szándékosan nem használja (a teljes szinkron ugyanazt adja; lásd `docs/BUSINESS-MODE.md`).
- Új szerverműveletek: `DirSnapshot{ since: Option<u64> }`, `DirGet{ staff_id }`.
- A pillanatkép tartalma: `version` (szigorúan növekvő), `issued_at`, az érvényes `OrgCert`-ek, a **visszavonási lista**
  (serial + ok + időpont). A pillanatképet a gyökér hibrid aláírása hitelesíti. A házirend (3c) és a csoportlista (3e-2) végül
  nem a pillanatképbe került, hanem külön aláírt dokumentumba, saját változatszámmal; a könyvtárral együtt íródnak alá újra.
- Visszaállítás-védelem: a kliens a legmagasabb látott `version`-t eltárolja; kisebbet elutasít. Elavulás: ha a legutóbbi
  érvényes pillanatkép régebbi, mint a házirend `max_directory_age` (alap 7 nap), a kliens figyelmeztet, és csak kifejezett
  jóváhagyással titkosít régi adatra. A szerver visszatarthat, de nem hamisíthat.
- A szerver gyorsítótárból szolgál ki; az aláírást nem kell ismernie, csak tárolnia.

### 2.5 Kliens: vállalati mód
**[KÉSZ]** Névkeresés, egy személy minden eszköze és a saját többi eszköz is címzett. Vállalati módban az ismeretlen feladó: Refuse, a felületen és a CLI-ben is (a `--allow-unknown` ott hibát ad). Eltérés: a felület nem vált külön módra. A személyes funkciók megmaradnak, a kollégák [company] névjegyként jelennek meg.
- Üzemmód futásidőben: ha van pecsételt `org.json` (org profil), a felület vállalati módra vált; különben személyes.
- Nincs importálás és biztonsági szám: a címzett kiválasztása **névkereséssel** a címtárból. Egy személy minden érvényes
  eszközére titkosít (legfeljebb 5), plusz a küldő saját eszközeire. A v6/v7 címzettlistát a tanúsítványokból építsd.
- Fogadás: a feladó ismert, ha az aláírókulcsa egy érvényes tanúsítványhoz tartozik. Vállalati módban az "ismeretlen feladó" házirend
  alapja **Refuse**.
- Előre-titkosság (v7): marad; az előkulcsok eszközönként vannak. A küldő minden eszköz postaládájába tölt fel.

### 2.6 Feltöltési jog szervezeten belül
**[KÉSZ, más formában]** Új `OrgUploadBegin` helyett a meglévő feltöltés üres tokennel és tulajdonosi (MAK) hitelesítéssel. A szerver ellenőrzi, hogy mindkét fél aktív dolgozó, és a kvótát feladónként számolja. A vendégtoken marad. A vendégekre vonatkozó házirend a 3. fázisban jön.
Jelenleg a feltöltést meghívónkénti token engedi. Vállalati módban kell egy **hitelesített feltöltés**:
`OrgUploadBegin`, ahol a feladó a saját MAK-jával hitelesít, a szerver ellenőrzi, hogy mindketten ugyanabba az orgba tartoznak,
a feladó nem tiltott, és a feladónkénti kvóta nem telt be. Külső vendégeknek (nem tag) a meglévő token-alapú feltöltés marad,
ha a házirend engedi. A letiltott dolgozó postaládája továbbra is "nem létezik" (fázis 1 viselkedés).

### 2.7 Visszavonás és a fázis 1 letiltás összekötése
**[KÉSZ]** A letiltás azonnal hat. Az „aláírásra vár” lista az admin felületen látszik. Eszközönkénti visszavonás: `org revoke`, illetve *Revoke device…*.
- `staff disable/remove` azonnal letiltja a postaládát (szerveroldali jelző), és **visszavonási bejegyzést** vár a címtárba.
- Az aláíráshoz a gyökérkulcs kell: ha a parancsot kulcs nélkül futtatták, a bejegyzés "aláírásra vár" állapotú, és az admin
  felület a következő feloldáskor aláírja. Addig a kliensek a szerver letiltását látják (nem tölthetnek fel), de a tanúsítvány még érvényes.
- Eszköz elvesztése: az admin (vagy később a dolgozó) visszavonja az eszközt; a többi eszköz érintetlen.

### 2.8 Admin felület bővítése
**[KÉSZ]** Külön fül helyett egy *Organisation directory* szakasz a `twobsecret-admin`-ban. Az admin jelszó 5 perc tétlenség után törlődik a memóriából.
Új "Organisation" fül: gyökérkulcs létrehozása/feloldása, org ujjlenyomat (másolható), függőben lévő jóváhagyások, kiadott
tanúsítványok lejárattal és lejárati figyelmeztetés, visszavonási lista, "aláírásra váró" bejegyzések.

### 2.9 Migráció
**[KÉSZ, TOFU-val]** `adopt_server_org`: a cégkulcsot a szerver adja első használatkor (`pin_source = server`). A program tartós figyelmeztetést mutat, és az adminnak egyeztetnie kell az ujjlenyomatot. Ez gyengébb, mint a kódból rögzített kulcs (lásd `SECURITY.md`, fenyegetésmodell). Az átállás után az identitás beküldése automatikus.
Fázis 1-es dolgozók tanúsítvány nélkül "legacy" állapotúak. Frissítés után a kliens az első kapcsolódáskor automatikusan
beküldi az identitását (`SubmitIdentity`), és az admin jóváhagyja. Addig a régi (kézi) küldési mód működik.

### 2.10 Tesztek és elfogadási feltételek
**[KÉSZ]** Az egységtesztek a `src/org.rs`-ben vannak. Két végponttól-végpontig teszt valódi szerverrel és kulcstárral fut a `src/mailbox.rs`-ben. Fuzz cél: `fuzz/fuzz_targets/org_formats.rs` (tanúsítvány, pillanatkép, igénylés). `OrgUploadBegin` nincs, ezért arra nincs cél.
- Tanúsítvány: kör, módosítás, lejárt, még nem érvényes, rossz org, visszavont, félig érvényes (csak az egyik aláírás) → mindenhol elutasít.
- Pillanatkép: hamisítás, visszaállítás (kisebb `version`), elavult, hiányzó aláírás; a szerver nem tud kulcsot cserélni (teszt: a szerver a
  tárolt tanúsítványt kicseréli, a kliens elutasít).
- Végpontok közötti teszt valódi szerverrel: két tag, névkeresés, küldés, fogadás, többeszközös címzett, letiltott feladó feltöltése elutasítva,
  visszavont eszköz nem kap fájlt, vendég token továbbra is működik, ha engedett.
- `fuzz/` célok: `OrgCert`, pillanatkép, `SubmitIdentity`, `OrgUploadBegin` parserek.
- Elfogadás: két új telepítés az admin két kattintásával (kód + jóváhagyás) importálás nélkül tud fájlt küldeni egymásnak.

Méret: nagy (a protokoll, a kliens felülete és az admin felület is érintett). Javasolt sorrend: 2.1, 2.2, 2.4 (kriptó és adatmodell
tesztekkel), 2.3, 2.6, 2.5, 2.7, 2.8, 2.9, majd a dokumentáció.

---

## 3. fázis: belépés, házirendek, csoportok, távoli adminisztráció

### 3.1 Eszközkulcs védelme jelszó nélkül (őszinte modell)
**[KÉSZ: 3b PIN, 2026-12-12]** Eltérés: 10 hibás PIN után a PIN-burok törlődik és a mesterjelszó visz tovább (újra-beléptetés nem kell, mert a mesterjelszós burkolás megmarad). Késleltetés nincs, az Argon2id (kb. 0,5 mp) a lassítás. Az `unlock_min` a 3c-vel kész (a `master_password` tiltja a PIN-t); a „csak OS-kulcstár” mód még nincs. Lásd `docs/BUSINESS-MODE.md` 3b, `SECURITY.md`.
A TOTP a **szerver felé** azonosít, a privát kulcsot nem védi. Ezért a helyi feloldás külön döntés:
- **PIN (alapértelmezett):** rövid PIN, Argon2id (a meglévő paraméterekkel) + az OS kulcstár mint "bors"; próbálkozás-korlát és késleltetés,
  N hibás kísérlet után az eszköz zárolt, újra kell beléptetni.
- **Csak OS-kulcstár:** nincs külön feloldás; kényelmes, de ugyanazon felhasználó alatt futó kártevő eléri. Csak ha a házirend engedi.
- **Hardveres (4. fázis):** FIDO2 `hmac-secret` vagy TPM.
A házirend (`unlock_min`) határozza meg a megengedett legalacsonyabb szintet. A beállítást a `SECURITY.md` nevezze meg és indokolja.

### 3.2 Második tényező: TOTP (RFC 6238)
**[KÉSZ: 3a, 2026-12-12]** Lásd `docs/PHASE3-PLAN.md` 3a és `docs/BUSINESS-MODE.md`. A titok a szerver TLS-kulcsából levezetett kulccsal titkosított; a munkamenet 12 óra, csak memóriában. A `totp_every_hours` a 3c házirendjéből jön (alapból 12 óra).
- A szerver dolgozónként titkot állít elő a beléptetéskor; a kliens megjeleníti (base32 szöveg és `otpauth://` hivatkozás; QR nincs a tervben),
  a dolgozó beírja az első kódot a megerősítéshez.
- SHA-1 (hitelesítő alkalmazások kompatibilitása miatt) vagy SHA-256 (ha az alkalmazás támogatja), 30 mp, 6 számjegy, ±1 lépés tűrés,
  **visszajátszás elleni védelem** (utolsó elfogadott időlépés dolgozónként), korlátozás: 5 hibás próba után 15 perc zárolás.
- A titok a szerveren a szerverkulcsból levezetett kulccsal titkosítva tárolódik (a szerver feltörése a TOTP-t gyengíti, az E2E kulcsokat nem).
- Mikor kell: új eszköz beléptetésekor mindig; ezután a házirend `totp_every_hours` szerint (alap 12 óra) a munkamenet-hitelesítéshez.
  A MAK-aláírású belépés után a szerver "step-up" állapotot tart; TOTP nélkül az adatműveletek elutasítottak.
- Visszaállítás: az admin felület "Reset 2FA" gombja új titkot ad (naplózva).

### 3.3 Házirend (`OrgPolicy v1`)
**[KÉSZ: 3c, 2026-12-13]** Eltérés: a házirend **nem a pillanatképben** utazik, hanem külön aláírt dokumentumként
(`policy.json`, `PolicyGet`, képesség `policy-v1`), mert a v1 pillanatkép bővítése a 2. fázisú klienseket kizárná. A könyvtár
újraaláírása a házirendet is újraaláírja (elavulás-jelzés a visszatartás ellen). Az `unlock_min = keystore_only` a formátumban
megvan, de a kliens a „csak OS-kulcstár” módot még nem kínálja. Lásd `docs/BUSINESS-MODE.md` 3c, `SECURITY.md`.
A gyökér által aláírt, a címtár-pillanatképben terjesztett beállítások: `min_client_version`, `unknown_sender` (Refuse|Warn),
`fs_policy` (Required|Preferred), `unlock_min`, `autolock_minutes`, `totp_every_hours`, `max_file_mb`, `retention_days`,
`allow_guests`, `max_directory_age_days`, `secure_delete_original`. A kliens a rá vonatkozókat betartja és megjeleníti;
a szerver kényszeríti, amit tud (kvóta, megőrzés, feltöltési jog). Dokumentáld: a házirend becsületes klienseket köt, nem DLP.

### 3.4 Csoportok
**[KÉSZ: 3e-2 2026-12-15, `phase3e` ág]** Aláírt csoportlista (`groups.json`, szigorúan növekvő változat, fail-closed),
tagság a cégkönyvtárral összevetve, csoportmódosítás Ú szinten (távolról új kód), v8 fájl 64 címzett fölött (legfeljebb
256), kötegelt előkulcs-lekérés. Részletek: `docs/BUSINESS-MODE.md` (3e-2), `docs/PHASE3E-V8-PLAN.md` 7.4.
- Névvel ellátott csoport (pl. "Pénzügy"), tagjai dolgozók. A tagságot a cégkulcs írja alá, **külön dokumentumban**
  (`groups.json`, saját, szigorúan növekvő változattal, mint a házirend), nem a könyvtár-pillanatképben. A szerver nem
  módosíthatja, csak visszatarthatja; a könyvtár minden újraaláírásával ez is újraaláíródik (elavulás-jelzés).
- Küldés csoportnak: a küldés előtt rögzített tagok minden érvényes tanúsítványú eszközére. 64 címzettig v6/v7, fölötte
  v8 (legfeljebb 256 címzett); a v5/v6/v7 érintetlen. 256 fölött a program nem küld, és a valódi számokat írja ki.
- Szerveroldali szétosztás (3e-3): **ELHALASZTVA 2026-12-15, nem kerül a 0.9.0-ba.** A kliensoldali többszöri feltöltés
  elég (a felület előre kiírja a teljes mennyiséget, 1 GiB fölött megerősítést kér). A terv:
  `docs/PHASE3E3-FANOUT-PLAN.md`; a B változat (egy feltöltés, kemény hivatkozás) később, mérések alapján.
- Később, nem blokkoló: párhuzamos kliensoldali feltöltés (pl. 4 kapcsolat egyszerre), szerverváltozás és új
  szerveroldali állapot nélkül.

### 3.5 Távoli adminisztráció (hitelesített `Admin*` műveletek)
**[KÉSZ: 3d-1 és 3d-2 2026-12-13, 3d-3 2026-12-14]** Mátrix: `docs/PHASE3D-PERMISSIONS.md`. Kész: közös kapu (`staff.json` ÉS tanúsítvány-szerep, TOTP-munkamenet, távoli mód), olvasó műveletek, `admin remote on|off`, `org key export|remove-from-server|passwd`, `--org-key`, erős admin jelszó, `staff role`. 3d-2: módosító műveletek (S: 5 percen belüli kód, Ú: új kód kérésenként), önvédelem és utolsó admin, sebességkorlát (letiltás + törlés 5/óra/admin, 10/nap összesen), idempotencia (`request_id`, 10 perc), aláírt könyvtár és házirend fogadása az admin gépéről (változat, frissesség, a szerver állapotával egyeztetve), új olvasó művelet `AdminPublishInputs`. Eltérés: napló helyett névtelen számláló a 4. fázisig. 3d-3: távoli panel (`twobsecret-admin --server`): a rögzített szerverkulcs és a cím az eszköz profiljából, S műveleteknél az 5 perces ablak kijelezve, Ú műveleteknél külön mező az új kódnak, aláírás csak a helyben feloldott cégkulccsal (legfeljebb 5 percig a memóriában), érthető hibaszövegek (a sebességkorlátnál a tömeges kilépés útja), végponttól végpontig teszt valódi szerverrel.
- A `twobsecret-admin --server cím` kapcsolódhat a szerverhez a saját admin tanúsítványával (`role=admin`) + TOTP; a helyi fájlmód marad.
- Új műveletek: `AdminStaffList/Add/Code/Disable/Enable/Remove`, `AdminPendingList`, `AdminApprove` (a kész aláírt tanúsítványt a panel küldi,
  a gyökérkulcs a panelnél marad), `AdminPolicySet` (aláírt), `Admin2faReset`.
- Szigorú jogosultság: minden művelet előtt a szerver ellenőrzi az admin szerepet; az Admin* műveletek külön kvótával és naplóval.
- Több admin lehetséges; a gyökérkulcs viszont egyetlen kézben vagy megosztva (lásd 4. fázis).

### 3.6 Dolgozói önkiszolgálás és tömeges felvétel
- A kliensben "My devices": saját eszközök listája, eszköz visszavonása (aláírva a többi eszközzel vagy admin jóváhagyással).
- Admin panel: **CSV-import** (név oszlop) tömeges felvételhez; a kódokat tartalmazó exportfájl titkos: 0600 jogosultság, figyelmeztetés,
  a kódok lejárata rövid. A CSV-t soha ne commitold (`.gitignore`).
  **[3f-1 KÉSZ 2026-12-15, `phase3e` ág: helyi import a CLI-ben]** `staff import FÁJL.csv [--yes --codes-out FÁJL] [--hours N]`,
  szigorú RFC 4180, csak `name` oszlop (szerep nem), 1 MiB / 1000 sor, alapból száraz futás, hibás fájlnál semmi nem
  íródik, 50 soros kötegek, legfeljebb 256 nyitott kód (f1 = (i)), 0600-s, felül nem író kódfájl, képlet elleni `'`.
  Lásd `docs/BUSINESS-MODE.md`.
  **[3f-2a KÉSZ 2026-12-15, `phase3e` ág: a távoli import protokollja és szerveroldala, felület nélkül]**
  `AdminStaffImport` + `staff-import-v1`, kockázati szint: egy új TOTP-kóddal nyitott futás (5 perces ablak, egy
  kód a futásra; a munkamenet S ablaka nem elég), 50 soros kötegek mindent vagy semmit, futásonként 256 kód és
  500 sor / 24 óra a szerveren (memóriában, `docs/SCALING.md`), `MAX_STAFF`, idempotens `request_id` (a kódokkal,
  10 perc, nullázva), kliens: 0600 kódfájl + kód nélküli napló, folytatás név szerint.
  **[3f-2b KÉSZ 2026-12-16, `phase3e` ág: import a helyi és a távoli panelen]** közös felület (`src/import_ui.rs`),
  szabály nélkül: előnézet a közös kódból (minden hiba sorszámmal, hibás fájlnál nincs gomb), 0600-s kódfájl,
  megerősítés, köteg-előrehaladás; távolról kódkérés az indításkor, a lejárt ablaknál és az elhasznált kódnál,
  rossz kód = 3d-3; „Resume” a 10 perces ablakban ugyanazzal a `request_id`-vel, utána név szerint, és a maradék
  felkínálása a (alapból kikapcsolt) kihagyás jelölőnégyzetével. A kód nem jelenik meg, nem marad a memóriában.

### 3.7 Vállalati kliens felület
Üdvözlő képernyő ("Név + egyszeri kód"), TOTP beállítás, PIN beállítás, címtár (keresés, csoportok), "Új fájl titkosítása" egyszerű folyamattal:
címzett kiválasztása névvel, nincs ujjlenyomat-párbeszéd. A személyes mód fülei vállalati módban elrejtve (de a CLI továbbra is elérhető a házirend szerint).

### 3.8 Tesztek és elfogadás
TOTP: RFC 6238 tesztvektorok, visszajátszás, zárolás, óraeltérés. Házirend: hamisítás, visszaállítás. Csoport: tagságváltozás küldés közben,
korláthatárok. Admin távoli műveletek: jogosulatlan hívás elutasítva. Elfogadás: egy új dolgozó kóddal, PIN-nel és TOTP-vel beléptethető,
csoportnak küldhet, és az admin mindezt távolról is kezelheti.

---

## 4. fázis: naplózás, helyreállítás, hardveres kulcsok, megfelelőségi csomag

### 4.1 Naplózás (csak metaadat, manipulációt jelző)
- Eseménynapló hash-lánccal (minden bejegyzés tartalmazza az előző hash-ét), időnként aláírva a szerverkulccsal; a lánc fejét
  a címtár-pillanatkép is közzéteheti, így a csonkítás észlelhető.
- Naplózott események: beléptetés, eszköz hozzáadás/visszavonás, letiltás, admin műveletek (ki, mit, mikor), házirendváltás,
  hibás hitelesítések, feltöltés/letöltés (feladó, címzett postaláda, méret, idő). **Fájlnév és tartalom nincs** (a fejléc lezárt).
- Megőrzés konfigurálható, `audit verify` parancs a lánc ellenőrzésére, export JSON/CSV az admin felületből.
- Átláthatóság: a dolgozók megtudják, mit naplóz a rendszer (kliens "About" oldal és `docs`). A jogi megfelelőséget (pl. GDPR, munkahelyi
  adatkezelés) jogász ellenőrizze; a projekt ezt nem állítja.

### 4.2 Opcionális vállalati helyreállítás
- A házirend `recovery: off | optional | required`. Bekapcsolva a kliens **minden fájlhoz hozzáad egy helyreállítási címzettet**
  (hibrid KEM kulcspár, nyilvános része a házirendben).
- A felületen és az `inspect` kimenetében **látható jelzés**: "A cég vissza tudja állítani". Ez a zero-trust modellt a céggel szemben lazítja;
  külsőkkel szemben nem. A dokumentáció mondja ki.
- A helyreállítási privát kulcsot **m-az-n küszöbös megosztással** (Shamir, pl. 3 az 5-ből) őrzik a kulcsőrzők; az `org recovery-init` hozza létre,
  a `twobsecret recover --share ...` offline gépen fejt vissza. Teszt: megosztás/újraegyesítés, hibás részek, kevés rész.
- Elveszett eszköz kezelése: új eszköz újra beléptetve a régi fájlokat csak más eszköz vagy a helyreállítás tudja megnyitni.

### 4.2b Külön TOTP-kulcs
A 3a a TOTP-titkokat a szerver TLS-kulcsából levezetett kulccsal titkosítja, ezért a TLS-kulcs cseréje minden dolgozónál *Reset 2FA*-t von maga után. Itt külön `twofa.key` jön (átkódolással a régi kulcsról, amíg az megvan).

### 4.3 Hardveres kulcsvédelem és erős hitelesítés
- Kutatási lépés: FIDO2/CTAP2 `hmac-secret` a helyi feloldáshoz (PIN kiváltása), Windows Hello / TPM 2.0 pecsételés. Függőségeket csak
  `cargo-deny`/`cargo-audit` átvilágítással (ellátási lánc). A WebAuthn böngésző-fogalmaira (origin) nincs szükség; natív CTAP2 elég,
  az RP-azonosító a szervezet doménje.
- Megvalósítás funkciókapcsolóval (`hardware-keys`), a PIN marad tartalék. Ha egy platformon a támogatás megbízhatatlan, a kutatás eredménye
  dokumentálandó, és ne kerüljön az alapkiadásba.

### 4.4 Adminisztráció és kulcskezelés érettsége
- **Gyökérkulcs-váltás** keresztaláírással (régi gyökér aláírja az újat); a kliensek egy átmeneti időszakban mindkettőt elfogadják.
- **Két személyes jóváhagyás** (dual control) érzékeny műveletekre (házirendváltás, gyökérváltás, helyreállítási kulcs változtatása).
- Szerverüzemeltetés: `systemd` egység megerősítéssel (dedikált felhasználó, `ProtectSystem=strict`, `NoNewPrivileges` stb.),
  `twobsecret-server` .deb csomag (külön a GUI-tól), mentési/visszaállítási útmutató az adatkönyvtárra, naplóforgatás.
- Opcionális: OIDC-bejelentkezés (Entra ID/Google) a beléptetés jóváhagyásához és címtár-szinkron (SCIM-szerű CSV). Csak ha az első
  ügyfélpilot kéri.

### 4.5 Megfelelőségi és audit-előkészítő csomag
`docs/THREAT-MODEL-BUSINESS.md` (STRIDE, adatfolyam-ábra, mit tárol a szerver, mit lát, mit nem), SBOM (CycloneDX) a CI-ben,
reprodukálható build-leírás, aláírt kiadások, incidenskezelési terv (a `KEY-MANAGEMENT.md` tapasztalataival), független külső audit
előkészítése (hatókör, kód-összefoglaló, tesztlefedettség). A régi glibc-re épülő kiadás (Debian 12 konténer vagy `cargo-zigbuild`) itt kötelező.

Teendő (felvéve 2026-12-13): a `.github/workflows/ci.yml` akcióit commit-hash-re kell pinelni, a taggel megjegyzésben, ahogy a
`testbuilds.yml` már teszi az `actions/*` hivatkozásokkal (`actions/checkout@<sha> # v4.4.0`). A hash-t mindig `gh api
repos/<owner>/<action>/git/ref/tags/<tag>` alapján kell ellenőrizni, annotált tagnél a mutatott commitig követve. Ugyanez kell a
`security.yml`, a `codeql.yml` és a `fuzz.yml` hivatkozásaira, és a harmadik féltől származó akciókra is (`dtolnay/rust-toolchain`,
`Swatinem/rust-cache`, `EmbarkStudios/cargo-deny-action`; ezek a `testbuilds.yml`-ben is még taggel szerepelnek). A frissítéshez
Dependabot `github-actions` ökoszisztéma, hogy a pinelt hash-ek ne avuljanak el.

### 4.6 Tesztek és elfogadás
Naplólánc: hamisítás, csonkítás, ellenőrzés. Helyreállítás: kör, küszöb, `inspect` jelzés. Gyökérváltás: régi/új kliens. Fuzz: új parserek.
Elfogadás: pilot 3–5 valódi felhasználóval két hétig, nyitott hibák nélkül; kulcsváltás és helyreállítás próbája lejátszva egy ellenőrzött
"tűzgyakorlatban".

---

## 5. fázis: skálázás (több szerverpéldány) — VÁZLAT, nem indult

Csak a tulajdonos külön jóváhagyására, a 4. fázis után. A mostani szerver egy példányra készül (egy adatkönyvtár,
egy metaadat-mutex, memóriabeli jegyek és számlálók). Az állapot teljes listája és a példányonkénti következmények:
`docs/SCALING.md` („Megosztott állapot”).

### 5.0 Szabály addig is (minden fázisra)
Új szerveroldali állapot csak a `docs/SCALING.md` táblázatába jegyezve kerülhet be, ugyanabban a commitban; ha több
példánynál nem osztható meg, ki kell mondani, és meg kell adni az irányt. Így a 3d–3f és a 4. fázis nem nehezíti meg utólag
a skálázást.

### 5.1 Metaadat-tár
A „közös, írt” állapot adatbázisba (vagy atomi átnevezést és megbízható zárat adó tárolóra). Az egyszer használatos dolgok
(előkulcs, beléptető kód, TOTP-időlépés) feltételes, „csak ha még megvan” frissítéssel, hogy két példány ne használja kétszer.
Migráció a meglévő adatkönyvtárból, visszaúttal.

### 5.2 Közös korlátok
IP-fék, admin-kvóta, TOTP-hibaszámláló egy helyen; különben a példányszámmal szorzódnak.

### 5.3 Munkamenetek
TOTP-jegyek közös tárban (csak hash), vagy ragadós munkamenet a terheléselosztón. A kapcsolathoz kötött állapot marad.

### 5.4 Fájltároló és TLS
Titkosított blobok objektumtárban is lehetnek. Minden példány ugyanazt a TLS-kulcsot használja (SPKI-pinelés, ebből a
TOTP-titkok kulcsa is); a rotáció a 4. fázis gyökér-/kulcsváltásával együtt.

### 5.5 Tesztek és elfogadás
Két példány közös tárral: egy kód csak egyszer váltható be, egy előkulcs csak egyszer adható ki, a kvóták és fékek nem
szorzódnak, letiltás minden példányon azonnal hat. A kliens protokollja (`2bsp/1`) nem változik.

---

## Javasolt kezdőüzenetek Claude Code-nak
1. "Olvasd el a CLAUDE.md-t és a docs/BUSINESS-ROADMAP.md 2. fázisát. Ne kódolj: írd le a megvalósítási tervet lépésekre bontva, a
   kockázatokkal és a nyitott kérdésekkel." (jóváhagyás után:) "Kezdd a 2.1, 2.2 és 2.4 lépéssel, tesztekkel együtt."
2. A fázis végén: "Futtasd a teljes tesztet, a cargo deny-t és a cargo audit-ot, és foglald össze, mi maradt nyitva."

## Nyitott döntések (a tulajdonos dönt)
- Gyors mód (delegált kiadó-kulcs) kell-e, vagy marad csak a kézi jóváhagyás.
- PIN vagy csak OS-kulcstár legyen az alapértelmezett helyi feloldás.
- Kell-e vállalati helyreállítás, és ha igen, `optional` vagy `required`.
- Naplózás hatóköre és megőrzése (jogi egyeztetéssel).
- Licenc és terméknév a vállalati részre (nyílt forrás + szolgáltatás, vagy zártabb vállalati kiadás).
