# Skálázás: a szerver állapota és a több példány feltételei

Állapot (2026-12-13): a `twobsecret-server` **egyetlen példányra** készül. Egy adatkönyvtár, egy folyamat; a
metaadat-módosítások egyetlen mutex alatt futnak (`ServerState::lock`), az adminisztrációs parancsok
(`staff`, `org`, panel) az `admin.lock` fájlzárral sorosítanak. Kis és közepes cégnek (néhány száz dolgozó)
ez elég. Több példány (terheléselosztó mögött, közös tárral) **nincs megvalósítva**; ez az 5. fázis
(`docs/BUSINESS-ROADMAP.md`), és csak a tulajdonos külön döntésére indul.

Ez a dokumentáció azért létezik, hogy a későbbi skálázás ne régészkedéssel kezdődjön: minden szerveroldali
állapot itt van, azzal együtt, hogy több példánynál mi lenne vele.

## Tervezési szabály

**Új szerveroldali állapot (fájl, jelölőfájl, memóriabeli tábla, gyorsítótár, számláló) csak úgy kerülhet
a kódba, hogy ugyanabban a commitban bekerül az alábbi „Megosztott állapot” táblázatba**, kitöltve mind a
négy oszlopot. Ha az állapot több példánynál nem osztható meg biztonságosan, a sorban ezt ki kell mondani
(„csak egy példány”), és a hozzá tartozó megoldási irányt is le kell írni.

## Megosztott állapot

Jelmagyarázat a „Több példánynál” oszlophoz:
* **közös, csak olvasott**: a futó szerver nem írja (vagy csak a helyi admin eszköz); közös tárról olvasható, ha a
  változást minden példány észreveszi (a gyorsítótárak fájlbélyeget néznek).
* **közös, írt**: a futó szerver írja; több példánynál atomi írás és zárolás kell közös tárolón, vagy adatbázis.
* **példányonkénti**: memóriában él, több példánynál ragadós munkamenet (sticky) vagy közös tár kell.

### Fájlok az adatkönyvtárban

| Állapot | Ki írja | Mire való | Több példánynál |
|---|---|---|---|
| `config.json` | `init`, admin | beállítások (cím, kvóták, megőrzés) | közös, csak olvasott; változás után újraindítás |
| `server.crt.pem`, `server.key.pem` | `init` | TLS 1.3 tanúsítvány és kulcs (SPKI-pinelés); ebből HKDF-fel a TOTP-titkok kulcsa | közös, csak olvasott; **minden példánynak ugyanaz kell** (a kliens a SPKI-t pineli, a TOTP-kulcs is ebből jön) |
| `mailboxes/<id>/mailbox.json` | szerver | postaláda: tulajdonos kulcsa, vendég-tokenek, kvóta | közös, írt |
| `mailboxes/<id>/files/<fid>/` (`meta.json` + adat) | szerver | feltöltött, titkosított üzenetek; megőrzés szerinti törlés | közös, írt; a feltöltés ideiglenes fájl + átnevezés, ennek a közös tárolón is atominak kell lennie |
| `mailboxes/<id>/prekeys/` | szerver | egyszer használatos előkulcsok (forward secrecy) | közös, írt; **a felhasználás nem futhat két példányon egyszerre** (ugyanaz az előkulcs kétszer = FS-gyengülés) |
| `mailboxes/<id>/identity.json` | szerver | az eszköz aláírt identitás-igénye (2. fázis) | közös, írt |
| `mailboxes/<id>/disabled` | admin (helyben) | letiltás jelölője | közös, írt; azonnal kell hatnia minden példányon |
| `enroll.json` | admin, szerver (kód beváltása) | egyszer használatos beléptető kódok | közös, írt; **a beváltás nem futhat két példányon egyszerre** (egy kód = egy eszköz) |
| `staff.json` | admin | dolgozók, szerep (`member`/`admin`), eszközök, jóváhagyások | közös, írt (`admin.lock` alatt) |
| `admin.lock` | admin eszközök | fájlzár a `staff.json`/`enroll.json` írásához | csak akkor véd, ha a közös tároló támogatja a fájlzárat (NFS-en nem megbízható) |
| `totp/<staff>.json` | szerver | titkosított TOTP-titok, generáció, hibaszámláló, zárolás, utoljára elfogadott időlépés | közös, írt; a hibaszámláló és a „már használt kód” csak akkor helyes, ha minden példány ugyanazt a rekordot írja zárolva |
| `totp/required` | admin | kötelező 2FA jelölője | közös, csak olvasott |
| `org.key.json` | `org init`, `org key …` | jelszóval titkosított cégkulcs (a futó szerver nem oldja fel; távoli módban nincs a szerveren) | közös, csak olvasott |
| `org.pub.json` | `org init`, `org key …` | a cégkulcs publikus fele | közös, csak olvasott |
| `directory.json` | admin (aláírás) | aláírt címtár-pillanatkép, tanúsítványok, visszavonási lista | közös, csak olvasott (fájlbélyeg szerint újraolvasva) |
| `policy.json` | admin (aláírás) | aláírt cégházirend | közös, csak olvasott (`PolicyCache`, fájlbélyeg szerint) |
| `policy.version` | admin | a házirend legmagasabb látott változata (visszagörgetés ellen) | közös, írt (csak admin) |
| `groups.json` (3e-2) | admin (aláírás: CLI `org groups`, helyi panel, távolról `AdminPublishGroups`) | aláírt csoportlista (csoport → tagok `staff_id`-jai); a könyvtár minden újraaláírásával újraaláírva | közös, csak olvasott a futó szerver számára (a `GroupsGet` minden kérésnél a fájlból olvas, gyorsítótár nincs); a távoli közzététel `admin.lock` alatt írja, mint a `policy.json`-t |
| `groups.version` (3e-2) | admin, `AdminPublishGroups` | a csoportlista legmagasabb kiadott változata (visszagörgetés ellen) | közös, írt (csak admin úton, `admin.lock` alatt); több példánynál ugyanaz a zár-feltétel, mint a `staff.json`-nál |
| `remote-admin` | admin (`admin remote on|off`) | távoli admin mód jelölője | közös, csak olvasott |
| `admin-counters.json` | szerver | névtelen darabszám admin műveletenként (napló helyett, a 4. fázisig) | közös, írt; a számok több példánynál összeadódhatnak elveszett írással (nem biztonsági adat) |

### Memóriában (a `ServerState`-ben)

| Állapot | Mire való | Több példánynál |
|---|---|---|
| `lock` (mutex) | minden metaadat-módosítás sorosítása | **csak egy példány**; több példánynál közös zár vagy adatbázis-tranzakció kell |
| `throttle` (IP → hibák) | sikertelen hitelesítések fékezése | példányonkénti; több példánynál a fék gyengül (példányszám × korlát), közös számláló kell |
| `per_ip`, `active` | egyidejű kapcsolatok korlátja | példányonkénti; elfogadható (a terheléselosztó is korlátozhat) |
| `tickets` (TOTP-jegyek) | 12 órás TOTP-munkamenet újracsatlakozáshoz; 3d-2-től a jegy a kód frissességét is viszi (`fresh_until`, 5 perc, az S szintű admin műveletekhez) | példányonkénti; másik példányon a jegy ismeretlen → új kód kell (biztonságos irányba hibázik), sticky munkamenet vagy közös, titkosított tár kell a kényelemhez |
| `policy` (`PolicyCache`) | ellenőrzött házirend, fájlbélyeg szerint frissítve | példányonkénti gyorsítótár, közös fájlból; helyes |
| `admin.certs` (tanúsítvány-gyorsítótár) | ellenőrzött könyvtár-tanúsítványok a 3d kapuhoz | példányonkénti gyorsítótár, fájlbélyeggel; helyes |
| `admin.quota` (dolgozó → ablak, darab) | 120 admin kérés / 10 perc | példányonkénti; több példánynál a kvóta szorzódik, közös számláló kell |
| `admin.counters` (mutex) | a számlálófájl írásainak sorosítása | csak egy példányon sorosít |
| `admin.idem` (3d-2) | idempotencia: (admin, `request_id`) → a kérés lenyomata és a kész válasz, 10 percig, legfeljebb 1024 bejegyzés; a csatlakozási kódot tartalmazó választ is tartja (memóriában, lejáratig; 3f-2a: az importköteg válasza akár 50 kóddal). 3f-2a-tól a válasz-test `Zeroizing`, és a szerver percenként, forgalom nélkül is törli a lejártakat (`admin_purge`); újraindításkor elvész | **csak egy példány**: másik példányon egy újraküldött kérés újra lefutna (pl. második kód). Több példánynál közös tár kell (titkosítva, a kódok miatt), vagy ragadós munkamenet adminonként |
| `admin.destructive` (3d-2) | sebességkorlát: letiltás + törlés időpontjai adminonként (5 / óra) és összesen (10 / 24 óra); újraindításkor nullázódik | **csak egy példány**: több példánynál a korlát a példányszámmal szorzódik; közös számláló kell (5.2) |
| `admin.imports.runs` (3f-2a) | távoli importfutások: `run_id` → az admin `staff_id`-ja, az 5 perces ablak vége, a futás sorai és kiadott kódjai (futásonként legfeljebb 256 kód); egy óra tétlenség után, legfeljebb 256 futás; név és kód nincs benne; **újraindításkor nullázódik** (a futás új kóddal újraindul, a 256-os futáskorlát újrakezdődik, de a 256 nyitott kód korlátja az `enroll.json`-ból marad) | **csak egy példány**: másik példányon a futás ismeretlen → `totp_required`, új kód kell (biztonságos irányba hibázik); a futáskorlát példányonként számol. Kiút: ragadós munkamenet adminonként, vagy közös tár (5.2) |
| `admin.imports.day` (3f-2a) | a távoli import 24 órás korlátja (f2 = (i): 500 sor / 24 óra / szerver): (időpont, sorok száma) párok a sikeres kötegekről, név nélkül; **újraindításkor nullázódik** (egy újraindítással a korlát újrakezdődik; a `MAX_STAFF` = 500 és a 256 nyitott kód korlátja fájlból jön, az marad) | **csak egy példány**: több példánynál a korlát a példányszámmal szorzódik; közös számláló kell (5.2). A helyi `staff import` nem számít bele |
| `FetchPrekeys` (3e-2) | kötegelt előkulcs-kiadás egy kapcsolaton; **nem hoz új állapotot**: postaládánként ugyanazt a `prekeys/` mappát és tagsági kvótát (`mailbox.json`) használja, mint a `FetchPrekey`, a `lock` alatt | mint a `prekeys/` sor: a felhasználás nem futhat két példányon egyszerre |
| kapcsolatonkénti `Session` | bejelentkezés, TOTP-munkamenet (`step_up`, `step_up_staff`, 3d-2: `fresh_until`), kihívás, TLS-exporter | a kapcsolathoz kötött (egy TLS-kapcsolat egy példányon fut), helyes |

## Mi kellene több példányhoz (5. fázis, vázlat)

1. **Metaadat-tár:** a „közös, írt” sorok adatbázisba (pl. PostgreSQL) vagy egy olyan tárolóra, amely atomi
   átnevezést és megbízható zárat ad. Az egy-mutexes modellt tranzakciók váltják fel; az egyszer használatos
   dolgok (előkulcs, beléptető kód, TOTP-kód) feltételes törléssel/frissítéssel („csak ha még megvan”).
2. **Fájltároló:** a titkosított üzenetek objektumtárba is mehetnek (a szerver úgyis csak titkosított blobot lát).
3. **Közös számlálók:** `throttle`, `admin.quota`, `admin.destructive`, `admin.imports.day` és a TOTP-hibaszámláló
   egy helyen, különben a korlátok a példányszámmal szorzódnak. Az idempotencia-tár (`admin.idem`, kódokkal: csak
   titkosítva) és az importfutások (`admin.imports.runs`) is közösek kell legyenek, vagy ragadós munkamenet adminonként.
4. **TOTP-jegyek:** vagy sticky munkamenet, vagy közös tár (csak hash, mint most a memóriában).
5. **TLS-kulcs:** minden példány ugyanazt a tanúsítványt és kulcsot használja (SPKI-pinelés), és ugyanabból
   származik a TOTP-titkok kulcsa; a kulcsváltás a 4. fázis root/TLS-rotációjával együtt tervezendő.
6. **Ami nem változik:** a kliens protokollja (`2bsp/1`), az aláírt dokumentumok (könyvtár, házirend, csoportlista)
   és a cégkulcs helye. Ezek már most is úgy készültek, hogy a szerver csak tárol és visszaad.
