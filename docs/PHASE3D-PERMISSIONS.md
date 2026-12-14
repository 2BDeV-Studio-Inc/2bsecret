# 3d: jogosultsági mátrix (távoli admin)

Állapot: **JÓVÁHAGYVA 2026-12-13** a tulajdonos feltételeivel (lent beépítve). A protokoll vázlata:
`docs/PHASE3-PLAN.md`, „3d”. Három részben készül, mindegyik után megállás és jelentés:

* **3d-1:** közös kapu, olvasó műveletek, távoli mód kapcsolója, `org key export` / `org key remove-from-server`,
  erős admin jelszó, `staff role` (helyben), szerepkör a tanúsítványban.
* **3d-2:** módosító műveletek, friss TOTP (step-up és új kód), sebességkorlát a letiltásra és a törlésre.
  **KÉSZ 2026-12-13.** Eltérés: új, J szintű olvasó művelet `AdminPublishInputs` (a panel ebből tervez és ír alá;
  titok nincs benne). Leírás: `docs/BUSINESS-MODE.md`, „3d-2”.
* **3d-3:** távoli módú admin felület (`twobsecret-admin --server …`).
  **KÉSZ 2026-12-14.** Eltérés: a cím és a rögzített szerverkulcs az eszköz profiljából jön (`--server` cím nélkül,
  `--device-dir` választható). Leírás: `docs/BUSINESS-MODE.md`, „3d-3”.

## Alapelvek

1. **A cégkulcs soha nem megy a szerverre, távoli módban ott sem lehet.** Minden aláírás az admin gépén történik
   (`OrgSigner`, a cégkulcs jelszavával); a szerver csak kész, aláírt dokumentumot kap, és ugyanazzal az ellenőrzővel
   nézi, mint a kliens (gyökér-ujjlenyomat, `org_id`, szigorúan növő változat). Aláírt dokumentumot a szerver nem
   módosít és nem állít elő. Részletek: „Cégkulcs és távoli mód”.
2. **Egy helyen ellenőrzött jogosultság.** Minden `Admin*` kérés ugyanazon a kapun megy át, mielőtt a művelethez
   érne, ebben a sorrendben:
   1. MAK-belépés egy ismert postaládával;
   2. a dolgozó aktív (nincs `disabled`);
   3. admin szerep **két forrásból, ÉS kapcsolattal**: a `staff.json` `role = admin` mezője ÉS az eszköz érvényes,
      vissza nem vont, le nem járt `OrgCert`-je `role = admin`-nal a közzétett könyvtárban;
   4. érvényes TOTP-jegy;
   5. a távoli mód be van kapcsolva, és a cégkulcs nincs a szerveren (különben `admin_disabled`, csak a 1–4. után,
      így nem-admin ezt sem tudja meg);
   6. a művelet TOTP-szintje (lent: **S** vagy **Ú**);
   7. `Admin*` kvóta, letiltásnál és törlésnél a külön sebességkorlát is.

   Az 1–4. bármelyike hiányzik: `E_UNAUTHORIZED`, mindig ugyanazzal a válasszal (nem árulja el, melyik feltétel
   bukott), és a kísérlet a hibás-próba számlálóba kerül.
3. **Előléptetés lassú, lefokozás azonnali.** Adminná tenni csak egy új aláírással lehet (a tanúsítvány szerepköre
   a cégkulccsal aláírt; a könyvtár következő aláírása új, `admin` szerepű tanúsítványt ad, a régit visszavonja).
   Lefokozni, letiltani elég a `staff.json`-ban: a 2.3 ÉS kapcsolata miatt **azonnal** hat, aláírás nélkül is.
4. **A helyi panel (`--dir`) marad a „root”.** Aki írni tudja a szerver adatkönyvtárát, az továbbra is admin, TOTP
   nélkül, sebességkorlát nélkül (a 0.8.5-ös modell). A távoli mód ezt nem váltja ki, csak kiegészíti.
5. **Kizárás elleni védelem.** Az utolsó aktív admint nem lehet távolról letiltani, törölni vagy lefokozni; saját
   magát egy admin távolról nem tilthatja le, nem törölheti, nem fokozhatja le, és a saját 2FA-ját nem állíthatja
   vissza (ezek helyben mennek).

## Cégkulcs és távoli mód

* **Helyi panel:** a kulcs (`org.key.json`, jelszóval titkosítva) maradhat a szerver adatkönyvtárában, mint eddig.
* **Távoli mód:** a kulcs **csak az admin gépén** lehet.
  * `twobsecret-server org key export --out FÁJL`: a titkosított kulcsfájl másolata (a jelszót ellenőrzi, és erős
    admin jelszót követel, lent). A kulcs nem kerül ki titkosítatlanul.
  * `twobsecret-server org key remove-from-server`: törli a kulcsot az adatkönyvtárból; csak akkor, ha előtte
    exportálták, és a kiírt ujjlenyomat egyezik (a nyilvános kulcs marad: `org.pub.json`, ebből ellenőriz a szerver).
  * `twobsecret-server admin remote on|off|status`: a távoli mód kapcsolója. **Bekapcsoláskor ellenőrzi, hogy a
    kulcs nincs a szerveren**, különben elutasít. A futó szerver minden `Admin*` kérésnél újra ellenőrzi: ha a kulcs
    visszakerül, `admin_disabled` (fail closed).
  * Kulcs nélkül a helyi aláíró parancsok (`org publish|approve|revoke|policy set`) `--org-key FÁJL`-lal működnek.
* **Erős admin jelszó** (új cégkulcs, `org key passwd`, és export előtt): a mesterjelszó szabályai, plusz legalább
  **16 karakter** és legalább **80 bit** becsült entrópia. Gyengébb jelszavú meglévő kulcs helyben továbbra is
  működik, de exportálni csak `org key passwd` után lehet. A jelszóerősséget a parancssor és a felület ellenőrzi, a
  kriptográfiai API nem (CLAUDE.md szabály).
* A SECURITY.md leírja a különbséget: helyben a szerver gazdája (adatkönyvtár + jelszó) admin; távoli módban a
  szerver feltörése sem ad aláíró kulcsot, csak a már aláírt állapotot láthatja.

## Szerepek

| Szerep | Ki az | Mit érhet el |
|---|---|---|
| vendég (token) | feltöltési tokenje van, nem dolgozó | feltöltés, előkulcs-kérés (ha `allow_guests` engedi) |
| `member` | aktív dolgozó, MAK + (ha kötelező) TOTP | saját postaláda, könyvtár, `PolicyGet`, kollégák keresése; **semmi `Admin*`** |
| `admin` | `member` + a 2.3 feltétel | az alábbi `Admin*` műveletek, ha a távoli mód be van kapcsolva |
| cégkulcs-birtokos | akinél a kulcsfájl és a jelszava van (távoli módban egy admin gépe) | aláírás: könyvtár, tanúsítványok, visszavonás, házirend |
| helyi admin | írási joga van az adatkönyvtárra | minden, TOTP és sebességkorlát nélkül (mint most) |

## Mátrix

TOTP-szintek:

* **J** = érvényes TOTP-jegy (12 óra, vagy a házirend `totp_every_hours` értéke). Olvasó műveletek.
* **S** = step-up, **alacsony kockázatú módosítás**: a kódot 5 percen belül adta meg (a jegyben `fresh_until`); ha
  régebbi, `totp_required`, és a panel bekéri a kódot.
* **Ú** = **új kód minden egyes kérésnél, magas kockázat**: a kérés maga viszi a kódot, a szerver ellenőrzi és
  elhasználja (ugyanaz a kód másodszor `totp_code_used`); az 5 perces ablak itt nem elég.

Helyi aláírás = a kérés teste a cégkulccsal az admin gépén aláírt dokumentum.

| Művelet | Rész | member | admin | TOTP | Helyi aláírás | Szerver ellenőrzi még |
|---|---|---|---|---|---|---|
| `AdminStaffList` | 3d-1 | ✗ | ✓ | J | – | – |
| `AdminDevices` (igénylések ujjlenyomattal, tanúsítványok, visszavonások) | 3d-1 | ✗ | ✓ | J | – | – |
| `AdminPolicyGet` (az aktuális aláírt házirend + `policy.version`) | 3d-1 | ✗ | ✓ | J | – | – |
| `AdminRetentionPreview { retention_days }` → törlődő üzenetek száma, bájt | 3d-1 | ✗ | ✓ | J | – | csak darabszám, se név, se postaláda |
| `AdminStaffAdd { name, hours }` → kód | 3d-2 | ✗ | ✓ | **S** | – | névszabályok |
| `AdminStaffCode { staff_id, hours }` → új kód | 3d-2 | ✗ | ✓ | **S** | – (az új eszköz a jóváhagyásig és az aláírásig nem kolléga) | aktív dolgozó, legfeljebb 5 eszköz; a régi kód érvénytelen |
| `AdminApprove { mailbox_id, fingerprint }` (csak rögzíti a jóváhagyást) | 3d-2 | ✗ | ✓ | **S** | – (a tanúsítvány a következő közzétételben) | a beküldött igénylés ujjlenyomata egyezik |
| `AdminStaffSetDisabled { staff_id, disabled, totp_code }` (letiltás és visszaengedés) | 3d-2 | ✗ | ✓ | **Ú** | – | önmagát nem; az utolsó admint nem; **sebességkorlát** (letiltásnál) |
| `AdminStaffRemove { staff_id, totp_code }` | 3d-2 | ✗ | ✓ | **Ú** | – | önmagát nem; utolsó admint nem; előtte le kell tiltani; **sebességkorlát** |
| `AdminStaffSetRole { staff_id, role, totp_code }` | 3d-2 | ✗ | ✓ | **Ú** | – (az előléptetés a következő közzététellel hat, a lefokozás azonnal) | önmagát nem fokozza le; utolsó admint nem |
| `Admin2faReset { staff_id, totp_code }` | 3d-2 | ✗ | ✓ | **Ú** | – | önmagáét nem (helyben); a cél munkamenetei megszűnnek |
| `AdminPublishDirectory { totp_code }` (aláírt pillanatkép: jóváhagyás, visszavonás, szerepkör) | 3d-2 | ✗ | ✓ | **Ú** | **igen** | aláírás, `org_id`, változat > aktuális; minden tanúsítvány aktív dolgozó ismert postaládájához, jóváhagyott ujjlenyomatához és a `staff.json` szerepéhez tartozik; a visszavonási lista nem rövidülhet (csak lejárt elem esik ki) |
| `AdminPublishPolicy { delete_expired, totp_code }` (aláírt házirend) | 3d-2 | ✗ | ✓ | **Ú** | **igen** | mint a `verify_policy`; változat > aktuális és > `policy.version`; ha a megőrzés rövidül és üzenet törlődne: `delete_expired = true` kell, különben elutasít |

Kockázati besorolás: a **magas kockázatú (Ú)** a tulajdonos listája (házirend, szerepváltás, törlés, letiltás),
kiegészítve a 2FA-visszaállítással (fiókátvétel) és a könyvtár közzétételével (ez visz visszavonást, vagyis
eszköz-letiltást, és szerepkört). **Alacsony kockázatú (S)** az, aminek a hatásához még egy **Ú** művelet vagy a
cégkulcs kell: új dolgozó vagy kód (a tanúsítványhoz jóváhagyás és aláírt közzététel kell), jóváhagyás rögzítése.

**Sebességkorlát** (a kvótán felül, csak távolról): letiltás (`disabled = true`) és törlés együtt legfeljebb **5 / óra
adminonként** és **10 / 24 óra a szerveren összesen**. Túllépéskor `admin_rate_limited`; a helyi panelt nem érinti
(ott lehet folytatni). A visszaengedés (`disabled = false`) nem számít bele.

**Csak helyben marad (távolról nincs művelete):** `init`, `org init`, `org key export|remove-from-server|passwd`,
`admin remote on|off`, a TOTP kötelezővé tétele és kikapcsolása (`staff totp require`; egy ellopott admin eszköz ne
kapcsolhassa ki), a saját 2FA visszaállítása, `delete-mailbox`, vendég-csatlakozási kód (`enroll`), a szerver
beállításai (`config.json`, tanúsítvány, pinek), az első admin kijelölése (`staff role NÉV admin`), és a jövőbeli
gyökérkulcs-váltás (4. fázis).

## Napló

Az ellentmondás feloldása: a 3d **nem ír naplót**. Ami a 4. fázisig készül, az nem napló, hanem számláló.

* **A 4. fázisig (3d-1-től):** kizárólag műveletenkénti darabszám három kimenetre (`ok`, `denied`, `rate_limited`),
  az `admin-counters.json` fájlban. **Nincs benne** név, staff_id, postaláda, eszköz, ujjlenyomat, időpont (csak a
  számlálás kezdetének napja), IP-cím, kód. A szerver stderr-jére sem kerül személyhez köthető `Admin*` sor. Ebből
  csak az látszik, hány művelet volt, az nem, hogy ki tette és kivel.
* **A 4. fázistól (hash-láncolt metaadat-napló),** külön jóváhagyással: időpont, művelet neve, eredmény (ok /
  elutasítva + hibakód), ki (staff_id + eszköz), kit (staff_id / postaláda), aláírt dokumentumnál a régi és az új
  változat és a dokumentum SHA-256-ja, a házirend változott mezői, a megőrzés miatt törölt üzenetek **száma**.
* **Soha, egyik fázisban sem:** csatlakozási kód, TOTP-kód és -titok, jelszó, kulcs, fájltartalom, fájlnév, ki kinek
  küldött (üzenet-metaadat), IP-cím.

## Kockázatok

Egy ellopott admin eszköz (TOTP-vel együtt) kódot adhat ki és jóváhagyást rögzíthet; minden magas kockázatú
művelethez új kódot kell beírnia, a letiltás és a törlés sebességkorlátos. Hamis kollégát igazolni nem tud, mert
ahhoz a cégkulcs és a jelszava kell, ami nincs a szerveren. Visszaút: a helyi panel. Ez kerül a fenyegetésmodellbe.

## Tesztterv

Részenként, táblázatosan:

* **member nem érhet el semmit:** minden `Admin*` műveletre `E_UNAUTHORIZED`, a fájlok nem változnak.
* **Kapu:** letiltott admin, TOTP nélkül, lejárt jegy, lejárt vagy visszavont tanúsítvány, távoli mód kikapcsolva,
  cégkulcs a szerveren (`admin_disabled`).
* **Hamis `staff.json`-szerep tanúsítvány nélkül:** `role = admin` a `staff.json`-ban, de `member` (vagy semmilyen)
  tanúsítvány → `E_UNAUTHORIZED`. Fordítva is: `admin` tanúsítvány, `staff.json` member → elutasítva.
* **Lefokozás azonnali hatása:** a `staff.json` átírása után a következő kérés már elutasítva, újraaláírás nélkül.
* **Utolsó admin védelme** (3d-2): letiltás, törlés, lefokozás elutasítva; önmagára is.
* **TOTP-szintek** (3d-2): S művelet 5 percen túl `totp_required`; Ú művelet kód nélkül vagy elhasznált kóddal
  elutasítva.
* **Sebességkorlát** (3d-2): a 6. letiltás egy órán belül `admin_rate_limited`; a visszaengedés nem számít.
* Hamis, régebbi és idegen kulccsal aláírt pillanatkép és házirend elutasítva (3d-2). Versenyhelyzet a helyi
  panellel (`admin.lock`). Végponttól végpontig (3d-3): távoli felvétel → kód → jóváhagyás → közzététel → a kolléga
  látja.
