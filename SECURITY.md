_English below!_

# Biztonsági irányelvek

## ⚠️ Közlemény: kiszivárgott kiadási kulcs (2026-12)

**Röviden:** a 0.8.2 és a 0.8.3 önfrissítője által elfogadott kiadási (aláíró) kulcs titkos fele véletlenül bekerült a nyilvános GitHub-repó előzményeibe. **Frissíts 0.8.5-re vagy újabbra**, lehetőleg a GitHub Releases oldalról letöltött telepítővel.

| | |
| :--- | :--- |
| **Mi szivárgott ki** | A régi kiadási kulcs (`release.key`, Ed25519 + ML-DSA-65) titkos fele. Felhasználói kulcs, jelszó, fájl vagy szerveradat **nem** érintett. |
| **Hogyan** | A `cc7de8a` commit (2026-12-01) véletlenül tartalmazta; a `786c79f` commit (2026-12-03) törölte, de a git-előzményekben továbbra is elérhető. Úgy kezeljük, mint amit bárki megszerezhetett. |
| **Érintett verziók** | **0.8.2 és 0.8.3**: ezek csak a régi kulcsot fogadják el. A 0.8.1 és régebbi verziókban nincs önfrissítés. |
| **Nem érintett** | **0.8.4-től**: a program csak az új kulcsot ismeri (régi publikus kulcs ujjlenyomata Ed25519: `Qh/ApjBe…`, új: `M2TNPuzx…`, lásd `src/update_keys.rs`). |
| **Kockázat** | Aki a régi kulccsal hamis jegyzéket ír alá, **és** azt a hivatalos frissítési címen (`cdn.2bdevon.top`, csak HTTPS) ki is tudja szolgálni (pl. a CDN, a DNS vagy a TLS-tanúsítvány kompromittálásával), az egy 0.8.2/0.8.3 klienssel hamis frissítést telepíttethet. A frissítés csak kérésre indul, és a telepítés előtt megerősítést kér. Tudomásunk szerint ilyen visszaélés nem történt. |
| **Átmeneti időszak** | A 0.8.4, 0.8.5 és 0.8.6 jegyzékét még a régi kulccsal is aláírjuk, hogy a telepített 0.8.2/0.8.3 példányok frissülni tudjanak. **2027-01-31** után a jegyzéket már csak az új kulcs írja alá, a régi kulcsot megsemmisítjük, és a 0.8.2/0.8.3 a beépített frissítővel nem frissíthető tovább. |

**Mit tegyél:**

1. Ha 0.8.2-t vagy 0.8.3-at használsz, frissíts **0.8.5-re vagy újabbra**. A legbiztosabb, ha a telepítőt kézzel töltöd le a [GitHub Releases](https://github.com/2BDeV-Studio-Inc/2bsecret/releases) oldalról, és ellenőrzöd a SHA-256 értékét.
2. A beépített frissítő az átmeneti időszakban szintén biztonságos, ha a felajánlott verzió **0.8.4, 0.8.5 vagy 0.8.6** (vagy egy itt később közzétett újabb verzió). Ha a 0.8.2/0.8.3 ennél **újabb, itt nem szereplő** verziót ajánl fel, **ne telepítsd**, és jelentsd a lenti módon.
3. A frissítés után a **Settings → About this installation** részben a verziószám 0.8.4 vagy újabb legyen; innentől a régi kulccsal aláírt jegyzéket a program elutasítja.
4. A felhasználói identitásodat, jelszavadat és a titkosított fájljaidat nem kell cserélned.

## Támogatott verziók

Az alábbi verziók kapnak jelenleg biztonsági frissítéseket. Javítás mindig a legfrissebb kiadási ágra készül; régebbi ágra nem portoljuk vissza, ezért a javítás a frissítéssel érkezik.

| Verzió                    | Támogatott |
| ------------------------- | ---------- |
| 0.8.4 és újabb (legutóbb: 0.8.6) | ✅  |
| 0.8.0–0.8.3               | ❌ (frissíts, lásd a közleményt) |
| 0.7.x                     | ❌         |
| 0.6.x                     | ❌         |
| 0.5.0                     | ❌         |
| 0.4.0                     | ❌         |
| 0.3.0                     | ❌         |
| Python alapú alkalmazás   | ❌         |

A régebbi fájlformátumok (v3–v6) olvasása a jelenlegi kliensben megmarad, de a régebbi **kliensek** már nem kapnak javítást. A 0.7.x és régebbi kliensek a v7 (előre-titkos) fájlokat nem nyitják meg. **A 64-nél több címzettnek szóló fájlhoz (v8 formátum) 0.9.0 vagy újabb kell:** a 0.8.x kliens nem nyitja meg (hibát ad, kimenet nélkül), ezért a küldő felülete személyes módban 64 címzett fölött figyelmeztet.

## Sérülékenység jelentése

Ha biztonsági hibát találsz, **kérjük, ne nyiss nyilvános issue-t.**

Helyette jelentsd privát módon az alábbi lehetőségek egyikén:

- **Email:** info@2bdevon.top
- **GitHub privát advisory:** https://github.com/2BDeV-Studio-Inc/2bsecret/security/advisories/new

**Ne küldj a jelentésben privát kulcsot, mesterjelszót, mentésfájlt (`identity` export) vagy valódi, érzékeny titkosított fájlt.** A reprodukáláshoz készíts külön, teszt-identitást és teszt-adatot (két profil egy gépen is elindítható: `XDG_DATA_HOME=~/test-alice ./twobsecret`).

### Mit tartalmazzon a jelentés

- A sérülékenység rövid leírása
- A reprodukálás lépései (a minimális teszt-adattal)
- Várható hatás vagy érintett verziók
- Érintett összetevő: a program (GUI), a fájlformátum (v5/v6/v7), a postaláda-szerver (`twobsecret-server`), az önfrissítés vagy a kiadó-eszköz
- Operációs rendszer és verzió (Windows / Linux / macOS), a szerver beállítása, ha releváns
- Javasolt javítás (opcionális, de hasznos)

### Válaszidő

- **Visszaigazolás:** 48 órán belül
- **Állapotfrissítés:** 7 napon belül
- **Javítás vagy megoldás:** 30 napon belül (súlyosságtól függően)

Ha a hibát elfogadjuk, megemlítünk a release jegyzetekben (ha szeretnéd, név nélkül is).  
Ha elutasítjuk, megindokoljuk a döntést.

### Koordinált közzététel

Kérjük, a részleteket a javított kiadás megjelenéséig, vagy legfeljebb a bejelentéstől számított 90 napig ne hozd nyilvánosságra; ennél korábban is egyeztetünk, ha a hiba aktívan kihasznált. Jóhiszeműen, a saját eszközeiden, saját teszt-adaton végzett kutatást nem tekintünk visszaélésnek. Ne támadj mások szerverét vagy adatait, ne végezz szolgáltatás-megtagadási tesztet éles szerveren, és ne férj hozzá más felhasználók adataihoz.

## Hatókör

**Sérülékenységnek tekintjük (példák):**

- A titkosítás, az aláírás vagy a kulcscsere megkerülése; a fájltartalom, a fájlnév, a kulcsok vagy a feladó/címzett kiszivárgása a szerverről vagy a hálózatról.
- Módosított, csonkolt, átrendezett vagy hamisított fájl elfogadása (a v6/v7 hibrid aláírás és az AEAD megkerülése); hamis feladó elfogadása.
- Az előre-titkosság megsértése (egy v7 fájl újbóli visszafejthetősége a használt előkulcs törlése után).
- A privát kulcsok, a mesterjelszó vagy a fájlkulcsok helyi kiszivárgása a megadott fenyegetésmodellen belül (pl. naplóba, ideiglenes fájlba, memóriában a zárolás után).
- A szerver összeomlasztása, kimerítése vagy más felhasználó postaládájának elérése hitelesítés nélkül vagy egy feltöltő-tokennel; útvonalbejárás; hibás keretezésből eredő memóriahiba.
- A frissítés ellenőrzésének megkerülése (hamis, visszaléptetett vagy módosított frissítés elfogadása), kód-végrehajtás a frissítő útján.
- Rosszindulatú szerver által kiváltott összeomlás vagy erőforrás-kimerítés a kliensben.

**Nem tekintjük sérülékenységnek (lásd a fenyegetésmodellt):**

- Az eszközön már futó rosszindulatú program, billentyűzetfigyelő vagy az ugyanazon felhasználóként futó támadó, amíg az identitás fel van oldva.
- Gyenge, kitalálható mesterjelszó; a jelszó elvesztése; a mentés elvesztése. (A jelszóerősség-ellenőrzés heurisztika, és csak a GUI-ban kényszerített.)
- A szerver által látható metaadatok (IP-cím, időzítés, durva méret, feltöltésszám).
- Fizikai hozzáférés feloldott eszközhöz; SSD-n a törlés fizikai garanciájának hiánya.
- Az [Ismert korlátok és tervek](README.md) között már dokumentált tulajdonságok (pl. a v5 fájlok feladó-hitelesítésének hiánya, a letagadhatatlan aláírás, a klasszikus TLS). Ha ezek súlyosságára új érved van, szívesen vesszük.
- Az üzemeltető saját szerverének hibás beállítása (pl. kitett adatkönyvtár, root futtatás).

## Fenyegetésmodell röviden

**Védünk ellen:** teljesen rosszindulatú vagy feltört szerver (csak átlátszatlan, titkosított bájtokat lát); hálózati támadó (lehallgatás, módosítás, szerverhamisítás: TLS 1.3 + kulcsrögzítés); „most letárol, később visszafejt” támadó (hibrid X25519 + ML-KEM-768); hamis feladó (hibrid Ed25519 + ML-DSA-65 aláírás); későbbi kulcslopás a szerveres (v7) úton (előre-titkosság); ellopott, kikapcsolt eszköz (Argon2id + OS hitelesítő-tár); hamis frissítés (aláírt jegyzék, visszaléptetés- és befagyasztás-védelem).

**Nem védünk ellen:** az eszközön futó, feloldott állapotban lévő rosszindulatú programot; gyenge jelszót; a felhasználó hibáját (elveszett jelszó vagy eszköz mentés nélkül); a szerver metaadat-megfigyelését; a titkos kiadási kulcs kompromittálódását (lásd lent).

**Vállalati mód (cégkönyvtár, 2. fázis):** a dolgozók kulcsait a cég jelszóval védett cégkulcsa igazolja, amelyet a futó szerver nem old fel. Egy feltört szerver ezért nem tud hamis kollégát igazolni, és régebbi könyvtárat sem tud visszajátszani. Visszatartani viszont vissza tudja: ez ellen az véd, hogy a 7 napnál régebbi könyvtárnál a program figyelmeztet, és kollégának csak kifejezett megerősítéssel küld. Az elavult könyvtárat nem utasítja el. A cégkulcs ujjlenyomatát a kliens a `v2` csatlakozási kódból rögzíti. **Gyengébb pont:** az 1. fázisban (cégkulcs nélkül) csatlakozott eszközök átálláskor a cégkulcsot **a szervertől kapják, első használatkor (TOFU)**. Ha a szerver már ekkor feltört volt, saját kulcsot adhatott át. Ezért a program az ilyen eszközön tartósan figyelmeztet, és az adminnak minden átállt eszközzel személyesen vagy telefonon egyeztetnie kell a cégkulcs ujjlenyomatát (részletek: `docs/BUSINESS-MODE.md`). Nem védünk ellen: a cég adminjának rosszhiszeműségével, illetve az admin jelszó és a cégkulcs-fájl együttes ellopásával szemben. Aki ebben sem bízik, egyeztesse a biztonsági számot is.

**Kétlépcsős belépés (TOTP, 3a):** kötelező TOTP mellett egy ellopott eszköz postaládakulcsa önmagában nem elég a dolgozói adatműveletekhez a szerveren. A TOTP a szerver felé azonosít, **a helyi privát kulcsot nem védi**. A TOTP-titkokat a szerver a saját TLS-kulcsából levezetett kulccsal titkosítva tárolja: ez egy kiszivárgott adatmentés ellen véd (ha a kulcsfájl nincs benne), **a feltört szerver ellen nem**, mert az a kulcsot és a titkokat is látja. Az E2E kulcsokat a TOTP-titkok kiszivárgása nem érinti. Az első beállítás TOFU jellegű: aki egy még be nem állított dolgozó eszközével elsőként belép, az állítja be (ezért az admin *Reset 2FA* csak személyazonosság-ellenőrzés után). **Mellékhatás:** mivel a TOTP-titkok kulcsa a szerver TLS-kulcsából származik, a TLS-kulcs cseréje (vagy elvesztése) után egyik dolgozó TOTP-ja sem használható tovább: mindenkinek *Reset 2FA* és új beállítás kell. A 4. fázisban ezt egy külön `twofa.key` fogja kiváltani. A hibás próbák számlálója csak a dolgozó saját, postaládakulccsal hitelesített kapcsolatából érhető el, így egy idegen a dolgozó nevének ismeretében sem tudja kizárni őt; az ellopott eszköz birtokosa viszont igen (ez a zárolás célja).

**Helyi feloldás PIN-nel (3b):** a PIN egy második burkolás az identitás titka körül, a mesterjelszós burkolás mellette változatlanul megmarad. A kulcs `HKDF(Argon2id(PIN, só) ‖ bors)`, ahol a 32 bájtos véletlen **bors csak az OS-kulcstárban** (Linux, macOS) **vagy DPAPI-val védve** (Windows) létezik. **Bors nélkül a PIN-nek nincs értelme:** hat számjegy offline, Argon2id-del is gyorsan végigpróbálható, ezért a PIN-burok egymagában (például egy lemásolt mappából) nem nyitható ki, és ha a bors nem érhető el, a PIN nem használható (zárt hiba, a mesterjelszó igen). A hibás próbák számlálója a lemezen van, a borsból képzett MAC védi, és az OS-kulcstárban is tükrözve van (Linuxon Secret Service, macOS-en Keychain, Windowson Hitelesítőadat-kezelő); a kettő közül a nagyobbik számít, és a számláló a próba előtt nő. Sérült vagy hamisított számláló: zárt hiba. 10 hibás PIN után a PIN-burok és a bors törlődik, a mesterjelszóval lehet tovább lépni. **A számláló a kulcstárhoz hozzáférő helyi támadó ellen nem véd:** aki a felhasználó munkamenetében fut (kártevő), kiolvassa a borsot, lemásolja a fájlokat, és offline próbálgathat (10⁶ Argon2id-próba). A PIN kikapcsolása és a zárolás után a tükör az adott beállításra kimerült értéket őriz, így a fájlok (Windowson a DPAPI-val védett borssal együtt) régebbi példányának visszamásolása sem ad vissza próbákat. A 0.9.0 előtti fejlesztői változatokban Windowson nem volt tükör, ott a számlálófájl visszamásolható volt (ezt a Windows-teszt találta meg, kiadott verziót nem érint). A PIN tehát gyengébb, mint egy erős mesterjelszó, de erősebb, mint az „OS-kulcstár egyedül”. A PIN személyes módban opcionális, vállalati módban ez az ajánlott napi feloldás. A PIN-nel feloldott kulcs egy kifejezett objektumban van (nincs rejtett globális állapot); a program 15 perc tétlenség után és kilépéskor törli. **A zárolás egy éppen futó háttérfeladatnál (küldés, fogadás, visszafejtés) lévő másolatot csak a feladat végén törli**: a feladat a saját, `Zeroizing`-ban tartott másolatával fut végig, és azt a befejezéskor (hiba vagy megszakítás esetén is) eldobja és nullázza. Ugyanez érvényes a beírt mesterjelszó feladatnak átadott másolatára.

**Aláírt házirend (3c):** a cég házirendje a gyökérkulccsal aláírt, külön dokumentum, saját, szigorúan növekvő változatszámmal. A szerver nem tud hamisat adni, csak visszatartani: ez ellen a könyvtárral együtt újraaláírt házirend elavulás-jelzése véd (figyelmeztetés, nem elutasítás). Érvénytelen, régebbi, ismeretlen formátumú vagy hiányzó házirend miatt a kliens soha nem lazít: a legutóbbi érvényes marad, ha nincs, egy szigorú alapérték lép életbe, amely semmiből nem zár ki, ami már működik (fogadás, visszafejtés, küldés, mesterjelszós feloldás; adat nem törlődik). **A házirend becsületes klienseket köt, nem DLP:** a kliensoldali mezőket (ismeretlen feladó, forward secrecy, feloldási mód, automatikus zárolás, legkisebb kliensverzió, elavulási idő, biztonságos törlés alapértéke) egy módosított vagy régi kliens figyelmen kívül hagyhatja. A szerver csak a vendégfeltöltést, a fájlméretet, a megőrzési időt és a TOTP-munkamenet hosszát kényszeríti, minden kliensnél. Részletek: `docs/BUSINESS-MODE.md` (3c).

**Távoli admin (3d):** helyben (az adatkönyvtárra írási joggal) a szerver gazdája admin, és ha a cégkulcs a szerveren van, a jelszavával aláírhat is. Távoli módban a titkos cégkulcs **csak az admin gépén** lehet (a szerver ezt bekapcsoláskor és minden kérésnél ellenőrzi): a szerver feltörése így sem ad aláíró kulcsot, csak a már aláírt állapotot látja, és visszatarthatja. Távoli admin az, akinél a `staff.json` szerepe ÉS a cégkulccsal aláírt eszköztanúsítványa is `admin`, és érvényes TOTP-munkamenete van; a lefokozás és a letiltás azonnal hat. Egy ellopott admin eszköz (TOTP-vel) olvashatja a dolgozólistát és az eszközök ujjlenyomatát, hamis kollégát igazolni nem tud. Módosítani (3d-2) csak friss kóddal tud (5 percen belüli kód; letiltás, törlés, szerepkör, 2FA-visszaállítás és közzététel: minden kéréshez új kód), önmagán nem, és letiltásból-törlésből legfeljebb 5-öt óránként (a szerveren összesen 10-et naponta). A könyvtárat és a házirendet a szerver csak a cégkulccsal aláírt, a mostaninál újabb, egy óránál frissebb és a saját állapotával egyező formában fogadja el: visszavonást nem lehet vele eldobni, és a szerver sem tud tanúsítványt csempészni bele. A szerver nem naplózza, ki mit tett (a 4. fázisig csak névtelen darabszám van). A távoli panel (`twobsecret-admin --server`, 3d-3) az eszköz rögzített szerverkulcsával kapcsolódik, csak a helyben feloldott, a rögzített ujjlenyomattal egyező cégkulccsal ír alá, és a feloldott kulcsot, illetve a beírt jelszót legfeljebb 5 percig tartja a memóriában. Ha az eszköz a cégkulcs ujjlenyomatát a szervertől vette át (TOFU), a panel minden indításkor a teljes ujjlenyomat összevetését kéri, és addig nem kapcsolódik; az eszközmappába nem ír.

**Távoli import (3f-2a, `AdminStaffImport`):** egy futást csak egy új, elhasználódó TOTP-kód nyit meg (5 perces ablak, az adminhoz kötve); a munkamenet „friss kód” ablaka ehhez nem elég, így egy ellopott munkamenet vagy jegy a telefon nélkül nem vehet fel dolgozókat. A szerver kényszeríti a korlátokat: kötegenként legfeljebb 50 név, futásonként legfeljebb 256 kód, a szerveren 24 óra alatt legfeljebb 500 sor, a `MAX_STAFF`, és mindenki `member`. **Amit a szerver ezzel többet tud:** a nevek eddig is a szerveren voltak (`staff.json`, a felvétel ideje is), és a kódokat eddig is a szerver készítette; új, hogy a nevek a hálózaton át érkeznek (a MAK-kal hitelesített, rögzített kulcsú TLS-kapcsolaton), és hogy a memóriában, fájl nélkül, látszik, **melyik admin nyitott futást és mikor** (`staff_id`, legfeljebb egy óra tétlenségig), valamint a 24 órás darabszám. A kódokat tartalmazó válasz 10 percig memóriában marad az újrakéréshez, utána nullázva törlődik. A szerver nevet és kódot nem naplóz, a számláló név nélküli; újraindításkor ezek elvesznek. A futások állapota csak memóriában van: a szerver újraindításakor a futások és a 24 órás, 500 soros számláló elvész, és 256-nál több egyidejű futás esetén a legrégebbi futás számlálója (a futásonkénti 256 kód) törlődik. Ez a korlátokat tartósan nem kerüli meg, mert a `MAX_STAFF` (500 dolgozó) és a 256 nyitott kód korlátja fájlban van (`staff.json`, `enroll.json`), és minden új vagy újranyitott futás egy új TOTP-kódot kér.

**Csoportok (3e-2):** a csoportlista a cégkulccsal aláírt, külön dokumentum, saját, szigorúan növekvő változattal (felső vízjel a szerveren és a kliensen is). A szerver nem tud hamis csoportot vagy tagot adni, csak visszatartani: a régebbi, az azonos változatú de eltérő tartalmú, az idegen kulccsal aláírt, az ismeretlen mezőjű vagy formátumú listát a kliens elutasítja, és az utolsó érvényeset tartja meg (fail closed); ha még soha nem volt érvényes, csoportnak nem lehet küldeni, egyénileg igen. A lista minden könyvtár-újraaláírással újra aláíródik, így a visszatartott lista elavul, és a kliens figyelmeztet. A tagság a cégkönyvtárral van összevetve: közzétételkor csak a `staff.json` dolgozói lehetnek tagok, küldéskor a kliens a tagokat a cégkulccsal aláírt könyvtár érvényes tanúsítványaira oldja fel, és a letiltott, visszavont vagy tanúsítvány nélküli tagot kihagyja, név szerint kiírva. A csoport módosítása magas kockázatú: távolról minden kérés új TOTP-kódot kér, helyben a cégkulcs jelszava kell. **Korlátok:** a csoport címzettlista, nem jogosultság, és a feloldás a becsületes kliensen múlik; a lista a dolgozók előtt nem titkos. A v8 fájlban lévő csoportnév és változatszámok **a feladó aláírt állítása**, a cég nem írta alá (a címzett „as stated by the sender” jelzéssel látja). A küldés a feloldáskor rögzített címzettkörnek megy: akit közben vettek fel, nem kapja meg (a jelentés megnevezi), akit közben vettek ki, de aktív, megkapja. A kötegelt előkulcs-lekérésből (`FetchPrekeys`) a szerver ugyanazt tudja meg, mint eddig a feltöltésekből: kinek megy fájl.

A „bombabiztos” nem létezik. A cél az, hogy a fenti listán belül minden támadáshoz kriptográfiai, vagy az eszköz fizikai kompromittálását igénylő erőfeszítés kelljen.

## Kriptográfiai felépítés

| Cél | Megoldás |
| :--- | :--- |
| Kulcscsere | Hibrid X25519 + ML-KEM-768; a kulcsok és a rejtjelezett szöveg is bekerül a származtatásba |
| Kulcsszármaztatás | HKDF-SHA256, tartomány-elválasztó `info` szövegekkel |
| Tartalom | AES-256-GCM-SIV, 1 MiB-os darabok, fájlonként új véletlen kulcs; a darabok AAD-ja a fejléc hash-e, a sorszám és az „utolsó darab” jelző |
| Metaadat | Titkosított (sealed) blokk (fájlkulcs, ujjlenyomat, darabszám, fájlnév), 512 bájtos blokkokra kerekítve |
| Feladó-hitelesítés (v6/v7) | Hibrid aláírás: Ed25519 **és** ML-DSA-65, mindkettő kell az érvényességhez |
| Több címzett | Legfeljebb 64, címzettenként külön KEM-slot, kulcs-elköteleződéssel (mindenki ugyanazt a fájlkulcsot kapja) |
| Méretrejtés | Padmé-párnázás (legalább 4096 bájt, legfeljebb ~12% többlet) |
| Előre-titkosság (v7) | Egyszer használatos hibrid előkulcsok, identitás-aláírással hitelesítve; használat után biztonságos törlés |
| Privát kulcs a lemezen | Két réteg: Argon2id (256 MiB / 3 / 4) mesterjelszóból + DPAPI / Secret Service / Keychain; atomikus írás, 0600 jogosultság |
| Szállítás | TLS 1.3 (`rustls`), a szerver kulcsának SHA-256 pinje (CA nélkül), a belépés a TLS exporter-értékhez kötött kihívás-válasz |
| Szerver-protokoll | Saját hosszelőtagos JSON + test keretezés (`2bsp/1`), HTTP-értelmező nélkül, minden keret korlátozott |
| Frissítés | Aláírt jegyzék (Ed25519 + ML-DSA-65), SHA-256 és méret fájlonként, csak HTTPS, csak újabb verzió, lejáró jegyzék |
| Ujjlenyomat / hitelesítés | 256 bites ujjlenyomat a négy publikus kulcsról; 60 számjegyes biztonsági szám a partnerek összevetéséhez |

Primitíveket nem saját kézzel implementálunk: RustCrypto-crate-eket és a `rustls`-t használunk. Az `ml-kem`, az `ml-dsa` és az `ed25519-dalek` viszonylag újak, ezért a hibrid felépítés kötelező: a klasszikus és a post-quantum rész is kell a támadáshoz.

## Mi történt eddig, és mi nem

- **Belső átvilágítás és fuzzolás (0.8.1):** a kódot egy a fejlesztéstől független átvilágító és saját fuzz-tesztek vizsgálták. 10 találat: 7 javítva, 2 részben, 1 dokumentálva (a futó szerverrel egy időben írt adminisztrációs parancsok versenyhelyzete). Mutációs tesztek és lefedettség-vezérelt `cargo-fuzz` (`request_frame`, `v6_header`, `json_types`, `invite_file`; kb. 6 millió végrehajtás, hiba nélkül).
- **RustSec / függőségek:** a rögzített `Cargo.lock` ellen `cargo audit` futott; a megmaradt találatok a GUI-stack tranzitív függőségei, az alkalmazás fenyegetésmodelljében támadó által kontrollált bemenetről nem elérhetők. A cél, hogy minden kiadás előtt újra ellenőrizzük.
- **Nem történt meg:** **külső, független emberi biztonsági audit**, és a protokoll **formális modellezése** (Tamarin/ProVerif). Amíg ezek nem történtek meg, a programot ne „auditáltként” vagy „bizonyítottan biztonságosként” kezeld. A hibrid post-quantum TLS és a hardveres kulcstárolás szintén tervezett, de még nincs kész.

## A frissítések hitelessége

A program csak kérésre és egyszeri beleegyezés után keres frissítést. A jegyzéket és a fájlokat a kiadó titkos kiadási kulcsa írja alá (hibrid, Ed25519 + ML-DSA-65); a nyilvános kulcsok a programba vannak fordítva (`src/update_keys.rs`), és a program **nem fogad el** hibás, lejárt, nem újabb verziójú vagy a jegyzék gépétől eltérő helyről származó frissítést.

- A **titkos kiadási kulcs kompromittálódása** a legsúlyosabb eset: aki megszerzi, hamis frissítést írhat alá. Ha ez bekövetkezik (vagy gyanú van rá), a kiadó azonnal közleményt tesz közzé itt és a GitHub *Releases* oldalon, a CDN-ről törli a jegyzéket, új kulcsot állít elő, és új kiadást ad ki a régi kulccsal aláírva (amíg az még megbízható), amely az új kulcsot tartalmazza; ha a régi kulcs már nem használható, a felhasználóknak kézzel kell új telepítőt letölteniük a GitHubról. Ez 2026 decemberében meg is történt: lásd a fenti közleményt.
- Ha gyanús frissítést látsz, **ne telepítsd**, és jelentsd a fenti módon. A hivatalos telepítők és a forrás a GitHub Releases oldalon vannak; a jegyzékben szereplő SHA-256 értékekkel ellenőrizheted a letöltött fájlt.
- Az önfrissítés a CDN-nek elárulja az IP-címet és a program verzióját (`User-Agent`), mást nem.

## Üzemeltetői ajánlások (postaláda-szerver)

- Futtasd nem root felhasználóval, korlátozott jogosultságú adatkönyvtárral; csak a szükséges portot (alapból 7443/TCP) nyisd meg.
- A szerverkulcs-ujjlenyomatot (pin) a meghívók és a beléptető-kódok hordozzák; ha cseréled a kulcsot, a kliensek a régi pint elutasítják. Tanúsítványcserénél ugyanazt a kulcsot használd, vagy hirdess két pint (`extra_pins`).
- A beléptető-kódot (`enroll`) csak annak a felhasználónak add át, akinek szól, egy bizalmas csatornán; a kód egyszer használatos és lejár.
- A csatornának **hitelesnek** is kell lennie, nem csak bizalmasnak: a kód hordozza a szerver címét és kulcs-pinjét, ezért egy útközben megváltoztatott kód a támadó szerverére léptet be (a kliens a kódban lévő pint fogadja el). Adj át személyesen, vagy olyan csatornán, ahol a feladó hiteles és a szöveg nem módosítható. Vállalati módban ezt az `org approve` előtti ujjlenyomat-egyeztetés kivédi: egy idegen eszköz ujjlenyomata nem egyezik azzal, amit a dolgozó a saját programjában lát. Ha egy kód „már felhasznált”, pedig a felhasználó nem használta, valaki más léptetett be vele: adj új kódot, és töröld a felesleges postaládát (README, „Postaláda-szerver”).
- Egy kiszivárgott meghívó feltöltő-tokenje a `Revoke` gombbal visszavonható.
- Az `enroll` és a `delete-mailbox` parancsokat lehetőleg ne futtasd nagy terheléssel egy időben a futó szerverrel.
- **CSV-import (`staff import`, vállalati mód):** a bemeneti CSV nem bizalmas (csak nevek), de **a kódfájl
  (`--codes-out`) egyszer használatos beléptető-kódokat tartalmaz: kezeld úgy, mint egy jelszólistát.** A program
  0600 joggal, új fájlként hozza létre (meglévőt nem ír felül); minden kódot csak a tulajdonosának adj át, egy
  bizalmas csatornán, aztán töröld a fájlt. Ne tedd megosztott mappába, e-mailbe vagy verziókezelőbe (a `*.csv` a
  `.gitignore`-ban van). A kód lejár (alap 72 óra), és csak a szerverhez ad hozzáférést; a cégkönyvtárba az eszköz csak
  az admin jóváhagyásával kerül. A kimenet képletbefecskendezés ellen védett (`'` előtag a `=`, `+`, `-`, `@`, tab és
  CR kezdetű mezők előtt). CSV-ből admin szerep nem adható.

Köszönjük, hogy segítesz biztonságban tartani a projektet.

# Security Guidelines

## ⚠️ Notice: leaked release key (2026-12)

**In short:** the secret half of the release (signing) key trusted by the self-updater of 0.8.2 and 0.8.3 was accidentally committed to the history of the public GitHub repository. **Update to 0.8.5 or newer**, preferably with an installer downloaded from GitHub Releases.

| | |
| :--- | :--- |
| **What leaked** | The secret half of the old release key (`release.key`, Ed25519 + ML-DSA-65). User keys, passwords, files and server data are **not** affected. |
| **How** | Commit `cc7de8a` (2026-12-01) included it by mistake; commit `786c79f` (2026-12-03) deleted it, but it remains reachable in the git history. We treat it as obtainable by anyone. |
| **Affected versions** | **0.8.2 and 0.8.3**: they accept only the old key. 0.8.1 and older have no self-update. |
| **Not affected** | **0.8.4 and later**: the app trusts only the new key (old Ed25519 public key starts `Qh/ApjBe…`, new one `M2TNPuzx…`, see `src/update_keys.rs`). |
| **Risk** | Someone who signs a forged manifest with the old key **and** can serve it from the official update location (`cdn.2bdevon.top`, HTTPS only), e.g. by compromising the CDN, DNS or TLS certificate, could make a 0.8.2/0.8.3 client install a forged update. Updates run only on request and ask for confirmation before installing. We are not aware of any abuse. |
| **Transition period** | The 0.8.4, 0.8.5 and 0.8.6 manifests are still signed with the old key so installed 0.8.2/0.8.3 copies can update. After **2027-01-31** the manifest is signed with the new key only, the old key is destroyed, and 0.8.2/0.8.3 can no longer update through the built-in updater. |

**What to do:**

1. If you run 0.8.2 or 0.8.3, update to **0.8.5 or newer**. The safest way is to download the installer by hand from [GitHub Releases](https://github.com/2BDeV-Studio-Inc/2bsecret/releases) and check its SHA-256.
2. During the transition the built-in updater is also fine if the offered version is **0.8.4, 0.8.5 or 0.8.6** (or a newer version announced here). If 0.8.2/0.8.3 offers a **newer version not listed here**, **do not install it** and report it as described below.
3. After updating, **Settings → About this installation** should show 0.8.4 or newer; from then on the app rejects manifests signed with the old key.
4. You do not need to replace your identity, password or encrypted files.

## Supported Versions

The following versions currently receive security updates. Fixes are made on the latest release line only and are not backported to older lines, so a fix arrives with an update.

| Version                   | Supported  |
| ------------------------- | ---------- |
| 0.8.4 and later (latest: 0.8.6) | ✅  |
| 0.8.0–0.8.3               | ❌ (update, see the notice) |
| 0.7.x                     | ❌         |
| 0.6.x                     | ❌         |
| 0.5.0                     | ❌         |
| 0.4.0                     | ❌         |
| 0.3.0                     | ❌         |
| Python-based application  | ❌         |

The current client keeps reading the older file formats (v3–v6), but older **clients** no longer receive fixes. Clients 0.7.x and older cannot open v7 (forward-secret) files. **Files for more than 64 recipients (format v8) need 0.9.0 or newer:** 0.8.x clients cannot open them (they show an error and write no output), so in personal mode the sender's app warns above 64 recipients.

## Vulnerability Reporting

If you find a security bug, **please do not open a public issue.**

Instead, report it privately through one of the following options:

- **Email:** info@2bdevon.top
- **GitHub private advisory:** https://github.com/2BDeV-Studio-Inc/2bsecret/security/advisories/new

**Do not include private keys, master passwords, identity backup files or real sensitive encrypted files in your report.** To reproduce, create a separate test identity and test data (two profiles can run on one machine: `XDG_DATA_HOME=~/test-alice ./twobsecret`).

### What the report should include

- A brief description of the vulnerability
- Steps to reproduce it (with minimal test data)
- Expected impact or affected versions
- The affected component: the app (GUI), the file format (v5/v6/v7), the mailbox server (`twobsecret-server`), self-update or the publisher tool
- Operating system and version (Windows / Linux / macOS), the server configuration if relevant
- Suggested fix (optional but helpful)

### Response Times

- **Acknowledgement:** within 48 hours
- **Status update:** within 7 days
- **Fix or solution:** within 30 days (depending on severity)

If we accept the report, we will mention you in the release notes (anonymously if you prefer).  
If we reject it, we will explain our decision.

### Coordinated disclosure

Please keep the details private until the fixed release is out, or for at most 90 days after the report; we will agree on an earlier date if the bug is being actively exploited. Good-faith research on your own devices with your own test data is not considered abuse. Do not attack other people's servers or data, do not run denial-of-service tests against a production server, and do not access other users' data.

## Scope

**We treat as vulnerabilities (examples):**

- Bypassing the encryption, the signature or the key exchange; leaking file content, filename, keys, or sender/recipient from the server or the network.
- Accepting a modified, truncated, reordered or forged file (bypassing the v6/v7 hybrid signature or the AEAD); accepting a forged sender.
- Breaking forward secrecy (a v7 file becoming decryptable again after the used prekey was deleted).
- Local leakage of private keys, the master password or file keys within the stated threat model (e.g. into logs, temporary files, or memory after locking).
- Crashing or exhausting the server, or reaching another user's mailbox without authentication or with an upload token; path traversal; memory errors from malformed framing.
- Bypassing update verification (accepting a forged, rolled-back or modified update), or code execution through the updater.
- A crash or resource exhaustion in the client triggered by a malicious server.

**We do not treat as vulnerabilities (see the threat model):**

- Malware, a keylogger or an attacker running as the same user on the device while the identity is unlocked.
- A weak, guessable master password; a lost password; a lost backup. (The password-strength check is a heuristic and enforced in the GUI only.)
- Metadata visible to the server (IP address, timing, rough size, upload count).
- Physical access to an unlocked device; the lack of a physical deletion guarantee on SSDs.
- Properties already documented under *Known limitations and plans* in the [README](README.md) (e.g. no sender authentication on v5 files, non-repudiable signatures, classical TLS). If you have a new argument about their severity, we welcome it.
- A misconfigured server run by its operator (e.g. an exposed data directory, running as root).

## Threat model in brief

**We defend against:** a fully malicious or compromised server (it sees only opaque, encrypted bytes); a network attacker (eavesdropping, tampering, server impersonation: TLS 1.3 + key pinning); "harvest now, decrypt later" (hybrid X25519 + ML-KEM-768); a forged sender (hybrid Ed25519 + ML-DSA-65 signature); later key theft on the server (v7) path (forward secrecy); a stolen, powered-off device (Argon2id + OS credential store); a forged update (signed manifest, rollback and freeze protection).

**We do not defend against:** malware on the device while the identity is unlocked; a weak password; user error (a lost password or device without a backup); metadata observation by the server; compromise of the secret release key (see below).

**Company mode (company directory, phase 2):** employees' keys are certified by the company's password-protected organisation key, which the running server never unlocks. A compromised server therefore cannot certify a fake colleague or roll back to an older directory. It can withhold a newer one: against that, the app warns when the directory is older than 7 days and sends to colleagues only after explicit confirmation. A stale directory is not rejected. The client pins the organisation key fingerprint from the `v2` enrolment code. **Weaker point:** devices that joined in phase 1 (before the organisation key existed) get the organisation key **from the server on first use (TOFU)** when they migrate. If the server was already compromised at that moment, it could have handed over its own key. The app therefore shows a permanent warning on such devices, and the administrator must compare the organisation key fingerprint with every migrated device in person or by phone (details: `docs/BUSINESS-MODE.md`). Not covered: a malicious company administrator, or theft of both the admin password and the organisation key file. If you do not trust the administrator either, compare safety numbers as well.

**Two-factor login (TOTP, 3a):** with TOTP required, a stolen device's mailbox key alone is not enough for employee data operations on the server. TOTP authenticates to the server; **it does not protect the local private key**. The server stores TOTP secrets encrypted with a key derived from its own TLS key: this protects a leaked data backup (if the key file is not in it), **not a compromised server**, which sees both the key and the secrets. A leak of TOTP secrets does not affect the E2E keys. The first setup is trust-on-first-use: whoever first logs in with a not-yet-enrolled employee's device sets it up (so the administrator's *Reset 2FA* should only follow an identity check). **Side effect:** because the key for TOTP secrets is derived from the server's TLS key, after the TLS key is replaced (or lost) no employee's TOTP works any more: everyone needs *Reset 2FA* and a new setup. Phase 4 will replace this with a separate `twofa.key`. The failed-attempt counter can only be reached from the employee's own connection, authenticated with their mailbox key, so a stranger who only knows the employee's name cannot lock them out; whoever holds a stolen device can (that is the point of the lock).

**Local unlock with a PIN (3b):** the PIN is a second wrapping around the identity secret; the master-password wrapping stays unchanged next to it. The key is `HKDF(Argon2id(PIN, salt) ‖ pepper)`, where the 32-byte random **pepper exists only in the OS keyring** (Linux, macOS) **or protected by DPAPI** (Windows). **Without the pepper a PIN is pointless:** six digits can be brute-forced offline quickly, even with Argon2id, so the PIN wrapping alone (for example from a copied folder) cannot be opened, and if the pepper is unavailable the PIN cannot be used (fail closed; the master password still works). The failed-attempt counter is on disk, protected by a MAC derived from the pepper, and mirrored in the OS keyring (Secret Service on Linux, Keychain on macOS, Credential Manager on Windows); the higher of the two counts, and the counter is increased before each attempt. A damaged or forged counter fails closed. After 10 wrong PINs the PIN wrapping and the pepper are erased; the master password gets you back in. **The counter does not protect against a local attacker with access to the keyring:** malware running in the user's session can read the pepper, copy the files and guess offline (10⁶ Argon2id attempts). After the PIN is turned off or locked out, the mirror keeps an exhausted value for that setup, so restoring an older copy of the files (on Windows together with the DPAPI-protected pepper) gives no attempts back. Pre-0.9.0 development builds had no mirror on Windows, where the counter file could be restored (found by the Windows test run; no released version is affected). A PIN is therefore weaker than a strong master password, but stronger than "OS keyring alone". The PIN is optional in personal mode and the recommended daily unlock in company mode. The PIN-unlocked key lives in an explicit object (no hidden global state); the app clears it after 15 minutes of inactivity and on exit. **Locking clears the copy held by a background task that is still running (sending, receiving, decrypting) only when that task ends**: the task finishes with its own copy, kept in `Zeroizing`, and drops and zeroes it on completion (also on error or cancellation). The same applies to the copy of a typed master password handed to a task.

**Signed policy (3c):** the company policy is a separate document signed with the organisation root key, with its own strictly increasing version. The server cannot forge one, only withhold it: the policy is re-signed together with the directory, so a withheld policy goes stale and clients warn (a warning, not a rejection). An invalid, older, unknown-format or missing policy never makes a client looser: the last valid policy stays in force, or a strict default if there was none, which excludes nothing that already works (receiving, decrypting, sending, unlocking with the master password; no data is deleted). **The policy binds honest clients; it is not DLP:** a modified or old client can ignore the client-side fields (unknown sender, forward secrecy, unlock mode, auto-lock, minimum client version, maximum age, secure-delete default). The server enforces only guest uploads, file size, retention and the TOTP session length, for every client. Details: `docs/BUSINESS-MODE.md` (3c).

**Remote admin (3d):** locally (with write access to the data directory) the server's operator is admin and, if the organisation key is on the server, can sign with its password. In remote mode the secret organisation key may exist **only on the admin's computer** (the server checks this when the mode is switched on and on every request): breaking into the server yields no signing key, only the already signed state, which it can withhold. A remote admin is someone whose `staff.json` role AND organisation-signed device certificate both say `admin`, with a valid TOTP session; demotion and disabling take effect at once. A stolen admin device (with TOTP) can read the employee list and device fingerprints but cannot vouch for a fake colleague. Changes (3d-2) need a fresh code (entered within 5 minutes; disable, remove, role, 2FA reset and publishing need a new code in each request), never apply to the admin themselves, and disable/remove is limited to 5 per hour per admin (10 per day on the server). The server accepts a directory or policy only if it is signed with the organisation key, newer than the current one, less than an hour old and consistent with the server's state: it cannot be used to drop revocations, and the server cannot slip a certificate into it either. The server does not log who did what (until phase 4 there are only anonymous counts). The remote panel (`twobsecret-admin --server`, 3d-3) connects with the device's pinned server key, signs only with an organisation key unlocked on the admin's machine whose fingerprint matches the pinned one, and keeps the unlocked key and the typed password in memory for at most 5 minutes. If the device took the organisation key fingerprint from the server (trust on first use), the panel asks the admin to compare the full fingerprint at every start and does not connect before that; it never writes to the device directory.

**Remote import (3f-2a, `AdminStaffImport`):** a run can only be opened with a new, single-use TOTP code (a 5-minute window bound to that admin); the session's "fresh code" window is not enough, so a stolen session or ticket cannot add employees without the phone. The server enforces the limits: at most 50 names per batch, at most 256 codes per run, at most 500 rows per 24 hours on the server, `MAX_STAFF`, and everyone is a `member`. **What the server learns in addition:** the names were already on the server (`staff.json`, with the time they were added), and the server already generated the codes; what is new is that the names arrive over the network (on the MAK-authenticated, key-pinned TLS connection), and that in memory only, not on disk, it knows **which admin opened an import run and when** (`staff_id`, until an hour of inactivity) plus the 24-hour count. A reply holding codes stays in memory for 10 minutes so it can be fetched again, then it is wiped (zeroized). The server logs no names and no codes, the counter is anonymous; all of this is lost on restart. The run state lives only in memory: when the server restarts, the runs and the 24-hour 500-row counter are lost, and with more than 256 concurrent runs the counter of the oldest run (its 256 codes per run) is dropped. This does not get around the limits for good, because `MAX_STAFF` (500 employees) and the 256 open codes limit are kept in files (`staff.json`, `enroll.json`), and every new or re-opened run needs a new TOTP code.

**Groups (3e-2):** the group list is a separate document signed with the organisation key, with its own strictly increasing version (a high-water mark on the server and on the client). The server cannot forge a group or a member, only withhold the list: the client rejects an older list, a list with the same version but different content, one signed with a foreign key, and one with unknown fields or format, and keeps the last valid one (fail closed); if there has never been a valid list, sending to a group is not possible, individual sending is. The list is re-signed with every directory re-sign, so a withheld list goes stale and the client warns. Membership is checked against the company directory: when publishing, only employees in `staff.json` can be members; when sending, the client resolves members to the valid certificates of the organisation-signed directory and skips disabled, revoked or uncertified members, naming them. Changing a group is a high-risk action: remotely every request needs a new TOTP code, locally the organisation key password is needed. **Limits:** a group is a recipient list, not a permission, and resolution relies on an honest client; the list is not secret from employees. The group name and version numbers in a v8 file are **the sender's signed statement**, not signed by the company (the recipient sees them marked "as stated by the sender"). A send goes to the recipients fixed when the group was resolved: someone added meanwhile does not get it (the report names them), someone removed meanwhile but still active does. From the batched one-time-key fetch (`FetchPrekeys`) the server learns what it already learned from the uploads: who receives a file.

"Bulletproof" does not exist. The goal is that every attack within the list above needs cryptographic effort or the physical compromise of the device.

## Cryptographic design

| Purpose | Mechanism |
| :--- | :--- |
| Key exchange | Hybrid X25519 + ML-KEM-768; the keys and the ciphertext both enter the derivation |
| Key derivation | HKDF-SHA256 with domain-separated `info` strings |
| Content | AES-256-GCM-SIV, 1 MiB chunks, a fresh random key per file; chunk AAD is the header hash, the index and a "last chunk" flag |
| Metadata | Encrypted (sealed) block (file key, fingerprint, chunk count, filename), rounded to 512-byte blocks |
| Sender authentication (v6/v7) | Hybrid signature: Ed25519 **and** ML-DSA-65, both required |
| Multiple recipients | Up to 64, one KEM slot per recipient, with key commitment (everyone gets the same file key) |
| Size hiding | Padmé padding (at least 4096 bytes, at most ~12% overhead) |
| Forward secrecy (v7) | One-time hybrid prekeys authenticated by the identity signature; securely deleted after use |
| Private key at rest | Two layers: Argon2id (256 MiB / 3 / 4) from the master password + DPAPI / Secret Service / Keychain; atomic writes, 0600 permissions |
| Transport | TLS 1.3 (`rustls`), SHA-256 pin of the server key (no CA), login is a challenge-response bound to the TLS exporter value |
| Server protocol | Own length-prefixed JSON + body framing (`2bsp/1`), no HTTP parser, every frame bounded |
| Updates | Signed manifest (Ed25519 + ML-DSA-65), SHA-256 and size per file, HTTPS only, newer versions only, expiring manifest |
| Fingerprint / authentication | 256-bit fingerprint over the four public keys; a 60-digit safety number for comparing partners |

We do not implement primitives ourselves: we use RustCrypto crates and `rustls`. `ml-kem`, `ml-dsa` and `ed25519-dalek` are relatively new, hence the hybrid construction is mandatory: an attacker must break both the classical and the post-quantum part.

## What has and has not been done

- **Internal review and fuzzing (0.8.1):** the code was examined by a reviewer independent of the development process and by our own fuzz tests. 10 findings: 7 fixed, 2 partly, 1 documented (a race between admin commands and a running server). Mutation tests and coverage-guided `cargo-fuzz` (`request_frame`, `v6_header`, `json_types`, `invite_file`; about 6 million executions, no failures).
- **RustSec / dependencies:** `cargo audit` was run against the pinned `Cargo.lock`; the remaining findings are transitive dependencies of the GUI stack and are not reachable from attacker-controlled input in the application's threat model. The aim is to re-check before every release.
- **Not done:** an **external, independent human security audit** and a **formal model** of the protocol (Tamarin/ProVerif). Until those are done, do not treat the program as "audited" or "proven secure". Hybrid post-quantum TLS and hardware key storage are also planned but not ready.

## Update authenticity

The app looks for updates only on request and after a one-time consent. The manifest and files are signed with the publisher's secret release key (hybrid, Ed25519 + ML-DSA-65); the public keys are compiled into the app (`src/update_keys.rs`), and the app **rejects** updates that are invalid, expired, not newer, or served from a host other than the manifest's.

- **Compromise of the secret release key** is the most serious case: whoever obtains it can sign a forged update. If that happens (or is suspected), the publisher will immediately post a notice here and on the GitHub *Releases* page, remove the manifest from the CDN, generate a new key and publish a new release signed with the old key (while it can still be trusted) that contains the new key; if the old key can no longer be used, users must download a fresh installer from GitHub by hand. This happened in December 2026: see the notice above.
- If you see a suspicious update, **do not install it** and report it as described above. The official installers and the source are on the GitHub Releases page; you can check a downloaded file against the SHA-256 values in the manifest.
- Self-update reveals your IP address and the app version (`User-Agent`) to the CDN, nothing else.

## Operator recommendations (mailbox server)

- Run it as a non-root user with a restricted data directory; open only the needed port (7443/TCP by default).
- The server key pin travels in invites and enrollment codes; if you replace the key, clients will reject the old pin. When renewing a certificate, reuse the same key, or advertise two pins (`extra_pins`).
- Hand an enrollment code (`enroll`) only to the user it is meant for, over a confidential channel; it is single-use and expires.
- The channel must also be **authentic**, not only confidential: the code carries the server's address and key pin, so a code altered on the way enrols the user on an attacker's server (the client trusts the pin in the code). Hand it over in person, or over a channel where the sender is authenticated and the text cannot be changed. In company mode the fingerprint check before `org approve` defeats this: a foreign device's fingerprint does not match the one the employee sees in their own app. If a code is reported as "already used" although the user did not use it, someone else enrolled with it: issue a new code and delete the extra mailbox (README, "Mailbox server").
- The upload token of a leaked invite can be revoked with the `Revoke` button.
- Avoid running `enroll` and `delete-mailbox` under heavy load while the server is running.
- **CSV import (`staff import`, business mode):** the input CSV is not confidential (names only), but **the codes
  file (`--codes-out`) holds one-time enrolment codes: treat it like a list of passwords.** The program creates it as
  a new file with mode 0600 (it never overwrites one); hand each code only to its owner over a confidential channel,
  then delete the file. Do not put it in a shared folder, an e-mail or version control (`*.csv` is in `.gitignore`).
  A code expires (72 hours by default) and only gives access to the server; a device enters the company directory
  only after an admin approves it. The output is protected against formula injection (a `'` before fields starting
  with `=`, `+`, `-`, `@`, tab or CR). The admin role cannot be given from a CSV file.

Thank you for helping keep the project secure.
