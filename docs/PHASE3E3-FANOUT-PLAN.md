# 3e-3 terv: szerveroldali szétosztás (egy feltöltés, több postaláda)

> **ELHALASZTVA 2026-12-15, nem kerül a 0.9.0-ba; a D1 döntés: kliensoldali többszöri feltöltés elég; B változat
> később, mérések alapján.** A terv változatlanul megmarad a későbbi döntéshez. A párhuzamos kliensoldali feltöltés
> (D változat) későbbi, nem blokkoló tétel (`docs/BUSINESS-ROADMAP.md` 3.4).

Állapot: **TERV, kód nélkül** (2026-12-15). A kód csak a tulajdonos jóváhagyása után készül, a `phase3e` ágon.
Előzmény: `docs/PHASE3E-V8-PLAN.md` 4(e), döntés 2026-12-14: a kötegelt `FetchPrekeys` a 3e-2-ben elkészült, a
szétosztás külön megállási pont.

A 9. rész összefoglalja a döntési pontokat. **Röviden:** a szétosztás akkor éri meg, ha a cégeknél gyakori a nagy
fájl (több tíz MB) nagy csoportnak. Ha a tipikus küldés néhány MB néhány tucat eszköznek, a mostani kliensoldali
feltöltés elég, és a 3e-3 kihagyható a 0.9.0-ból (8. rész).

---

## 1. Kiinduló helyzet (a kódból)

* A küldő a titkosított fájlt **postaládánként külön** tölti fel (`send_core` → `upload_file_as`): minden címzett
  új TLS-kapcsolat és a teljes fájl feltöltése. 256 eszköz × 50 MB = 12,5 GB feltöltés; egy 100 Mbit/s-os irodai
  feltöltésen ez kb. 17 perc. A 3e-2 óta a felület ezt előre kiírja, 1 GiB fölött megerősítést kér.
* Ugyanaz a fájl (bájtra azonos) megy minden postaládába: a v6, a v7 és a v8 is egy fájl minden címzettnek.
  Előre-titkos *Preferred* módban két fájl van (előre-titkos és tartós kulcsos), mindkettő a maga címzettjeinek.
* Tárolás: `mailboxes/<mid>/files/<fid>/` (`meta.json` + darabok, 4 MiB/darab, legfeljebb 4096 darab). A
  feltöltés: `UploadBegin` → `UploadPart` (ideiglenes fájl + átnevezés) → `UploadStatus` → `UploadCommit`.
* Korlátok postaládánként: `max_mailbox_bytes` (alap 4 GiB), `max_files_per_mailbox` (120), egy fájl legfeljebb
  `max_file_bytes` (2 GiB) és a házirend `max_file_mb`-je. A feltöltő (a dolgozó, vagy a vendég-token) a
  **címzett postaládájában** napi kvótát kap: `token_files_per_day` (50) és `token_bytes_per_day` (1 GiB).
* Megőrzés: a `sweep` a lezárás (`committed_unix`) után `retention_secs` (alap 7 nap, a házirend
  `retention_days`-e lehet rövidebb) múlva töröl; a félbehagyott feltöltést `pending_retention_secs` (1 nap) után.
* A címzett `Delete { fid }` művelete a saját fájlkönyvtárát törli.

## 2. A javasolt megoldás (B változat): átmeneti feltöltés + kemény hivatkozás (hard link)

1. A küldő **egyszer** tölti fel a fájlt egy átmeneti helyre: `fanout/<sid>/`.
2. A lezáráskor a szerver minden címzett postaládájában a mostanival **azonos szerkezetű** fájlbejegyzést hoz létre
   (`files/<fid>/meta.json` + darabok), de a darabok **kemény hivatkozások** ugyanarra az adatra, nem másolatok.
3. Utána az átmeneti darabokat törli. Az adat addig marad a lemezen, amíg legalább egy postaládában van rá hivatkozás:
   a hivatkozásszámlálást a fájlrendszer végzi, a szervernek nincs saját számláló-táblája.

Ami **nem változik**: a fájlformátum (v6/v7/v8 bájtra ugyanaz), a letöltés (`List`, `Download`), a címzett oldali
törlés, a `sweep`, a postaládánkénti kvóta-számítás. A címzett kliense nem tud róla, hogy a fájl szétosztással jött.

Feltétel (és a kódban ellenőrzött állítás): **lezárt darabot a szerver soha nem ír helyben**. Ma is így van (a
feltöltés ideiglenes fájlba ír és átnevez, a lezárt fájlt csak olvassa vagy törli). Erre egy teszt figyel.

## 3. Mit tud meg a szerver többet, mint most

A szerver ma is látja: melyik dolgozó (hitelesített postaláda) melyik postaládába tölt fel, mikor, mekkora fájlt. A
fájlok bájtra azonosak, így a tárolt adatból ma is kiszámolható, hogy ugyanaz a küldés ment-e több címzettnek.

A szétosztással ezen felül:

* **Kifejezetten** megkapja a címzetthalmazt egy kérésben (eddig csak következtetni tudott rá a méretből, az időből
  vagy a bájtok összevetéséből). Ez a meglévő metaadat olcsóbb és biztos formája, új tartalmi információ nincs.
* Azokat a postaládákat is látja a kérésben, amelyekbe végül nem kézbesít (letiltott, megtelt).
* Semmit nem lát a csoportról: a csoportnév és a változatszámok a v8 fájl titkosított metaadatában vannak, a kérés
  csak postaláda-azonosítókat visz.

A tartalom, a fájlnév, a csoportnév és a címzettek ujjlenyomata továbbra sem látszik. A `SECURITY.md`
fenyegetésmodelljébe egy mondat kerül erről.

## 4. Tárolás, megőrzés, kvóta és törlés

### 4.1 Tárolás

* `fanout/<sid>/meta.json`: a küldő postaládája, `total_len`, a darabok száma, a címzettek (`mid` → előre
  kiosztott `fid`), létrehozás ideje, `request_id`, a lezárás eredménye (címzettenként `ok` vagy ok).
* `fanout/<sid>/` darabjai: mint ma a `files/<fid>/` darabjai.
* A `fanout/` és a `mailboxes/` **ugyanazon a fájlrendszeren** van (az adatkönyvtár alatt); a kemény hivatkozás csak
  így működik.
* Ha a kemény hivatkozás nem sikerül (a fájlrendszer nem támogatja, vagy elérte a hivatkozások felső számát),
  **döntési pont (D4):** másolat, vagy az a címzett hibát kap, és a kliens neki külön tölt fel.

### 4.2 Megőrzés

* Minden címzett bejegyzésének saját `committed_unix`-e van (a lezárás időpontja, mindenkinél ugyanaz). A `sweep`
  postaládánként, a mostani szabállyal töröl. Mivel a megőrzés szerverszintű (`config.json` és a házirend közül a
  kisebb), a bejegyzések együtt járnak le.
* A rövidebb `retention_days` ugyanúgy hat, mint ma (a 3c előzetes számolása, `files_expiring_with_retention`,
  változatlanul helyes, mert a postaládák logikai méretét számolja).
* A félbehagyott átmeneti feltöltést a `sweep` `pending_retention_secs` (1 nap) után törli, mint a mostani
  félbehagyott feltöltést.

### 4.3 Kvóta

* **Címzett oldalon változatlan:** minden címzett postaládája a teljes méretet számolja (`max_mailbox_bytes`,
  `max_files_per_mailbox`), és a küldő napi kvótája az adott postaládában (`token_files_per_day`,
  `token_bytes_per_day`) ugyanúgy fogy, mintha külön töltött volna fel. A szétosztás így nem kerüli meg a mostani
  korlátokat.
* A lemezen ténylegesen egyszer van tárolva. A szerver összesített lemezhasználata ezért kisebb lehet, mint a
  postaládák logikai összege; a `server status` ezért mindkettőt kiírhatja (**D6**).
* **Új, küldő oldali korlát** (a küldő `mailbox.json`-jában, napi számlálóval): legfeljebb `fanout_per_day`
  szétosztás és `fanout_deliveries_per_day` kézbesítés naponta, és egyszerre legfeljebb `max_pending_fanouts`
  befejezetlen. Javasolt alapértékek (**D2**): 50 szétosztás, 2000 kézbesítés, 2 befejezetlen.

### 4.4 Törlés

* Ha egy címzett törli a sajátját (`Delete`), csak a saját könyvtára és hivatkozásai tűnnek el. A többieké
  megmarad, az adat a lemezen addig él, amíg az utolsó hivatkozás is el nem tűnik.
* A letiltott dolgozó postaládájába a lezáráskor nem kerül bejegyzés. A lezárás után letiltott címzett
  bejegyzései úgy viselkednek, mint ma (a letiltás nem törli a postaládát).
* A küldő a lezárás után **nem tudja visszavonni** a kézbesítést (ma sem tudja). Ezt nem tervezem bevezetni.

## 5. Atomosság, megszakadás, újrapróbálkozás

### 5.1 Lépések

1. `FanoutBegin { recipients: [mid ≤ 256], total_len, request_id }`. A szerver a zár alatt postaládánként
   ellenőrzi: aktív dolgozó, a küldő napi kvótája abban a postaládában, a postaláda helye és fájlszáma, plusz a
   küldő új szétosztási korlátait. A válasz: `sid` és címzettenként `accepted` vagy ok (`quota`, `unknown`, `full`).
   Ha senki nem fogadható el, nincs `sid`.
2. `FanoutPart { sid, index }` és `FanoutStatus { sid }`: mint az `UploadPart` / `UploadStatus`, a meglévő
   ellenőrzésekkel (darabhossz, határidők, a küldő saját átmeneti feltöltése).
3. `FanoutCommit { sid }`: a zár alatt minden elfogadott címzettnél újraellenőriz (aktív-e még, van-e hely), és ha
   igen: `files/<fid>/` könyvtár, kemény hivatkozások, végül `meta.json` `committed = true`-val. Az eredmény
   címzettenként bekerül a `fanout/<sid>/meta.json`-ba, a darabok törlődnek, a meta 1 napig megmarad.

### 5.2 Hibák

* **Megszakadt feltöltés:** a `FanoutStatus` megmondja, mely darabok vannak meg, a kliens folytatja. Ha nem folytatja,
  a `sweep` 1 nap után törli. Postaládába ilyenkor semmi nem kerül.
* **Összeomlás a lezárás közben:** a `fid`-ek a kezdéskor ki vannak osztva. Az újrapróbált `FanoutCommit` megnézi,
  melyik címzettnél van már lezárt `meta.json`, azokat kihagyja, a többit befejezi. A félkész (meta nélküli)
  `files/<fid>/` könyvtárat a mostani `sweep` amúgy is törli.
* **Újrapróbálkozás:** a `request_id` a `fanout/<sid>/meta.json`-ban van. Ugyanazzal a `request_id`-vel érkező
  `FanoutBegin` ugyanazt a `sid`-et adja vissza, a többszöri `FanoutCommit` ugyanazt az eredményt. Az idempotencia
  **fájlban** van, nem memóriában, így több példánynál is helyes (közös tárolón).
* **Részleges kézbesítés:** a lezárás címzettenkénti eredményt ad. A kliens a jelentésben postaládánként mutatja,
  mint ma (`Delivery`). **Döntési pont (D3):** a sikertelen címzetteknek a kliens magától, a mostani úton külön
  feltölt-e, vagy csak jelenti a hibát. Javaslat: magától feltölt, és a jelentés jelzi, hogy ez külön ment.

### 5.3 Mi látszik a feladónak

Ugyanaz a jelentés, mint ma: címzettenként kézbesítve vagy hiba okkal. Új: a felület kiírja, hogy a fájl
egyszer ment fel (a feltöltési becslés a megerősítésben így a fájl mérete, nem a mérete × a postaládák száma). A
helyben megőrzött titkosított példány és az eredeti törlésének szabálya nem változik.

## 6. Visszaélés és terhelés

* **Csak dolgozók** használhatják (hitelesített postaláda, `MEMBER_TOKEN` út), vendég-token nem. A TOTP-szint ugyanaz,
  mint a dolgozói feltöltésnél (`needs_step_up`).
* **Címzettek:** legfeljebb 256 (`MAX_RECIPIENTS_V8`), ismétlődés nélkül, csak hex azonosítók; ennél több vagy
  hibás azonosító: `bad_request`, és semmi nem jön létre.
* **Méret:** a mostani korlátok (`max_file_bytes`, a házirend `max_file_mb`-je, és a postaládánkénti napi 1 GiB). Egy
  szétosztás tehát legfeljebb `min(max_file_bytes, max_file_mb, token_bytes_per_day)`.
* **Erősítés:** egy feltöltés 256 postaládát terhel. Ma ehhez 256-szoros feltöltés kell, a szétosztással elég egy.
  Egy rosszindulatú dolgozó így olcsóbban tölti meg a kollégái postaládáit, de **nem jobban**: a postaládánkénti
  napi kvóta és a postaláda mérete ugyanúgy korlátoz. Az új napi szétosztási korlát (4.3) ezt tovább szűkíti.
* **Lemez:** egy küldő átmeneti helye legfeljebb `max_pending_fanouts` × a legnagyobb fájl (alapértékkel 2 × 2 GiB).
  A lezárt adat egyszer van tárolva.
* **Sebesség:** a mostani kapcsolat-korlátok (`max_connections`, `max_connections_per_ip`) és a darabok
  határideje (180 s) változatlanul érvényes. A lezárás 256 címzettnél 256 könyvtár és darabszámnyi kemény
  hivatkozás a zár alatt: egy 50 MB-os fájlnál (13 darab) kb. 3300 hivatkozás. Ezt a kód előtt megmérem (cél: a
  zár 1 s alatt), és ha túl hosszú, a lezárás címzettenként engedi el a zárat.

## 7. Protokoll és régebbi kliensek

* Új képesség: `fanout-v1` (`SERVER_CAPS`). Új műveletek: `FanoutBegin`, `FanoutPart`, `FanoutStatus`,
  `FanoutCommit`. A hibakódok a meglévők (`quota_exceeded`, `too_large`, `busy`, `not_found`, `bad_request`).
* A kliens akkor használja, ha a szerver bejelenti a képességet, és legalább 2 postaládának küld (egyéni és csoportos
  küldésnél is). Különben a mostani út.
* **Régebbi szerver** (`fanout-v1` nélkül): a kliens a mostani úton küld, változás nélkül.
* **Régebbi kliens** (0.8.x, 0.9.0 a 3e-3 nélkül): nem ismeri a műveletet, a mostani úton küld; a szerver ezt
  változatlanul kiszolgálja.
* **Címzett oldalon** semmi nem változik: a 0.8.x is letölti a szétosztással jött fájlt (a v8-at a formátum miatt
  ma sem nyitja meg, a v6/v7-et igen).

## 8. Alternatívák, és megéri-e

| Változat | Mit nyer | Mibe kerül |
|---|---|---|
| **A. Egy tárolt példány + saját hivatkozásszámlálás** (`blobs/` + hivatkozás-tábla) | fájlrendszertől független (később objektumtárolón is működhet) | saját számláló-állapot, összeomlás utáni következetesség, minden törlési út módosul; a legtöbb kód |
| **B. Átmeneti feltöltés + kemény hivatkozás** (javaslat) | egy feltöltés, egy tárolt példány, a letöltés, törlés és megőrzés kódja változatlan | kemény hivatkozást támogató, közös fájlrendszer kell (több példánynál is); új műveletek, átmeneti hely |
| **C. Szerveroldali másolat** | egy feltöltés, egyszerű | a lemezen N példány; lassú lezárás nagy fájlnál |
| **D. Párhuzamos kliensoldali feltöltés** (pl. 4 kapcsolat egyszerre) | szerverváltozás nélkül, kb. 2–4× gyorsabb falióra-idő (ha nem a sávszélesség a szűk keresztmetszet) | a feltöltött bájtok száma nem csökken |
| **E. Semmi (a mostani út)** | nincs új kód, nincs új állapot | 256 × méret feltöltés; a felület már most megmutatja és megerősítést kér |

**Megéri-e?** A feltöltött mennyiség nő arányosan a postaládák számával. Néhány példa:

| Fájl (titkosítva) | 20 eszköz | 100 eszköz | 256 eszköz |
|---|---|---|---|
| 2 MB | 40 MB | 200 MB | 512 MB |
| 20 MB | 400 MB | 2 GB | 5,1 GB |
| 100 MB | 2 GB | 10 GB | 25,6 GB |

A 3e-2 óta a felület mindhárom esetben előre kiírja a mennyiséget, 1 GiB fölött megerősítést kér. **A kliensoldali
többszöri feltöltés elég**, ha a tipikus fájl néhány MB, és a csoportok néhány tucat eszközösek: ott a teljes
feltöltés 1 GiB alatt marad, és a szétosztás csak új kódot és új állapotot hozna. **A szétosztás akkor éri meg**, ha
gyakori a 20 MB fölötti fájl 100-nál több eszköznek.

**Javaslatom:** ha nincs ismert ügyfél nagy fájlokkal és nagy csoportokkal, a 3e-3 maradjon ki a 0.9.0-ból, és
helyette a D (párhuzamos feltöltés, 4 kapcsolat, csak kliens, nincs új szerverállapot) készüljön el kis lépésként. A
B a 0.9.x-ben vagy az 5. fázis tárolótervével együtt jöhet. Ha a tulajdonos szerint kell, a B a javasolt
megvalósítás.

## 9. Döntési pontok (a tulajdonos dönt)

* **D1:** a 3e-3 a 0.9.0-ban: B; vagy csak D; vagy semmi (E). Javaslat: D most, B később.
* **D2:** az új küldő oldali korlátok alapértéke (4.3): 50 szétosztás/nap, 2000 kézbesítés/nap, 2 befejezetlen.
* **D3:** sikertelen címzettnél automatikus külön feltöltés, vagy csak jelentés. Javaslat: automatikus.
* **D4:** ha a kemény hivatkozás nem sikerül: másolat, vagy hiba az adott címzettnek. Javaslat: hiba, és a kliens
  külön feltölt (D3), mert a másolat a lemezre nézve kiszámíthatatlan.
* **D5:** a szétosztás egyéni küldésre is (2 vagy több postaláda), vagy csak csoportra. Javaslat: mindkettőre.
* **D6:** a `server status` mutassa-e a logikai és a tényleges lemezhasználatot külön. Javaslat: igen.

## 10. Hibaesetek és tesztterv

Szerver (valódi szerverrel, a 3e-2 `Env` segédjeivel):
* 2, 64, 256 címzett; 257, üres, ismétlődő és nem hex azonosító → `bad_request`, nem jön létre semmi.
* Vendég-token és nem hitelesített kapcsolat → elutasítva; kötelező TOTP mellett munkamenet nélkül → `totp_required`.
* Kezdéskor letiltott, ismeretlen, megtelt postaláda és kimerült napi kvóta → címzettenkénti ok, a többiek mennek.
* A kezdés és a lezárás között letiltott címzett → nem kap bejegyzést, az eredményben hiba.
* Megszakadt feltöltés → `FanoutStatus`, folytatás; félbehagyva → a `sweep` 1 nap után töröl, postaládába semmi.
* Összeomlás a lezárás közben (tesztben: hiba beinjektálva a k-adik címzettnél) → az újrapróbált lezárás befejezi, nincs
  kétszeres bejegyzés.
* Ugyanaz a `request_id` kétszer → ugyanaz a `sid` és eredmény; más paraméterrel → elutasítva.
* Kemény hivatkozás: a címzettek fájljai bájtra azonosak, a lemezen egy példány (inode és hivatkozásszám); egy
  címzett törlése után a többiek letöltése hibátlan; az utolsó törlés után az adat eltűnik.
* Megőrzés: a lejárat mindenkinél törli; a rövidebb `retention_days` előzetes számolása helyes.
* Lezárt darab soha nem íródik helyben (az `UploadPart` lezárt `fid`-re protokollhibát ad, mint ma).
* Korlátok: a napi szétosztási számlálók, a befejezetlenek száma, `max_file_mb`, `token_bytes_per_day`.
* Időmérés: a lezárás ideje 256 címzettnél, 1 és 13 darabos fájllal.

Kliens:
* `fanout-v1` nélküli szerverrel a mostani út; képességgel a szétosztás.
* Részleges kézbesítés → a sikertelenek külön feltöltése (ha D3 = automatikus), a jelentés tartalma.
* *Preferred* előre-titkosság: két szétosztás (előre-titkos és tartós kulcsos).
* A címzett 0.8.x-es protokollal letölti (a meglévő `Download` teszt a szétosztással jött fájlra).

Fuzz: a `proto_json` célpont az új kérésekkel bővül.

## 11. Sorok a `docs/SCALING.md` táblájába (a kóddal egy commitban)

Fájlok:

| Állapot | Ki írja | Mire való | Több példánynál |
|---|---|---|---|
| `fanout/<sid>/meta.json` | szerver | átmeneti szétosztás: küldő, címzettek (`mid` → `fid`), `request_id`, a lezárás címzettenkénti eredménye (1 napig) | közös, írt; az idempotencia ebben van, ezért több példánynál is helyes, ha a közös tároló atomi átnevezést ad |
| `fanout/<sid>/` darabjai | szerver | az egyszer feltöltött titkosított fájl a lezárásig | közös, írt; **a `mailboxes/`-szal azonos fájlrendszeren kell lennie** (kemény hivatkozás). Objektumtárolón nem működik: ott az A változat kell (saját hivatkozás-tábla közös adatbázisban) |
| `mailboxes/<id>/mailbox.json` (bővítés) | szerver | új mezők: a küldő napi szétosztási számlálói | közös, írt (mint eddig); a számláló a `lock` alatt nő, több példánynál közös zár kell, mint a többi kvótánál |
| kemény hivatkozások a `files/<fid>/` alatt | szerver | ugyanaz az adat több postaládában | közös, írt; a hivatkozásszámot a fájlrendszer tartja, nincs külön állapot. NFS-en a kemény hivatkozás egy exporton belül működik |

Memóriában: **nincs új tábla**. Az idempotencia és a számlálók fájlban vannak; a lezárás a meglévő `lock` alatt fut
(a `lock` sora változatlanul „csak egy példány”).
