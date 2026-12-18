# Vállalati szerver: dolgozók kezelése (1. fázis) és cégkönyvtár (2. fázis)

## Mire jó
A szerver üzemeltetője **névvel** vesz fel dolgozókat, és mindegyikhez kap egy **egyszer használatos
csatlakozási kódot**. A dolgozó a programban beilleti a kódot (`Server` fül → csatlakozás kóddal),
és kész: nincs fájlimportálás. A kód a használat után megszűnik. A dolgozó eszközén helyben jön létre a
kulcs, a szerver továbbra sem lát tartalmat.

## Indítás
```bash
twobsecret-server --dir /srv/2bsecret init --public szerver.ceg.hu:7443
twobsecret-server --dir /srv/2bsecret run            # a szerver
twobsecret-admin  --dir /srv/2bsecret                # az admin felület (grafikus)
twobsecret-admin  --server                          # távoli panel az admin saját gépéről (3d-3)
```
Az admin felület és a parancssor ugyanazt a nyilvántartást kezeli, bármikor, a szerver futása közben is.

Új szervert a legegyszerűbb a vezetett beállítással létrehozni: `twobsecret-server --dir /srv/2bsecret setup`,
üzleti mód. Ez az `init`, az `org init`, az első admin felvétele (`staff add` + `staff role … admin`) egyben;
lásd lent, „Vezetett beállítás”.

## Vezetett beállítás (`twobsecret-server setup`)
Interaktív, terminál kell. Terminál nélkül (szkript, CI, `stdin` átirányítva) 2-es kóddal kilép, semmit nem ír, és
az `init` / `org init --password-file` parancsokat ajánlja.

Kérdések sorban: adatmappa (ha nincs `--dir` vagy `TWOBSECRET_SERVER_DIR`), nyilvános cím (felajánlja a gép címeit),
port (7443), figyelő cím (0.0.0.0), tanúsítvány (önaláírt vagy saját PEM-fájlok), mód. **Üzleti módban** még: az
első admin neve (ugyanaz a szabály, mint a CSV-importnál: 1–64 karakter, nincs vezérlő- és láthatatlan formázó
karakter), végül a **cégkulcs (admin) jelszava**. Hibás válasz után legfeljebb háromszor kérdez, aztán megáll.

* **Semmi nem íródik az összefoglaló jóváhagyása előtt.** Meglévő, nem üres mappát, fájlt és symlinket nem ír
  felül; ha a mappában már van `config.json` (meglévő szerver), a mappa megadása után azonnal megáll, további kérdés
  nélkül.
* **Ideiglenes mappa:** a célmappa mellett egy rejtett `.<név>.setup-<véletlen>` mappába épít, és a végén
  átnevezi. Átnevezés előtt a célt újra ellenőrzi (a kérdések alatt megváltozhatott). Hiba esetén **csak ezt a saját
  ideiglenes mappát** törli (symlinket nem követ); a célmappában és azon kívül semmit nem töröl. Az általa
  létrehozott szülőmappák üresen megmaradnak.
* **Csak meglévő függvényeket hív**, ebben a sorrendben: `init`, `org init`, `staff add` (72 órás kód), `staff role
  admin`. Mivel a cégkulcs előbb jön létre, az admin kódja már `v2`, és hordozza a cégkulcs ujjlenyomatát. Új
  szerveroldali állapot nincs.
* **Kiírás a végén:** a szerver pinje(i), a cégkulcs ujjlenyomata, az admin egyszer használatos kódja (figyelmeztetés:
  egyszer használható, de a terminál görgetési előzményében és a munkamenet naplójában megmarad, használat után
  töröld a képernyőt), a következő lépések (`org devices`, majd `org approve "NÉV" --fingerprint …` az admin eszközén
  látható ujjlenyomattal), a tűzfal parancsa (csak a gépen megtalált eszközhöz, és nem futtatja; `sudo`-t, systemd-t
  nem feltételez), az indítás parancsa. Utoljára az **emlékeztető**: az `org.key.json`-t és a jelszavát most, offline
  mentsd el, egymástól külön (pl. a fájl USB-kulcson egy széfben, a jelszó máshol leírva). **Ha bármelyik elvész,
  nincs helyreállítás:** új eszköz nem hagyható jóvá, és a céget elölről kell felépíteni.
* Végül megkérdezi, indítsa-e most a szervert (alapból nem).

### A jelszó kezelése a varázslóban
* Rejtetten kéri (`rpassword`), **kétszer**; a második kérés csak akkor jön, ha az első megfelel a
  `check_admin_password_strength` szabályának (16+ karakter, 80 bit, nem ismétlődő; lent, „A cégkulcs helye”). Gyenge
  vagy nem egyező jelszó után elölről kéri, háromszori hiba után megáll, és a mappa nem jön létre.
* A varázsló a jelszót **semmilyen kimenetben nem mutatja**: nincs parancssorban, az összefoglalóban csak „set (not
  shown)” áll, hibaüzenetbe és fájlba nem kerül (a cégkulcs-fájlban csak a jelszóval titkosított kulcs van). Ezt a
  tesztek a teljes futásra, a megszakításra, az elfogyó bemenetre és a nem egyező megerősítésre is ellenőrzik.
* `Zeroizing`-ben él, a legutolsó kérdésként kéri, érték szerint adja tovább, és közvetlenül az `org init` után
  törli; megszakításkor és hibánál a visszatéréskor törlődik.
* **Korlát:** az `rpassword` belső puffere és a `check_*` jelszó-ellenőrző függvények `Vec<char>` másolata **nem
  törlődik** (zeroize) a memóriából. Ezek meglévő függvények, a varázsló nem módosítja őket.

## Az admin felületen
* **Add and create code**: név + a kód érvényessége (óra). A kód egy ablakban jelenik meg, **csak egyszer**;
  adj át egy megbízható csatornán (személyesen, telefonon, belső chaten). A csatornának bizalmasnak **és hitelesnek**
  is kell lennie: a kód hordozza a szerver címét és pinjét, így egy útközben megváltoztatott kód a támadó szerverére
  léptet be. Ezt itt az `org approve` előtti ujjlenyomat-egyeztetés kivédi (egy idegen eszköz ujjlenyomata nem egyezik
  a dolgozó programjában láthatóval), ezért azt soha ne hagyd ki.
* **New code**: új eszköz vagy pótlás (egy dolgozónak legfeljebb 5 eszköze lehet).
* **Disable / Enable**: a dolgozó összes eszköze letiltva (belépés, listázás, feltöltés is megszűnik; az adatok
  a lejáratig megmaradnak). A letiltott dolgozó nyitott kódjai is érvénytelenek.
* **Remove…**: végleges törlés, a postaládák és a bennük lévő fájlok is törlődnek.

## Parancssor
```
twobsecret-server --dir D staff list
twobsecret-server --dir D staff add "Kiss Anna" [--hours 72]
twobsecret-server --dir D staff code anna            # új eszköz
twobsecret-server --dir D staff import dolgozok.csv  # tömeges felvétel (3f-1, lent); alapból csak ellenőriz
twobsecret-server --dir D staff disable anna | enable anna
twobsecret-server --dir D staff remove anna
```
A dolgozó megadható teljes névvel, az azonosító elejével vagy egy egyértelmű névrészlettel.

## Biztonsági megjegyzések
* A kód csak hash-ként van a lemezen; elveszett kódot nem lehet visszanézni, csak újat kiadni.
* **Az admin felületnek nincs saját belépése:** aki a szerver adatkönyvtárába írhat, az rendszergazda. A
  könyvtár legyen csak a szerver üzemeltetőjéé (`chmod 700`). Hitelesített távoli admin: 3d (lent), a helyi
  admin ettől továbbra is mindenre jogosult.
* A nyilvántartást (`staff.json`) és a kódokat (`enroll.json`) egy `admin.lock` zárfájl védi a párhuzamos
  írás ellen (szerver, parancssor, felület); a megragadt zár 20 mp után magától megszűnik.
* A letiltás egy `disabled` jelzőfájl a postaláda mappájában; nem módosítja a `mailbox.json`-t.
* Az 1. fázis a **beléptetést és a hozzáférés-kezelést** oldja meg; a kollégák kulcsainak hitelesítését a 2. fázis
  (lent). Cégkulcs nélkül a partnerek közti kulcsmegerősítés ugyanaz, mint a személyes módban (meghívó + biztonsági szám).

---

# 2. fázis: cégkulcs, eszköztanúsítványok és aláírt cégkönyvtár

Kód: `src/org.rs` (közös formátumok és ellenőrzés), `src/server_org.rs` (szerver és admin műveletek),
`src/mailbox.rs` (kliens: rögzítés, szinkron, átállás), `src/staff_ui.rs` (admin felület), `src/server_ui.rs`
(kliens felület). Tesztek: `src/org.rs` egységtesztjei, valamint két végponttól-végpontig teszt a `src/mailbox.rs`-ben
(`org_claims_approval_certs_revocations_and_member_uploads`,
`org_directory_sync_multi_device_revocation_and_migration_with_real_keystore`). Fuzz cél: `fuzz/fuzz_targets/org_formats.rs`.

## Mire jó
Az admin minden dolgozói eszközt **egyszer jóváhagy**. Ekkor a cégkulcs aláír egy **eszköztanúsítványt**
(`OrgCert`), és az bekerül az aláírt **cégkönyvtárba**. A program ezután a kollégákat magától listázza, és
**név szerint** lehet nekik küldeni, meghívófájl nélkül. A névjegylistában ezek **[company]** jelölést kapnak:
a cég igazolta, hogy a kulcs azé a dolgozóé. A saját biztonsági szám-egyeztetés (*[verified]*) ettől független,
továbbra is elvégezhető.

## Beállítás (egyszer)
```bash
twobsecret-server --dir /srv/2bsecret org init      # cégkulcs, új admin jelszóval
```
vagy az admin felületen: *Organisation directory* → *Create organisation key*. Meglévő cégkulcsot a program soha nem
ír felül. A jelszót nem tárolja; **elvesztése esetén új eszköz nem hagyható jóvá, és a könyvtár nem írható újra alá**
(új cégkulcs kell, és minden dolgozónak új kód).

A cégkulcsot a dolgozói kódok kiadása **előtt** hozd létre. Cégkulcs után a dolgozói kód `v2` formátumú, és hordozza
a cégkulcs ujjlenyomatát. A dolgozó programja ezt rögzíti, és csak az ezzel aláírt könyvtárat fogadja el. A cégkulcs
előtt csatlakozott eszközök átállását lásd lent, az „1. fázisú eszközök átállása” részben.

## Egy dolgozó jóváhagyása
1. A dolgozó a kóddal csatlakozik. Ha a mesterjelszó meg van adva, a program az identitását **magától beküldi**
   (különben: *Send my identity for approval*). Az igénylést a dolgozó identitáskulcsa írja alá, és a postaládához
   van kötve (`IdentityClaim`). A szerver csak aktív dolgozótól fogadja el.
2. Az admin felületen az eszköz *waiting for approval* állapotú. *Approve…* → a dolgozó **felolvassa** a programjában
   látható ujjlenyomatot (személyesen vagy telefonon). Csak teljes egyezésnél nyomd meg: *It matches: approve*.
   Ha a megjelenítés óta más identitás érkezett, a jóváhagyás elmarad.
3. A jóváhagyás után a program azonnal kiadja a tanúsítványt, és újra aláírja a könyvtárat. A kollégák programja
   15 percenként magától frissít, vagy kézzel: *Update company directory*.

Parancssorból:
```bash
twobsecret-server --dir D org devices                                  # eszközök és ujjlenyomatok
twobsecret-server --dir D org approve "Kiss Anna" --fingerprint "1a2b 3c4d …"   # a dolgozó felolvasta
twobsecret-server --dir D org certs                                    # tanúsítványok és visszavonási lista
twobsecret-server --dir D org revoke 1a2b3c4d                          # egy eszköz visszavonása
twobsecret-server --dir D org status
twobsecret-server --dir D org publish                                  # újraaláírás
```
A jelszót a parancsok `--password-file FÁJL`-ból (első sor), a `TWOBSECRET_ORG_PASSWORD_FILE` változóból vagy
bekérve olvassák, **soha nem parancssori argumentumból**. Az admin felület a jelszót 5 perc tétlenség után törli
a memóriából.

## Mi van a könyvtárban
* **Eszköztanúsítvány (`OrgCert v1`):** szervezet (`org_id`), dolgozó, megjelenített név, eszköz (a postaláda
  azonosítója), sorszám, `not_before`/`not_after`, szerepkör (`member` vagy `admin`), valamint az eszköz teljes
  nyilvános kulcscsomagja és ujjlenyomata. **12 hónapig érvényes.** Az újraaláírás az utolsó 30 napban újat ad ki.
  Most minden tanúsítvány `member`; az `admin` szerepkört a 3. fázis házirendjei használják majd.
* **Visszavonási lista:** sorszám, eszköz, ujjlenyomat, ok (`disabled`, `removed`, `revoked`, `key-changed`,
  `superseded`) és időpont. Egy bejegyzés a visszavont tanúsítvány lejártáig marad a listában.
* **Gyökérkulcs-lista:** a könyvtár felsorolja az érvényes cégkulcsokat (legalább 1, legfeljebb 4, `MAX_ROOTS`).
  Mindegyik tanúsítvány megnevezi az aláíró gyökerét (`root_fp`).
* **A könyvtár egészét** a cégkulcs hibrid aláírása (Ed25519 **és** ML-DSA-65) védi, tartományelválasztással
  (`2BSecret-OrgSnapshot-v1`, illetve tanúsítványoknál `2BSecret-OrgCert-v1`). A változatszám szigorúan nő.

## Karbantartás
* **Letiltás, engedélyezés, törlés után** írd újra alá a könyvtárat (*Re-sign directory* / `org publish`). Amíg nincs
  újra aláírva, az admin felület „aláírásra vár” listában mutatja a változásokat. A letiltott dolgozó küldési és
  fogadási joga a jelszó nélkül is **azonnal** megszűnik a szerveren. Az újraaláírás a tanúsítványát a visszavonási
  listára teszi, és frissíti a kollégák névjegylistáját.
* **Elveszett vagy lecserélt eszköz:** *Revoke device…* / `org revoke`. A dolgozó többi eszköze érintetlen marad.
* **Legalább hetente** írd újra alá a könyvtárat, akkor is, ha nem változott semmi (lásd: elavulás).
* Ha egy dolgozó újratelepíti a programot (új identitás), az eszköze **KEY CHANGED** állapotú, és a jóváhagyásig
  kimarad a könyvtárból. Csak akkor hagyd jóvá, ha ő megerősíti az újratelepítést.

## Elavulás: figyelmeztetés, nem elutasítás
A könyvtár legnagyobb kora (`max_age_secs`) alapból **7 nap**. Ennél régebbi könyvtár esetén a program:
* **figyelmeztet** (a Server fülön és a kolléga-választónál), és
* **kolléga címzettnek csak kifejezett megerősítéssel küld** (*Send anyway*), mert egy nemrég eltávolított vagy
  visszavont kolléga még szerepelhet benne.

Az elavult könyvtárat a program **nem utasítja el**: a névjegyek megmaradnak, a fogadás működik. Elutasítás csak
akkor van, ha a könyvtár sérült, hamis, idegen kulccsal aláírt, a jövőre van keltezve (1 nap tűrés felett), vagy
nem újabb a már elfogadottnál. A lejárt tanúsítványú eszköz egyszerűen kimarad a listából.

## Vállalati mód a kliensben
* **Névkeresés:** a Server fülön a *Find a colleague* mezőben. Egy személy kiválasztása az összes érvényes eszközét
  kijelöli, és a küldő saját többi eszközét is, hogy a fájl ott is olvasható legyen.
* **Ismeretlen feladó:** ha az eszközön van céges állapot (`org.json`), az ismeretlen feladótól jött fájlt a program
  **nem nyitja meg** (*Refused: unknown sender*). Megnyitja viszont a cégkönyvtárban szereplő kollégák és a
  kézzel felvett névjegyek fájljait. A parancssori `decrypt` is így működik:
  vállalati módban a `--allow-unknown` kapcsoló hibát ad, és a fájl nem nyílik meg.
* **Küldés kollégának:** meghívótoken helyett a saját postaláda-belépéssel (üres token + tulajdonosi hitelesítés).
  A szerver ellenőrzi, hogy a feladó és a címzett is aktív dolgozó. A napi korlátok kollégánként külön számolódnak.
  A külső vendégek a meglévő tokenes feltöltéssel továbbra is küldhetnek.
* **Helyi állapot:** a rögzített gyökér(ek), az elfogadott változatszám és a saját tanúsítvány az `org.json`-ban van.
  Ezt a fájlt az OS-kulcstárhoz kötött pecsét védi (`ORG_SEAL_DOMAIN`), ahogy a névjegylistát is. Kézzel módosított
  vagy pecsét nélküli `org.json` hiba (fail closed). Ilyenkor a *Forget company directory…* gombbal lehet újrakezdeni.

## 1. fázisú eszközök átállása (TOFU)
Az ujjlenyomat nélküli (`v1`) kóddal csatlakozott eszköz a frissítés után **egyszer** megkérdezi a szervert, van-e
cégkulcs (`adopt_server_org`). Ha van, a program **a szervertől kapott cégkulcsot rögzíti első használatkor** (TOFU,
`pin_source = server`), majd magától beküldi az identitást jóváhagyásra.

**Ez gyengébb, mint a kódból rögzített kulcs.** A kódba ágyazott ujjlenyomat a kód bizalmas csatornáján érkezik.
Itt viszont egy már az átálláskor feltört szerver a saját kulcsát adhatja át, és onnantól hamis könyvtárat írhatna
alá. Ezért a program az ilyen eszközön tartósan kiírja: *„This organisation key came from the server, not from a
company enrolment code. Compare it with your administrator…”*.

**Az admin teendője:** minden átállt eszköz tulajdonosával egyeztesse a cégkulcs ujjlenyomatát (`org status`, illetve
az admin felület mutatja), személyesen vagy telefonon. Eltérés esetén a dolgozó nyomja meg a *Forget company
directory…* gombot, és új (`v2`) kóddal csatlakozzon. Aki ezt a kockázatot nem vállalja, adjon minden régi eszköznek
új kódot.

## Biztonsági tulajdonságok
* **A cégkulcs** hibrid (Ed25519 + ML-DSA-65), az `org.key.json` fájlban, Argon2id + AES-256-GCM-SIV-vel titkosítva az
  admin jelszóval. A futó szerver nem oldja fel: egy feltört szerver a jelszó nélkül **nem tud hamis kollégát
  igazolni**. (Aki a jelszót is megszerzi, például billentyűfigyelővel az admin gépén, az igen.)
* **A cégkulcs rögzítése:** a kliens a `v2` csatlakozási kódból kapott ujjlenyomatot jegyzi meg, és idegen kulccsal
  aláírt könyvtárat elutasít. A kód ezért ugyanolyan bizalmas csatornán menjen, mint eddig. Kivétel az 1. fázisú
  eszközök TOFU-átállása (lásd fent).
* **Igénylés:** a dolgozó identitáskulcsa aláírja, hogy a postaláda hozzá tartozik, és a postaláda-kulccsal (MAK)
  belépve küldi be. Az admin a jóváhagyáskor a pontos ujjlenyomatot erősíti meg.
* **Könyvtár:** minden tanúsítvány és a teljes könyvtár is aláírt. Mindkét aláírás kell; egy félig érvényes
  aláírás hiba. A változatszám monoton: a kliens a régebbit vagy ugyanazt nem fogadja el (visszajátszás ellen).
  Ismétlődő eszköz, ujjlenyomat vagy sorszám, illetve érvényesként listázott visszavont tanúsítvány esetén a kliens
  a teljes könyvtárat elutasítja. Hiba esetén a kliens semmit nem változtat. **A szerver visszatarthatja a könyvtárat,
  de nem hamisíthatja.** A visszatartás ellen az elavulás-figyelmeztetés véd.
* **Tagsági küldés:** a letiltott dolgozó jogai a szerveren azonnal megszűnnek, az újraaláírás előtt is.
* **Visszavont címzett (2026-12-15):** akit az aláírt könyvtár visszavonási listája tartalmaz (letiltott vagy
  eltávolított dolgozó, visszavont eszköz), és nincs érvényes tanúsítványa, az a küldésnél kimarad: nem kap
  bejegyzést a fájlban (v6/v7/v8), és feltöltést sem. Ez akkor is így van, ha egy korábbi névjegylistából került
  a címzettek közé. A küldési jelentés név és ok szerint mutatja („NOT sent to Nagy Béla (disabled)”), az eredeti
  fájl ilyenkor nem törlődik, a választóban pedig nem jelölhető ki. Ha senki nem marad, semmi nem titkosítódik.
  A helyben importált visszavonás (a címzett maga vonta vissza az identitását) ennél szigorúbb: a teljes küldés
  hibával áll le, és a hiba megnevezi az identitást (`mailbox::org_withdrawn_fingerprints`, `ensure_none_revoked`).
* **Zero-trust határ:** a [company] jelölés azt jelenti, hogy **a cég adminja** igazolta a kulcsot. Aki a céges
  adminban sem bízik meg, egyeztesse a biztonsági számot is (*[verified]*).
* A könyvtár neveket tartalmaz: csak aktív dolgozó töltheti le, kívülálló postaláda nem.

## Régebbi szerver
A szerver a `Ping` válaszában bejelenti a képességeit (`caps`, a cégkönyvtárhoz `org-v1`). A kliens a céges műveletek
előtt ezt nézi meg. Régebbi, képességeket nem jelentő szervernél az 1. fázisú átállás csendben kimarad. A szinkron
és az identitás beküldése érthető hibát ad („a szerver régebbi verziót futtat”), és a kliens ismeretlen műveletet
nem küld.

## Gyökérkulcs-váltás (formátum kész, eszköz a 4. fázisban)
A formátum és a kliens **már most** több gyökeret kezel. A kliens horgonya ujjlenyomat-lista. Egy, a rögzített
gyökérrel aláírt könyvtár új gyökeret vehet fel a listájába (keresztaláírás). Az új gyökér tanúsítványai érvényesek,
és a kliens horgonya a következő szinkronnál a könyvtár gyökérlistájára frissül. Ezt a `src/org.rs` egy egységtesztje
ellenőrzi.

**Ami hiányzik (4. fázis):** a szerveroldali eszköz. Ez egy második gyökérkulcs-fájl, egy parancs, amely a könyvtárat
a régi és az új kulccsal is aláírja, és egy átmeneti időszak kezelése. Addig a gyakorlatban: új cégkulcs = minden
eszköz újra csatlakozik.

## Nem része a 2. fázisnak
* TOTP-belépés, házirendek (pl. állítható `max_directory_age`), csoportok, távoli admin (3. fázis).
* Napló, céges helyreállítási kulcs, passkey, gyökérkulcs-váltás eszköze (4. fázis).
* A `DirGet` (egy dolgozó tanúsítványai) a kliensben megvan (`fetch_staff_certs`, tesztelt), de a felület
  **szándékosan nem használja**. Ugyanabból a kiadott könyvtárból szolgál ki, mint a teljes szinkron, és a helyi
  visszavonási listával ellenőriz, ezért a 15 percenkénti szinkronhoz képest nem ad frissebb vagy biztonságosabb
  adatot. Nagy cégnél (3e, csoportok) lehet hasznos, ha a teljes könyvtár letöltése túl drága.
* Delegált kiadókulcs („gyors mód”): szándékosan nincs. A roadmap is csak opcióként említi, mert a szerver feltörése
  ilyenkor hamis identitást adhatna ki.

---

# 3. fázis, 3a: kétlépcsős belépés (TOTP) a szerver felé

Kód: `src/totp.rs` (algoritmus, rekordformátum), `src/server_twofa.rs` (szerver), `src/mailbox.rs` (kliens),
`src/server_ui.rs` és `src/staff_ui.rs` (felületek). Tesztek: RFC 6238 tesztvektorok a `src/totp.rs`-ben, két
végponttól-végpontig teszt a `src/mailbox.rs`-ben. Fuzz cél: `fuzz/fuzz_targets/totp_formats.rs`.

## Mire jó, és mire nem
Egy ellopott eszköz (a postaláda-kulcs) önmagában ne legyen elég a szerverhez: a dolgozónak egy hitelesítő-alkalmazás
kódja is kell. **A TOTP a szerver felé azonosít, a helyi privát kulcsot nem védi**; azt a 3b (PIN) fogja.

## Bekapcsolás
* Admin felület: *Require two-factor login* jelölőnégyzet; parancssor: `staff totp require on|off [--yes]`.
* **Figyelmeztetés a régi kliensekről (bekapcsoláskor):** a 0.8.x kliensek ezután nem érik el a postaládájukat, és csak
  általános hibakódot kapnak (`[totp_required]`); előbb mindenki frissítsen 0.9.0-ra. A parancssor kiírja, és
  megerősítést kér (terminálon kérdez; nem interaktív bemenetnél `--yes` nélkül hibával áll meg, és nem változik
  semmi); a helyi panel a jelölőnégyzet után külön megerősítő gombot mutat. A szöveg közös
  (`server::twofa::OLD_CLIENTS_TOTP_WARNING`). A kikapcsolás nem kérdez. Távoli művelet erre nincs (3d: csak helyben).
* A kapcsoló egy jelzőfájl (`totp/required`), a futó szerver újraindítás nélkül látja.
* Kötelező TOTP mellett a **dolgozói** postaládák tulajdonosi műveletei (lista, letöltés, törlés, tokenek, előkulcsok,
  céges műveletek) és a **tagsági feltöltések** csak érvényes TOTP-munkamenettel mennek; addig a szerver
  `totp_required` hibát ad. A személyes módú (nem dolgozói) postaládákat és a vendégek tokenes feltöltését nem érinti.

## A dolgozó oldalán
1. A Server fülön megjelenik a *Two-factor login* blokk: *Set up two-factor login*. A program megmutatja a kulcsot
   (base32) és egy `otpauth://` hivatkozást; QR-kód nincs. A kulcsot a hitelesítő-alkalmazásba kell beírni.
2. Az első kód beírása megerősíti a beállítást, és el is indítja a munkamenetet.
3. A munkamenet **12 óráig** tart (abszolút, nem hosszabbodik), és **csak a memóriában** van: a program bezárása után
   új kód kell. Ha a szerver kódot kér, a program bekéri, a háttérellenőrzés addig szünetel.

## Paraméterek és védelem
* SHA-1, 30 mp, 6 számjegy, ±1 lépés tűrés. A kódokat **állandó idejű összehasonlítás** veti össze, és a tűrésablak
  mindhárom lépését mindig kiszámoljuk.
* **Visszajátszás ellen:** dolgozónként csak a legutóbb elfogadottnál nagyobb időlépés fogadható el, így egy kód
  másik eszközről sem használható kétszer. Egy már felhasznált jó kód külön választ kap (`totp_code_used`: „várd meg a
  következő kódot”), és nem számít hibás próbának. Az óraeltérést a ±1 lépés tűrés kezeli: ha egy kódot a +1 lépésből
  fogadtunk el, a következő lépés kódja ugyanúgy jó (teszt: `clock_skew_does_not_break_replay_protection`).
* **Ki próbálkozhat:** TOTP-kódot csak a dolgozó saját postaládakulcsával (MAK) hitelesített kapcsolat küldhet, a
  számláló a hitelesítés mögött van. Hitelesítetlen kapcsolat, más dolgozó vagy személyes postaláda rossz kódjai nem
  számítanak bele (teszt a `src/mailbox.rs`-ben).
* **Zárolás:** dolgozónként 5 hibás kód után 15 perc. Zárolt állapotban a szerver a kódot **meg sem nézi**, és jó
  vagy rossz kódra ugyanazt feleli (`rate_limited`), így a zárolás alatt beküldött kódokból nem derül ki semmi.
  Ehhez jön a meglévő IP-nkénti lassítás és tiltás. TOTP-t csak sikeres postaláda-belépés után lehet próbálni.
* **A titok tárolása:** `totp/<dolgozó>.json`, AES-256-GCM-SIV-vel titkosítva, a **szerver TLS-kulcsából HKDF-fel
  levezetett** kulccsal; a dolgozó azonosítója és a „generáció” az AAD része. A fájl a kulcs azonosítóját (`kid`) is
  tárolja: ha a szerverkulcs megváltozik (például új tanúsítvány új kulccsal), a program érthető hibát ad
  (`totp_reset_needed`), és a dolgozónak *Reset 2FA* kell. **Ezért a TLS-kulcs cseréje előtt számolj azzal, hogy
  minden dolgozónak újra be kell állítania a TOTP-t.**
* **A szerver munkamenet-jegyei** csak a szerver memóriájában vannak (hash, postaláda, generáció, lejárat): a
  szerver újraindítása után mindenkinek új kód kell. (A terv `sessions.json`-t írt; a memória szigorúbb.)

## Reset 2FA (elveszett telefon)
Admin felület: *Reset 2FA…*; parancssor: `staff totp reset NÉV`. A titok törlődik, és a futó szerveren lévő
munkamenetek is azonnal érvénytelenek. A dolgozó a következő belépéskor újra beállítja. **Csak a személyazonosság
ellenőrzése után** (személyesen vagy telefonon): a reset után az állítja be, aki először belép a dolgozó eszközével.
A dolgozó törlése a TOTP-titkát is törli.

## Régebbi szerver és kliens
A képesség neve `totp-v1` (a `Ping` válaszában). Régebbi szervernél a kliens nem mutat TOTP-blokkot, és nem küld
ismeretlen műveletet. A régebbi (0.8.x) kliens kötelező TOTP mellett a dolgozói műveleteknél általános hibát kap: a
kötelező TOTP bekapcsolása előtt frissíteni kell a klienseket.

---

# 3. fázis, 3b: helyi feloldás PIN-nel

Kód: `src/pin.rs`; felület: `src/ui.rs` (fejléc, Settings → *PIN unlock*). Tesztek: `src/pin.rs` (valódi kulcstárral),
`ui::tests::every_tab_renders_in_every_state`. Fuzz cél: `fuzz/fuzz_targets/pin_formats.rs`.

* **Hatókör:** vállalati módban a PIN az ajánlott napi feloldás (mesterjelszós feloldás után a program felajánlja,
  a fejlécben *Set up PIN…*). Személyes módban opcionális (Settings). PIN nélkül minden úgy működik, mint eddig.
* **Felépítés:** második burkolás az identitás titka körül (`pin_unlock.json`):
  `K_pin = HKDF-SHA256(Argon2id(PIN, só) ‖ bors, "2BSecret PIN unlock v1")`, AES-256-GCM-SIV, az AAD-ben az
  ujjlenyomat és a beállítás azonosítója (`wrap_id`). A bors 32 véletlen bájt, csak az OS-kulcstárban
  (`2bsecret` / `pin-pepper-<ujjlenyomat>`) vagy Windowson DPAPI-val védett fájlban (`pin_pepper.dpapi`).
  A mesterjelszós burkolás (`identity.json`) nem változik; a PIN beállításához és cseréjéhez a mesterjelszó kell.
* **PIN-szabály:** 6–12 számjegy; az ismételt számjegy, a növekvő és csökkenő sorozat és a rövid ismétlődő minta
  (`123456`, `000000`, `121212`, `123123`) tiltva. A 3c házirendje szigoríthat.
* **Számláló:** `pin_state.json`, a borsból képzett HMAC-kal; az OS-kulcstárban is (`pin-fails-<ujjlenyomat>`;
  Linuxon Secret Service, macOS-en Keychain, Windowson Hitelesítőadat-kezelő), a nagyobbik számít. Kulcstár nélküli
  buildben nincs tükör, ott a PIN nem használható (zárt hiba). A próba előtt nő, sikerre nullázódik. A fejléc és a Settings
  mutatja a hátralévő próbákat. Sérült vagy hamisított számláló: zárt hiba.
* **Zárolás:** 10 hibás PIN után a PIN-burok, a számláló és a bors törlődik; a kulcstár-tükör erre a beállításra
  kimerült értéket őriz (sírkő; a kikapcsolás is ezt teszi), így a fájlok régebbi példányának visszamásolása
  (Windowson a DPAPI-s borssal együtt) sem ad vissza próbákat. Új PIN új `wrap_id`-t kap. A mesterjelszóval tovább lehet lépni,
  és új PIN állítható be. Újra-beléptetés nem kell, mert a mesterjelszós burkolás mindig megvan.
* **Munkamenet:** a PIN-es feloldás egy kifejezett `UnlockedIdentity` objektumot ad (a titok `Zeroizing`-ban, az
  ujjlenyomathoz kötve); rejtett globális állapot nincs. A felület tartja a kezében, és `Credential::Unlocked`-ként adja
  át a `*_with` függvényeknek (visszafejtés, küldés, meghívó, előkulcsok, céges beküldés). A régi, jelszót váró
  nyilvános függvények változatlanok: üres jelszóval továbbra is hibát adnak (teszt). 15 perc tétlenség után (3c: a
  házirend `autolock_minutes` értéke) és kilépéskor a kulcs törlődik a memóriából; a beírt jelszavak a régi, 5 perces szabály
  szerint mennek. A **mesterjelszó cseréje, az identitás mentése és a visszavonási tanúsítvány** a mesterjelszót kéri.
* **Biztonsági modell:** `SECURITY.md` (bors nélkül a PIN értelmetlen; a kulcstárhoz hozzáférő helyi támadó ellen a
  számláló nem véd).

# 3. fázis, 3c: aláírt házirend (`OrgPolicy v1`)

Kód: `src/org_policy.rs` (`crate::org::policy`: formátum, ellenőrzés), `src/server_org.rs` (kiadás, `PolicyCache`),
`src/server.rs` (`PolicyGet`, kényszerítés), `src/mailbox.rs` (`sync_org_policy`, `EffectivePolicy`, `org.json` v2),
felület: `src/server_ui.rs` (*Company policy*), `src/staff_ui.rs` (admin), parancssor: `twobsecret-server org policy`.
Fuzz cél: `fuzz/fuzz_targets/policy_formats.rs`.

**A házirend becsületes klienseket köt, nem DLP.** Egy módosított vagy régi kliens a kliensoldali mezőket figyelmen
kívül hagyhatja; a szerveroldali mezőket a szerver minden kliensnél kényszeríti.

## Kiadás

* Parancssor: `twobsecret-server org policy set allow_guests=off max_directory_age_days=3`. Az első `set` a mostani
  (házirend nélküli) viselkedésből indul. Aláírás előtt kiírja a változásokat (az elsőnél minden mezőt), és
  megerősítést kér (`--yes` nélkül). Az admin jelszó a szokásos módon jön (bekérés, `--password-file`,
  `$TWOBSECRET_ORG_PASSWORD_FILE`), soha nem a parancssorból. `org policy` (vagy `org policy show`) megmutatja,
  melyik mezőt ki kényszeríti; az `org status` is jelzi a házirendet.
* Admin felület: *Company policy* → *Edit policy…* → *Review changes…* (összefoglaló és figyelmeztetések, például
  `fs_policy = required`, vendégek tiltása, `min_client_version`) → admin jelszó → *Sign policy*.
* A házirend **külön aláírt dokumentum** (`policy.json`), nem a v1 pillanatkép bővítése: a 0.8.5-ös kliensek a
  pillanatképet változatlanul olvassák. Saját tartományelválasztó (`2BSecret-OrgPolicy-v1`), saját, szigorúan növekvő
  változatszám. A `policy.version` fájl a valaha kiadott legnagyobb változatot őrzi, így a változatszám a
  `policy.json` törlése vagy sérülése után sem eshet vissza.
* **A könyvtár minden újraaláírása (`org publish`, jóváhagyás, visszavonás) a házirendet is újraaláírja** (új
  változat, friss kiadási idő, ugyanazok a mezők). Így a házirend ugyanúgy elavul, mint a könyvtár, és a kliensek
  figyelmeztetnek, ha a szerver egy újabbat visszatart. A `max_directory_age_days` a pillanatkép `max_age_secs`
  mezőjébe is bekerül, így a házirendet nem ismerő (0.8.5-ös) kliensek is ugyanakkor jeleznek. Érvénytelen
  `policy.json` mellett a könyvtár kiadása nem akad meg (a visszavonások fontosabbak); a házirend ilyenkor nem
  íródik újra, az admin felület és az `org status` hibát mutat.

## Mezők és kényszerítés

Minden mező kötelező, tartományellenőrzéssel; ismeretlen mező: elutasítás.

| Mező | Érték | Ki kényszeríti | Hatás |
|---|---|---|---|
| `allow_guests` | on/off | **szerver** | off: tokenes (vendég) feltöltés, előkulcs-kérés tokennel és új vendégtoken (`AddToken`) `policy_denied` hibával elutasítva, minden kliensverziónál: **a régi (0.8.x) kliensek tokenes feltöltése is azonnal megáll**, és csak általános hibakódot kapnak. Kikapcsoláskor a parancssor, a helyi és a távoli panel ugyanazt a figyelmeztetést írja ki (`org::policy::OLD_CLIENTS_GUESTS_WARNING`); a parancssor a szokásos megerősítést kéri (`--yes`), a panelek külön jelölőnégyzetet („I understand: older apps stop sending”), enélkül nincs aláírás, illetve közzététel. A tagsági (dolgozók közötti) feltöltést nem érinti. Nem számít hibás próbának. |
| `max_file_mb` | 1–16384 | **szerver** | Egy feltöltés legnagyobb mérete. A `config.json` `max_file_bytes` értékénél nem lehet nagyobb (a kisebbik érvényes). |
| `retention_days` | 1–365 | **szerver** | A kézbesített fájlok megőrzése. A `config.json` `retention_secs` értékénél nem lehet hosszabb (a rövidebbik érvényes). Rövidítéskor a régebbi üzenetek törlődnek (lásd lent). |
| `totp_every_hours` | 1–72 | **szerver** | A TOTP-munkamenet-jegy élettartama (alapból 12 óra). A `require_totp` kapcsoló továbbra is a `config.json`-ban van. |
| `min_client_version` | `x.y.z` (`0.0.0` = nincs) | kliens | Régebbi kliens figyelmeztet, és csak fogad (küldés elutasítva). |
| `unknown_sender` | refuse/warn | kliens | refuse: az ismeretlen feladó fájlja nem nyílik meg (felület és `decrypt --allow-unknown`). warn: figyelmeztetés után a dolgozó dönt. Házirend nélkül vállalati módban: refuse (2. fázis). |
| `fs_policy` | required/preferred | kliens | required: csak előkulccsal küld; preferred: az „Off” nem választható. A választó a lazább lehetőségeket nem mutatja, a küldő függvény is szigorít. |
| `unlock_min` | pin/keystore_only/master_password | kliens | master_password: a PIN-es feloldás és a PIN beállítása tiltva (a meglévő PIN megmarad, és újra működik, ha a házirend engedi). `keystore_only`: a kliens ezt a módot még nem kínálja, úgy viselkedik, mint a `pin`. |
| `autolock_minutes` | 1–240 | kliens | A feloldott identitás tétlenségi ideje; a beírt jelszavaké is, ha 5 percnél rövidebb. |
| `max_directory_age_days` | 1–30 | kliens | A könyvtár és a házirend ennyi nap után elavult (figyelmeztetés, nem elutasítás). A fix 7 napot váltja. |
| `secure_delete_original` | on/off | kliens | Az „eredeti biztonságos törlése” jelölő alapértéke (új házirend-változatnál átveszi; a dolgozó módosíthatja). |

## Fail closed, de nem kizáró

* **Kliens:** csak a rögzített gyökérrel ellenőrzött, szigorúan újabb (és a szerver által bejelentett változatú)
  házirendet fogadja el. Bármilyen hibánál (rossz aláírás, idegen gyökér, régebbi változat, tartományon kívüli vagy
  ismeretlen mező) a meglévő házirend marad, és a hiba megjegyződik (`policy_fault`, a felületen piros). Ha még nem
  volt érvényes házirend, a **szigorú alapérték** lép életbe (`PolicySettings::strict`, lent), amíg érvényes nem érkezik. Ha a szerver „nincs
  házirend”-et mond, a meglévő marad (korábbi hiba után a szigorú): a hiba miatt soha nem lazul. Sérült `org.json` vállalati
  módban szintén szigorú alapértéket ad. A fogadás és a mesterjelszós feloldás mindig működik.
* **Szerver:** a futó szerver a `policy.json`-t csak a saját gyökerével ellenőrizve veszi át (fájlváltozáskor
  újraolvasva). Érvénytelen, visszagörgetett (kisebb változatú) vagy eltűnt fájlnál az utolsó érvényes marad; ha még
  nem volt, a szigorú alapérték. A szerver a házirendet nem írja alá, és nem tud újat hamisítani.
* **Szigorú alapérték, mezőnként.** Két szabály: semmi nem lazább a házirend nélküli vállalati viselkedésnél, és
  **semmiből nem zár ki, ami már működik** (fogadás a vendégektől is, visszafejtés, küldés, mesterjelszós és PIN-es
  feloldás; adat nem törlődik). Tesztek: `org_policy_client_…` (Béla szigorú módban fogad, visszafejt, mesterjelszóval
  és PIN-nel felold, küld) és `org_policy_get_server_…` (érvénytelen házirenddel induló szerver a vendég- és a
  tagsági feltöltést is fogadja).

  | Mező | Szigorú érték | Miért |
  |---|---|---|
  | `min_client_version` | `0.0.0` | nem tiltja a küldést |
  | `unknown_sender` | refuse | a házirend nélküli vállalati mód is ezt teszi (2. fázis) |
  | `fs_policy` | preferred | az „Off” nem választható; az előkulcs nélküli címzettnek is elmegy (a `required` kizárná) |
  | `unlock_min` | pin | a PIN és a mesterjelszó is megy |
  | `autolock_minutes` | 5 | szigorúbb a beépített 15 percnél, de csak újrafeloldást kér |
  | `totp_every_hours` | 12 | a beépített érték |
  | `max_file_mb` | 16384 | vagyis a `config.json` értéke |
  | `retention_days` | 365 | vagyis a `config.json` értéke: a hiba miatt semmi nem törlődik |
  | `allow_guests` | on | a vendégektől érkező fájlok fogadása nem állhat meg |
  | `max_directory_age_days` | 7 | a beépített érték |
  | `secure_delete_original` | off | a hiba miatt nem töröl fájlt |

## Bővíthetőség (formátumváltozat)

* Minden mező kötelező, a törzset a kliens és a szerver szigorúan olvassa: **ismeretlen mező esetén az egész
  házirendet elutasítja** (nem hagyja figyelmen kívül), és az utolsó érvényes marad. Egy új mező tehát nem kerülhet
  csendben egy `v = 1` dokumentumba.
* A formátumot a `v` mező váltja. Az ellenőrzés sorrendje: aláírás (a pontos törzsbájtok fölött) → fejléc
  (`format`, `v`; csak ez a két mező, más mezőket itt nem néz) → törzs (szigorúan). Ismeretlen `v` esetén a hiba
  `UnsupportedPolicyVersion`: a kliens az utolsó érvényes házirendet tartja meg (ha nincs, a szigorú alapértéket),
  a felület frissítést javasol. A szerver ugyanígy az utolsó érvényeset tartja. Aláírás nélkül a fejlécet sem
  nézzük (egy hamis „v2” csak aláírási hiba).
* Egy jövőbeli `v = 2` bevezetésekor a régi kliensek a v1-et tartják meg. Ha a cég a régi klienseknek is szabályt
  akar adni, a szerver mellette v1-et is kiadhat (új művelet vagy új képesség, a mostani `PolicyGet` változatlan).

## Megőrzés rövidítése (`retention_days`)

* A rövidebb megőrzés **a már kézbesített, régebbi üzeneteket is törli**, a következő takarításnál (legfeljebb 5
  percen belül az aláírás után). Ez nem történhet csendben: a parancssor és az admin felület aláírás előtt kiírja,
  hány üzenet (és mennyi bájt) érintett (`server::files_expiring_with_retention`). A parancssorban `--yes` mellett
  ilyenkor `--delete-expired` is kell, különben elutasítja; az admin felületen külön jelölőnégyzet kell
  („Yes, delete these N message(s)”), anélkül az aláírás gomb nem aktív.

## Mit ír alá a cégkulcs

* `org policy set` / *Sign policy*: a házirendet, és ha a könyvtár már ki van adva, a könyvtárat is (hogy a
  pillanatkép elavulási ideje a házirendé legyen).
* `org publish`, `org approve`, `org revoke` / *Re-sign directory*, jóváhagyás, visszavonás: a könyvtárat **és** a
  házirendet (változatlan tartalommal, új változatszámmal, hogy a kliensek ne lássák elavultnak). Mindkét felület
  kimondja ezt az aláírás előtt. Érvénytelen házirendnél csak a könyvtár íródik alá, és ezt is kiírják.
* Minden aláíráshoz a cégkulcs jelszava kell; a futó szerver soha nem ír alá.

## Kliens

* Az automatikus szinkron (15 percenként) és az *Update company directory* a könyvtár után a házirendet is lekéri
  (`PolicyGet { since }`, képesség: `policy-v1`). A Server fül *Company policy* része mutatja az érvényes
  házirendet, melyik mezőt ki kényszeríti, az elavulást és a hibát.
* `org.json` `version 2` (új mezők: `policy_version`, `policy`, `policy_fault`), a pecsét alatt. Az 1-es állapotot a
  program betöltéskor átveszi; a következő mentés 2-esként írja. **Egyirányú:** egy 0.8.5-ös kliens a 2-es
  állapotot sérültnek látja (*Forget company directory* és új szinkron kell, ha valaki visszaáll).
* A *Forget company directory* a házirendet is elfelejti.

## Régebbi kliensek és szerverek

* 0.8.x kliensek: a pillanatkép formátuma nem változott, a `PolicyGet`-et nem hívják, a `Response` új mezője
  (`policy_version`) csak ennek a műveletnek a válaszában van. A szerveroldali mezők rájuk is vonatkoznak
  (`allow_guests = off` mellett a tokenes feltöltésük `policy_denied`, általános hibaként látszik).
* Régebbi szerver (`policy-v1` nélkül): a kliens nem küld `PolicyGet`-et; a meglévő házirend (ha volt) marad.


---

# 3. fázis, 3d-1: távoli admin (kapu, olvasó műveletek, a cégkulcs helye)

A jogosultsági mátrix: `docs/PHASE3D-PERMISSIONS.md` (jóváhagyva 2026-12-13). A 3d-1 a közös kaput, az olvasó
műveleteket, a távoli mód kapcsolóját és a cégkulcs áthelyezését adja. Módosító távoli művelet még nincs (3d-2), és
távoli módú panel sincs (3d-3): a hálózati admin most csak olvasni tud.

## Admin szerep

* `twobsecret-server --dir D staff role NÉV admin|member` (helyben), vagy a helyi panel *Make admin… / Make member…*
  gombja. Az admin a listában `ADMIN` jelölést kap.
* Admin **két forrásból, ÉS kapcsolattal**: a `staff.json` `role` mezője ÉS az eszköz érvényes, `admin` szerepű
  tanúsítványa a kiadott könyvtárban. **Előléptetés:** a következő könyvtár-aláírás (`org publish`) új, `admin`
  szerepű tanúsítványt ad (a régi visszavonva; a függő változás `role: admin`). **Lefokozás:** a `staff.json`
  átírása azonnal hat, aláírás nélkül is; a tanúsítvány a következő aláírásnál lesz `member`.
* A `staff.json`-ba kézzel beírt `admin` szerep tanúsítvány nélkül semmit nem ad.

## A cégkulcs helye

* Új cégkulcs (`org init`, panel), jelszócsere és export: **erős admin jelszó** kell (a mesterjelszó szabályai, plusz
  legalább 16 karakter, 80 bit becsült entrópia; nem ismétlődő blokk, és nem gyakori szó vagy billentyűsor csak
  számjegyekkel, jelekkel kiegészítve, pl. `passwordpassword1`, `Password123456!!`). Ez heurisztika, nem teljes
  erősségbecslés. Gyengébb jelszavú meglévő kulcs helyben működik.
* `org key export --out FÁJL`: a titkosított kulcsfájl másolata (0600, meglévő fájlt nem ír felül, visszaolvasva
  ellenőrzi). Közben megírja az `org.pub.json`-t (a nyilvános felet).
* `org key remove-from-server --exported FÁJL`: törli az `org.key.json`-t, csak ha a FÁJL ugyanaz a kulcs és a jelszóval
  nyílik. Ezután a szerver az `org.pub.json`-ból ellenőriz; ha mindkét fájl megvan és eltér: hiba (fail closed).
  SSD-n és copy-on-write fájlrendszeren a régi bájtok a lemezen maradhatnak; a kulcsot az admin jelszó védi.
* `org key passwd [--org-key FÁJL] [--new-password-file FÁJL]`: jelszócsere (ugyanaz a kulcs, új só és burok). A
  kulcs többi másolata a régi jelszóval nyílik tovább: törölni kell őket.
* Kulcs nélkül az aláíró parancsok `--org-key FÁJL`-lal mennek (`org publish|approve|revoke|policy set`), a helyi
  panelen pedig megjelenik az *Organisation key file* mező.

## Távoli mód

* `twobsecret-server admin remote on|off|status` (csak helyben). Bekapcsolni csak akkor lehet, ha van cégkulcs és az
  **nincs a szerveren**; a futó szerver minden kérésnél újra nézi (ha a kulcs visszakerül: `admin_disabled`).
* Képesség: `admin-v1`. Műveletek (3d-1, csak olvasás, érvényes TOTP-munkamenet kell): `AdminStaffList`,
  `AdminDevices` (ujjlenyomatok, tanúsítványok szereppel, a könyvtár állapota), `AdminPolicyGet` (az aláírt
  `policy.json` szövege és a legnagyobb kiadott változat; a panel a saját horgonyával ellenőrzi),
  `AdminRetentionPreview { retention_days }` (csak darabszám és bájt).
* A kapu sorrendje: belépés → aktív dolgozó → admin (`staff.json` ÉS tanúsítvány) → TOTP-munkamenet → távoli mód →
  kvóta (120 kérés / 10 perc adminonként). Az első négy bármelyike hiányzik: mindig `unauthorized`, hibás próbának
  számít. Az `admin_disabled` csak ezek után jön, így egy nem-admin azt sem tudja meg, be van-e kapcsolva a mód.
* A TOTP-munkamenetet az admin kapu akkor is kéri, ha a TOTP nem kötelező a cégnél, és a titok generációjához köti:
  egy közben visszaállított 2FA a nyitott kapcsolatot és a jegyet is érvényteleníti.
* **Napló nincs:** az `admin-counters.json` csak műveletenkénti darabszámot tárol (`ok`, `denied`, `rate_limited`) és a
  számlálás kezdőnapját; név, azonosító, postaláda, IP-cím, időpont nincs benne. Az `admin remote status` kiírja.

---

# 3. fázis, 3d-2: módosító távoli műveletek

A mátrix (`docs/PHASE3D-PERMISSIONS.md`) szerint. A hálózati admin most már módosíthat, de **aláírni továbbra is csak a
cégkulccsal, az admin gépén** lehet: a szerver kész, aláírt dokumentumot kap, és ugyanúgy ellenőrzi, mint egy kliens,
plusz a saját állapotával. A távoli módú panel a 3d-3-ban jön; addig ezeket a műveleteket a protokoll és a tesztek
használják.

## Műveletek és TOTP-szintek

| Művelet | Szint | Megjegyzés |
|---|---|---|
| `AdminPublishInputs` | J | az aláíráshoz kellő adatok (kiadott könyvtár és házirend, eszközök igénylései; titok nincs benne) |
| `AdminStaffAdd { name, hours }` | S | válasz: a kód (csak itt látszik); ismétlődő név: `admin_exists` |
| `AdminStaffCode { staff_id, hours }` | S | a dolgozó korábbi, fel nem használt kódjai érvénytelenek; letiltott célnak nincs kód (`admin_target_disabled`), legfeljebb 5 eszköz |
| `AdminApprove { mailbox_id, fingerprint }` | S | csak rögzíti; ha az eszköz azóta más identitást küldött: `admin_stale` |
| `AdminStaffSetDisabled { …, disabled }` | Ú | a letiltás sebességkorlátos, a visszaengedés nem |
| `AdminStaffRemove` | Ú | csak letiltott dolgozót (`admin_not_disabled`); sebességkorlátos |
| `AdminStaffSetRole { role }` | Ú | a lefokozás azonnal hat, az előléptetés a következő aláírt közzététellel |
| `Admin2faReset` | Ú | a cél jegyei és (kötelező TOTP mellett) nyitott kapcsolatai is megszűnnek |
| `AdminPublishDirectory` (test: aláírt könyvtár + újraaláírt házirend) | Ú | lent |
| `AdminPublishPolicy { delete_expired }` (test: aláírt házirend + újraaláírt könyvtár) | Ú | lent |

* **J**: érvényes TOTP-munkamenet. **S**: a kódot 5 percen belül adta meg (a jegy is viszi ezt az időpontot, egy új
  kapcsolaton nem frissül); régebbi: `totp_required`. **Ú**: a kérés maga visz egy új kódot (`totp_code`), a szerver
  elhasználja; ugyanaz a kód másodszor `totp_code_used`, rossz kód hibás próba (5 után zárolás). Egy sikeres Ú kód a
  kapcsolatot 5 percre frissé teszi.
* **Önmagán** egy admin távolról nem tilthatja le, nem törölheti, nem fokozhatja le magát, és a saját 2FA-ját sem
  állíthatja vissza (`admin_self`; helyben igen). Az **utolsó aktív admint** nem lehet letiltani, törölni, lefokozni
  (`admin_last`). Mivel a hívó maga is aktív admin, ez távolról csak párhuzamos helyi módosításnál fordulhat elő; a
  feltétel a zár (`admin.lock`) alatt mélységi védelemként fut.
* **Sebességkorlát** (a 120 / 10 perces kvótán felül): letiltás és törlés együtt adminonként 5 / óra, a szerveren
  összesen 10 / 24 óra (`admin_rate_limited`). Csak a sikeres művelet számít; a helyi panelt nem érinti. Memóriában
  van: a szerver újraindítása nullázza (egy ellopott admin eszköz nem tudja újraindítani a szervert).
* **Idempotencia:** minden módosító kérés visz egy `request_id`-t (32 hex, a panel választja). Ha ugyanaz az admin
  ugyanazt a kérést ugyanazzal az azonosítóval újraküldi (pl. megszakadt kapcsolat után, akár másik kapcsolaton),
  10 percig a kész választ kapja, a művelet nem fut le még egyszer, és a kódot sem kéri újra. Ugyanaz az azonosító
  más tartalommal vagy még futó kéréssel: `admin_request_reused`. Csak a sikeres válasz tárolódik (memóriában; az
  `AdminStaffAdd` válasza a kódot is tartalmazza, ez a lejáratig a szerver memóriájában marad).
* **Számláló:** a műveletek új nevekkel kerülnek az `admin-counters.json`-ba (`staff_add`, `staff_code`, `approve`,
  `staff_disable`, `staff_enable`, `staff_remove`, `staff_role`, `totp_reset`, `publish_inputs`, `publish_directory`,
  `publish_policy`), ugyanazzal a három mezővel. Az idempotens ismétlés nem számít újra.

## Aláírt dokumentumok fogadása

A panel az `AdminPublishInputs` válaszából **ugyanazzal a tervezővel** készíti a könyvtárat, mint a helyi panel és a
parancssor (`server::org::build_publication`: a tervezés tiszta függvény lett, a helyi aláírás is ezen megy át).
Távolról a panel szigorú: ha a kiadott könyvtár nem a saját cégkulcsával ellenőrizhető, nem kezd tiszta lappal, hanem
hibát ad (különben egy rosszindulatú szerver a visszavonások eldobására vehetné rá).

A szerver elutasítja (`admin_document_rejected`, a fájlok nem változnak), ha:

* az aláírás nem a cégkulcsé, a szervezet más, a könyvtárban nem pontosan ez az egy gyökér szerepel;
* a változat nem nagyobb a mostaninál (könyvtár) vagy a valaha kiadottnál (házirend, `policy.version`): visszagörgetés
  és visszajátszás ellen;
* a dokumentum egy óránál régebben készült, vagy lejárt tanúsítványt tartalmaz;
* a könyvtár lejárati ideje nem a házirendé;
* egy megtartott tanúsítvány nem bájtra azonos a mostanival, vagy egy új sorszáma nem nagyobb minden eddiginél;
* a visszavonási lista rövidül (csak lejárt elem eshet ki), ismeretlen sorszámot von vissza, vagy egy most érvényes
  tanúsítvány kimarad anélkül, hogy visszavonnák;
* `AdminPublishDirectory`: a házirend nincs újraaláírva (ha van érvényes), vagy a beállításai eltérnek a mostanitól
  (beállítást csak az `AdminPublishPolicy` változtathat).

`admin_stale`, ha egy tanúsítvány nem egyezik a szerver állapotával: nem aktív dolgozó, nem jóváhagyott eszköz, más
ujjlenyomat, más név vagy szerep, mint a `staff.json`-ban. A panel ilyenkor frissít és újra aláír.

`AdminPublishPolicy`: ha van kiadott könyvtár, annak újraaláírt változata is kell (a lejárati idő kövesse a házirendet).
Ha a megőrzés miatt tárolt üzenet törlődne, `delete_expired = true` nélkül `admin_confirm_required`.

## Ami nem változott

* A helyi panel és a parancssor (`--dir`) továbbra is „root”: TOTP és sebességkorlát nélkül.
* A TOTP kötelezővé tétele, a saját 2FA visszaállítása, `org init`, `org key …`, `admin remote on|off`, `delete-mailbox`,
  vendégkód, szerverbeállítások: csak helyben.
* Napló továbbra sincs (4. fázis); csak a névtelen számláló.

---

# 3. fázis, 3d-3: távoli admin panel

`twobsecret-admin --server [--device-dir MAPPA]`: az admin a **saját gépéről, a saját dolgozói eszközével** kezeli a
cég szerverét; a szerver adatkönyvtára nem kell hozzá. A jogosultságot a szerver kapuja dönti el (3d-1, 3d-2), a
panel csak kényelmi réteg: amit a kapu nem enged, azt a panel sem tudja megkerülni. A `--device-dir` alapértéke az
alkalmazás eszközmappája (ugyanaz, mint a `twobsecret`-é). A helyi panel (`--dir`) változatlan.

## Előfeltételek

* Az admin eszköze vállalati módban van (rögzített cégkulcs-ujjlenyomat), admin a `staff.json`-ban ÉS az aláírt
  tanúsítványában, és a kétlépcsős belépése be van állítva (a `twobsecret` *Server* fülén).
* A szerveren `admin remote on`, és a titkos cégkulcs nincs a szerveren (`org key export`, majd
  `org key remove-from-server`). A kiexportált kulcsfájl az admin gépén van.

## Kapcsolat és munkamenet

* A cím és a **rögzített szerverkulcs az eszköz profiljából** jön (`server.json`), ezért a panel nem kér címet:
  külön megadott cím a rögzítést kerülhetné meg. Eltérés a tervtől (`--server CÍM`). A TLS-kézfogás minden kérésnél
  ellenőrzi a kulcsot; eltérésnél a kapcsolat megszakad, mielőtt bármi elmenne.
* Minden művelet új kapcsolat (MAK-belépés, majd a memóriában tartott TOTP-jegy). A panel tétlensége így nem szakít
  meg semmit, és a hálózati műveletek háttérszálon futnak (egyszerre egy).
* Indításkor a panel kódot kér (a munkamenethez); ugyanez a kód nyitja meg az 5 perces ablakot.
* Egy módosító kérés hálózati hibánál egyszer újra elmegy **ugyanazzal** a `request_id`-vel: a szerver a kész választ
  adja vissza, kétszer nem hajtja végre. A magas kockázatú műveletek azonosítója a megerősítő ablak megnyitásakor
  keletkezik.

## TOTP-szintek a felületen

* **Alacsony kockázat (S)**: új dolgozó, új kód, jóváhagyás. A panel kijelzi az 5 perces ablakot („Low-risk actions
  open: 4:12 left”); ha bezárult, a gombok tiltottak, és a kódmező („Open 5-minute window”) jelenik meg. Ha a szerver
  szerint lejárt (`totp_required`), a panel bezárja az ablakot és kódot kér.
* **Magas kockázat (Ú)**: letiltás és visszaengedés, törlés, szerepkör, 2FA-visszaállítás, könyvtár és házirend
  közzététele. Mindegyik megerősítő ablakot nyit, **külön mezővel az új kódnak**; a kód egyszer használható.

## Cégkulcs és aláírás

* A kulcsfájl és a jelszava a *Organisation key (only on this machine)* részben adható meg. A panel csak akkor oldja
  fel, ha a kulcs ujjlenyomata az eszközön rögzített cégkulcsé (idegen kulcs: hiba, mielőtt bármi aláíródna).
* **Kulcs nélkül nincs aláírás**: a *Sign and publish directory…* és a *Sign and review…* gomb tiltott, és a művelet
  maga is ellenőrzi.
* Hogy a kulcs **nincs a szerveren**, azt a szerver minden `Admin*` kérésnél ellenőrzi; ha mégis ott van (vagy a távoli
  mód ki van kapcsolva), `admin_disabled` jön, a panel letiltott állapotba vált, és minden titkot eldob. A fejléc
  „Key on the server: no (confirmed by the server with every request)” sora csak sikeres admin kérés után jelenik meg.
* Az aláírás **helyben** történik (`build_publication`, szigorú módban); a megerősítő ablak a változásokat mutatja
  (könyvtárnál eszközönként, házirendnél mezőnként), és csak az új kóddal küld. A házirend rövidebb megőrzése előtt
  a panel lekéri, hány üzenet törlődne, és kifejezett jelölés nélkül nem küld.
* A szerver házirendjét a panel a **saját horgonyával** ellenőrzi (rögzített gyökér; a szervezet a lepecsételt
  `org.json`-ból, ha még nincs, a házirendből, de az aláírásnak ekkor is a rögzített gyökértől kell jönnie).

## A rögzített cégkulcs és a megerősítés

A panel **soha nem rögzít** cégkulcsot, és nem ír az eszközmappába (`server.json`, `org.json`, pecsét, névjegyek):
a rögzítés a panel előtt, az eszköz csatlakozásakor történik. A fejléc mindig a **teljes ujjlenyomatot** és a
rögzítés **forrását** mutatja.

* **Kódból** (`pin_source = code`; a `v2` csatlakozási kód hozza, vagy a profilban van, ha még nincs `org.json`): a
  panel azonnal kapcsolódik, mint eddig.
* **Szervertől** (`pin_source = server`; az 1. fázisból átállt eszköz, TOFU): a panel induláskor a teljes
  ujjlenyomatot mutatja, és kéri, hogy az admin vesse össze az `org init` által kiírttal (vagy a szerveren az
  `org status` kimenetével). Jelölőnégyzet és *Confirm and connect* gomb; **előtte semmi nem megy a hálózatra**: a
  házirend és a könyvtár ellenőrzése, a kódkérés és a lista is erre az ujjlenyomatra támaszkodna. A háttérművelet-
  indító is elutasít minden műveletet megerősítés előtt (mélységi védelem).
* A megerősítés **csak az adott futásra** szól, és **minden indításkor újra kell**; semmi nem íródik. Választás és
  indok:
  * a „megerősítem és rögzítem” egy új forrásértéket (`admin-confirmed`) írna a lepecsételt `org.json`-ba; ezt a
    meglévő olvasó sérültnek tekinti (fail closed), így egy régebbi build ugyanazon az eszközön elveszítené a céges
    módot;
  * a főalkalmazás állandó figyelmeztetése (TOFU, az admin vesse össze) a dolgozó saját eszközéről szól; egy admin
    panelbeli kattintás ne tüntesse el csendben az eszköz egész bizalmi állapotát;
  * a panel „nem ír az eszközmappába” tulajdonsága így kivétel nélküli és egyszerűen tesztelhető;
  * a költség csekély: a távoli panelt ritkán indítják, és a sikeres kulcsfeloldás úgyis bizonyítja az egyezést (a
    kulcsfájl ujjlenyomatának a horgony egyik gyökerével kell egyeznie, különben a panel nem old fel).
* Aláírni továbbra is csak olyan kulccsal lehet, amelynek ujjlenyomata a horgony egyik gyökere (első szinkron előtt:
  a rögzített ujjlenyomat).
* A tartós „admin által megerősítve” állapot, ha kell, a főalkalmazásba való (külön döntés, nem része a 3d-3-nak).

Tesztek: megerősítés előtt egyetlen kapcsolat sem nyílik, semmilyen művelettel (kapcsolatszámláló); jelölés nélkül a
megerősítés sem megy; a forrás nem változik; valódi eszközmappán és kulcstárral a panel (idegen kulccsal sem) nem
ír semmit; kódból rögzített eszköz az eddigiek szerint azonnal kapcsolódik.

## Titkok a memóriában (legfeljebb 5 perc)

* A feloldott cégkulcs a feloldás után **5 perccel** eltűnik (nem tétlenségi, hanem abszolút idő), vele együtt az
  aláírt, de el nem küldött közzététel is.
* A beírt kulcsjelszó a feloldáskor azonnal törlődik a mezőből (hibánál is); a beírt, de nem használt jelszó 5 perc
  után törlődik. A kódok a küldéskor törlődnek. Minden `Zeroizing`.
* A TOTP-jegy a meglévő szabály szerint a memóriában van (12 óra vagy a házirend); a panel bezárásakor eldobja.

## Hibák

A kapu hibái érthető szöveget kapnak (`check_ok`), a kód zárójelben marad:

* `admin_rate_limited`: kimondja a korlátot (5 / óra adminonként, 10 / 24 óra összesen), és hogy **tömeges kilépésnél
  a helyi panel (`twobsecret-admin --dir`) vagy a parancssor (`twobsecret-server staff disable NÉV`) használható**,
  azoknak nincs ilyen korlátja.
* `admin_self`: a saját fiókján távolról nem (letiltás, törlés, lefokozás, saját 2FA); másik admin vagy a helyi panel.
* `admin_last`: az utolsó aktív admint nem; előbb legyen más is admin (és közzététel), vagy a helyi panel.
* `admin_disabled`, `admin_not_disabled`, `admin_confirm_required`, `admin_document_rejected`, `admin_request_reused`,
  `admin_target_disabled`, `admin_exists`, `admin_stale`, `policy_denied`: rövid magyarázat és teendő.
* `unauthorized` a kód után is: a panel elmagyarázza, mi kell (aktív admin a listában ÉS a tanúsítványban, beállított
  kétlépcsős belépés).

## Kvóta

Minden módosítás után a panel frissít (három olvasó kérés), és 60 másodpercenként magától is. A 120 / 10 perces
`Admin*` kvótába így kb. 30 módosítás fér 10 percenként; tömeges munkához a helyi panel vagy a parancssor való.

## Tesztek

* Kirajzolás minden állapotban (`remote_admin_ui::tests`): ujjlenyomat-megerősítés, kapcsolódás, hiba, kódkérés, letiltott, kész; minden
  eszköz-állapot, érvényes és hibás könyvtár, házirend (nincs, hibás, érvényes, elavult, szerkesztés), nyitott és zárt
  ablak, feloldott kulcs, minden megerősítő ablak (kód, jóváhagyás, mind a hat magas kockázatú, közzététel törléssel).
* A titkok 5 perces ideje és a kapu hibáinak állapotváltásai.
* Végponttól végpontig valódi szerverrel (`mailbox::…::admin3d::remote_panel`): rossz rögzített kulcs → nincs
  kapcsolat; kulcs a szerveren → letiltott; távoli felvétel → kód → csatlakozás → jóváhagyás → helyi aláírás →
  közzététel → **a kolléga a könyvtárban látja**; lejárt 5 perces ablak; idegen kulcs és rossz jelszó; elhasznált kód;
  önmagán; szerepkör; sebességkorlát a tömeges kilépés szövegével; házirend; a kulcs 5 perc után zárol; a szerverre
  visszakerült kulcs → letiltott; member eszközzel semmi.


# 3. fázis, 3e-2: csoportok

A dolgozók egy lépésben küldhetnek fájlt egy névvel ellátott csoportnak (pl. „Pénzügy”). A tervet a
`docs/PHASE3E-V8-PLAN.md` 4d, 4e és 6. része írja le; itt a működés és a kezelés.

## A csoportlista

* `groups.json` a szerver adatkönyvtárában: a cégkulccsal aláírt dokumentum (tartomány `2BSecret-OrgGroups-v1`),
  saját, **szigorúan növekvő** változattal; a `groups.version` a szerver felső vízjele. Legfeljebb 128 csoport,
  csoportonként legfeljebb 128 tag (dolgozó-azonosító), a név legfeljebb 64 karakter, kis- és nagybetűre
  érzéketlenül egyedi. Mérete legfeljebb 1 MiB.
* A szerver minden könyvtár-újraaláíráskor (jóváhagyás, visszavonás, közzététel, házirend) a csoportlistát is újra
  aláírja, változatlan tartalommal, új változatszámmal. A közben törölt dolgozók ekkor kikerülnek a tagok közül.
* A csoport tagjai dolgozók, nem eszközök: a küldés a tag minden érvényes tanúsítványú eszközének megy.

## Kezelés

* Parancssor: `twobsecret-server --dir D org groups` (lista eszközszámmal), `org groups add NÉV`,
  `org groups rename CSOPORT ÚJNÉV`, `org groups remove CSOPORT`, `org groups add-member CSOPORT DOLGOZÓ…`,
  `org groups remove-member CSOPORT DOLGOZÓ…`. A
  dolgozó névvel vagy azonosítóval adható meg. Aláírás előtt kiírja a változásokat és az eszközszámot, `y/N`
  kérdést tesz fel (`--yes` nélkül), a jelszót bekéri (`--password-file`, `--org-key FILE` is).
* Helyi panel (`twobsecret-admin --dir`), *Company groups*: lista „név: N tag, M eszköz” formában, szerkesztés
  (felvétel, átnevezés, törlés, tag hozzáadása és elvétele), aláírás előtti összefoglaló a nevekkel, aláírás az
  admin jelszóval.
* Távoli panel (`twobsecret-admin --server`), *Company groups*: a lista gombra töltődik be (a közzététel bemenetével
  együtt, ami a teljes könyvtárat is hozza), a panel a saját horgonnyal ellenőrzi. Aláírás csak a helyben feloldott
  cégkulccsal, a közzététel (`AdminPublishGroups`) **magas kockázatú (Ú): minden kéréshez új TOTP-kód**. A hibás
  kód a munkamenetet is lezárja, ahogy a 3d-3 többi Ú műveleténél.
* Mindhárom figyelmeztet, ha egy csoport tagjainak 252-nél több eszköze van: a küldő saját eszközeivel együtt a
  küldés átlépheti a 256 címzettes korlátot, és a program elutasítja.

## Ellenőrzés (fail-closed)

* A szerver csak olyan listát fogad el (helyben és távolról), amelynek minden tagja a `staff.json` dolgozója, és a
  változata nagyobb a mostaninál. Távolról ezen felül: a cégkulccsal aláírt, egy óránál frissebb. A könyvtár távoli
  újraaláírásával csak a mostani lista (a törölt dolgozók nélkül) mehet, más tartalom csak `AdminPublishGroups`-szal.
* A kliens (`GroupsGet { since }`, képesség `groups-v1`) elutasítja a régebbit, az azonos változatút eltérő
  tartalommal, az idegen kulccsal aláírtat, az ismeretlen mezőjűt és az ismeretlen formátumút. Ilyenkor az utolsó
  érvényes lista marad, a hiba a Server fülön látszik. Ha még soha nem volt érvényes lista, **csoportnak nem lehet
  küldeni**; egyéni küldés működik.
* Elavulás (a könyvtár `max_age_secs` szerint): figyelmeztetés és megerősítés a küldés előtt, elutasítás nincs.
* `org.json` `version 3` (új mezők: `groups_version`, `groups`, `groups_fault`), a pecsét alatt. A 2-es (és az 1-es)
  állapotot a program betöltéskor átveszi. **Egyirányú**, mint a 3c-nél.

## Küldés csoportnak

A Files fülön (vállalati módban) a *Send to a company group* rész: csoport kiválasztása, majd *Send selected file to
the … group…*. A program:

1. szinkronizálja a könyvtárat, a házirendet és a csoportlistát (ha nem sikerül, a helyi állapottal megy tovább, és
   ezt kiírja);
2. **egyszer feloldja a címzettkört**: tagok → érvényes tanúsítványú eszközök, + a küldő többi eszköze,
   ujjlenyomat szerint ismétlés nélkül, a helyben visszavont identitások nélkül. A letiltott, visszavont vagy
   jóváhagyott eszköz nélküli tagot kihagyja, és név szerint, okkal kiírja;
3. megerősítést kér: darabszám, kihagyott tagok, a csoportlista és a könyvtár változata, a teljes feltöltési
   mennyiség (becsült fájlméret × postaládák száma). 1 GiB fölött és elavult listánál külön jelölőnégyzet kell. Ha
   a cég fájlméret-korlátját (`max_file_mb`) a titkosított fájl átlépné, a küldés nem indul;
4. **256 címzett fölött nem küld**: a hibaüzenet a valódi számokat mondja (tagok, eszközök, a saját eszközök, összesen)
   és a legtöbb eszközzel rendelkező tagokat;
5. egyszer titkosít (64 címzett fölött v8, a csoport nevével és a két változatszámmal a lezárt metaadatban), és
   postaládánként feltölt. Az előkulcsokat egy kapcsolaton, kötegben kéri le (`FetchPrekeys`, legfeljebb 256).

Ha közben új lista vagy könyvtár érkezik, az a folyamatban lévő küldést nem változtatja meg. Akit közben letiltottak,
annak a feltöltése elbukik (a jelentésben hiba, a titkosított példány a forrás mellett marad); akit közben kivettek
a csoportból, de aktív, megkapja; akit közben felvettek, nem kapja meg, és a jelentés név szerint felajánlja az
újraküldést. Ha egy tag kimaradt, az eredeti fájl akkor sem törlődik, ha a biztonságos törlés be volt kapcsolva.

A címzett a visszafejtés után a „Group: …” sort látja (*as stated by the sender*): a csoportnevet és a változatokat
a feladó írta alá, a cég nem.

## Előre-titkosság csoportnál

*Preferred* módban az előkulccsal rendelkező eszközök előre-titkos fájlt kapnak, a többiek egy külön, tartós kulcsos
fájlt (két fájl, nem egy vegyes). *Required* módban az előkulcs nélküli eszköz kimarad, és a jelentés kiírja.

## Régebbi szerver és kliens

* `groups-v1` nélküli szerver: a kliens nem kér csoportlistát, a csoportos küldés nem érhető el. A kötegelt
  előkulcs-lekérés helyett eszközönként kér.
* 0.8.x kliens: a v8 fájlt nem nyitja meg (64-nél több címzett), lásd `SECURITY.md`. 64 címzettig a csoportos küldés
  is v6/v7 fájlt ír, csoportnév nélkül.

---

# 3. fázis, 3f-1: dolgozók felvétele CSV-fájlból (helyben)

Kód: `src/server_staff_import.rs` (`server::staff::csv_import`), tesztek: `src/server_staff_import_tests.rs`,
fuzz cél: `fuzz/fuzz_targets/csv_import.rs`. Csak helyben, a szerver adatkönyvtárán (CLI); hálózat nincs benne. A
távoli import (`twobsecret-admin --server`, kötegelt művelet a kvótával) a 3f-2, külön jóváhagyásra
(`docs/PHASE3E-V8-PLAN.md` 8.3).

```
twobsecret-server --dir D staff import dolgozok.csv                                # száraz futás (alap)
twobsecret-server --dir D staff import dolgozok.csv --yes --codes-out kodok.csv [--hours 72]
twobsecret-server --dir D staff import dolgozok.csv --skip-existing --yes --codes-out kodok-2.csv   # a maradék
```

## A bemenet

* **Szigorú CSV (RFC 4180):** UTF-8, az elválasztó a vessző, idézőjeles mező `"…"`, benne az idézőjel `""`. A fájl
  elején a BOM és a CRLF vagy LF sorvég elfogadott. Hiba: nem UTF-8 fájl (a sorszámmal), magányos CR, idézőjel egy
  nem idézőjellel kezdődő mezőben, szöveg a záró idézőjel után, lezáratlan idézőjel, a fejléctől eltérő mezőszám.
  A pontosvessző nem elválasztó (egy `name;group` fejléc ismeretlen oszlop).
* **Egyetlen oszlop: `name`** (a fejléc kis- és nagybetűje nem számít). Minden más oszlop hiba. A **`role` oszlop
  külön hibát ad**: CSV-ből mindenki `member` lesz; admint csak a `staff role NAME admin` tehet valakiből (magas
  kockázatú, egyenként).
* **Név:** ugyanaz a szabály, mint a `staff add`-nál (a szélek levágása után 1–64 karakter, nincs vezérlőkarakter),
  és ezen felül **nincs láthatatlan formázó karakter** (irányváltó jelek, nulla szélességű jelek, lágy kötőjel). Üres
  sor = üres név = hiba. Ismétlődés kis- és nagybetűre érzéketlenül: a fájlon belül (melyik sor ismétli melyiket) és a
  meglévő dolgozókkal szemben.
* **Korlátok:** legfeljebb **1 MiB** és **1000 adatsor**. Egy legális sor legfeljebb kb. 260 bájt (64 karakter × 4
  bájt, idézőjelek, sorvég), 1000 sor tehát kb. 260 KiB: az 1 MiB a szóközzel kitöltött exportoknak is bőven elég,
  és a memóriában tartás is olcsó. A sorkorlát a `MAX_STAFF` (500) kétszerese: egy túl nagy fájlnál az előnézet még
  pontosan megmondja, hány sorral több, mint amennyi befér (és ilyenkor semmi nem jön létre). Egy nyers mező legfeljebb
  1024 bájt. A CLI a fájlból is legfeljebb 1 MiB + 1 bájtot olvas be.

## Száraz futás és írás

* **Alapból száraz futás:** kiírja, hány dolgozót venne fel, hányan kapnának most kódot és hányan nem, és **minden
  hibát sorszámmal** (a fizikai sor; a fejléc az 1.). Nem ír semmit. Valódi írás csak `--yes` és `--codes-out FÁJL`
  együtt.
* **A hibás fájl semmit nem ír**, részlegesen sem: az ellenőrzés a teljes fájlra fut, az írás előtt; a kódfájl sem
  jön létre.
* **Kötegek:** 50 soronként, kötegenként egy `admin.lock` alatt, a kötegen belül mindent vagy semmit (először az
  `enroll.json`, aztán a `staff.json`; ha a második írás elbukik, az első visszaáll). A rövid kötegek miatt a futó
  szerver beléptetései nem várnak sokat, és a 20 mp-es „megragadt zár” határt sem érjük el. Minden köteg előtt a
  program újraellenőrzi a neveket és a létszámkorlátot, mert az előnézet óta valaki felvehetett egy dolgozót. Ha egy
  későbbi köteg elbukik (ritka: párhuzamos változás vagy lemezhiba), a hiba megmondja, hány dolgozó jött létre (az
  adott sor előttiek), és hogy a kódjaik a `.partial` fájlban vannak.
* **Idempotencia:** ugyanaz a fájl másodszor „already exists” hibákat ad a sorszámokkal, és semmit nem ír. Nincs
  ismétlődő dolgozó.

## Ha az import félbemaradt

Ha egy köteg elbukik (párhuzamos változás, lemezhiba), az import megáll, és a hibaüzenet:

* **név szerint** felsorolja, kik jöttek létre (a sorszámokkal: „Added before the stop (lines 2-151, 150
  employees): …”), és hogy a kódjaik a `<FÁJL>.partial` fájlban vannak (0600; titkos, és meg kell tartani);
* megmondja a folytatást: a fájlt nevezd át (pl. `kodok-part1.csv`), majd ugyanazt a CSV-t futtasd újra
  **`--skip-existing`**-gel és egy új `--codes-out` fájllal.

Ha a program meg sem tudta írni az üzenetet (áramszünet, leállított folyamat), a **következő indítás** mondja meg:
ugyanazzal a `--codes-out`-tal a száraz futás és az írás is felismeri a megmaradt `.partial` fájlt, és név szerint
kiírja, kiknek a kódja van benne (a kódokat nem). Felülírni soha nem írja felül.

Ugyanaz a fájl kapcsoló nélkül a meglévő neveket továbbra is **hibának** veszi (sorszámmal), semmit nem ír, és a
`--skip-existing`-et javasolja. A **`--skip-existing` soha nem alapértelmezett**, és csendes kihagyás nincs: a
kihagyott sorokat a száraz futás és az írás is kiírja, sorszámmal, névvel és a dolgozó állapotával
(`waiting for enrolment`, `active`, `disabled`, `no valid code`). A `no valid code` állapotú dolgozó létrejött, de
nincs érvényes kódja (pl. a köteg után, a kód kiírása előtt állt le a program): neki `staff code NAME` ad kódot.
A kapcsoló csak a meglévő nevet engedi el; a fájlon belüli ismétlődés és minden más hiba továbbra is hiba.
* **256 nyitott kód (f1 = (i)):** egyszerre legfeljebb 256 fel nem használt kód lehet. Az import annyi kódot ad ki,
  amennyi ebből még szabad (a lejártak nem számítanak); a többi dolgozó kód nélkül jön létre (állapota *no valid
  code*), és később a `staff code NAME`-mel kap kódot, amikor a nyitott kódok elfogynak vagy lejárnak. Az előnézet ezt
  előre kiírja.
* A kódok érvényessége `--hours` (alap 72 óra, mint a `staff add`-nál). Jelszó nem kell az importhoz, és a program
  semmilyen titkot nem vesz át a parancssorból.

## A kódfájl

* Új fájl **0600** joggal, `create_new` (O_EXCL): meglévő fájlt (szimbolikus linket sem) nem ír felül. Az import
  előbb `<FÁJL>.partial` néven hozza létre, kötegenként azonnal beleírja a kódokat (`fsync`), és **csak a sikeres
  import után** jelenik meg a végleges néven (hard link, ami szintén nem ír felül; utána a `.partial` törlődik).
  Ha egy előző import `.partial` fájlja még ott van, az új import nem indul: nézd meg, és töröld.
* Oszlopok: `name,code,expires_utc,note`. A kód nélküli dolgozó sorában a `note` mondja meg, mi a teendő.
* **Képletbefecskendezés ellen:** minden `=`, `+`, `-`, `@`, tab vagy CR kezdetű mező elé `'` kerül, és a mező
  idézőjelek közé (a fájlt valaki Excelben nyitja meg). Egy `=HYPERLINK(…)` nevű dolgozó a táblázatban szövegként
  látszik. A többi mező RFC 4180 szerint idézett, ha vessző, idézőjel vagy sorvég van benne.
* **A bemeneti CSV nem bizalmas** (csak nevek), **a kódfájl viszont igen**: úgy kell kezelni, mint egy jelszólistát.
  Minden kódot csak a tulajdonosának adj át, egy megbízható csatornán, utána töröld a fájlt. A kód egyszer
  használatos, lejár, és csak a szerverhez ad hozzáférést; a cégkönyvtárba az eszköz csak az admin jóváhagyása után
  kerül. A `*.csv` és a `*.csv.partial` a `.gitignore`-ban van.

## Ami nem része a 3f-1-nek

* Távoli import: a protokoll és a szerver a 3f-2a, a két panel felülete a 3f-2b (lent).
* Import a helyi admin panelen (`twobsecret-admin --dir`): a CLI-vel azonos függvényekre épülhet, ha kell.
* `group` oszlop: a csoportokat a csoportszerkesztő vagy az `org groups …` kezeli.
* A helyi importnak nincs kvótája és új szerveroldali állapota (a `staff.json` és az `enroll.json` a meglévő fájlok),
  ezért nincs új sor a `docs/SCALING.md`-ben.

# 3. fázis, 3f-2a: távoli import (protokoll és szerver, felület nélkül)

Kód: a szerveren `src/server_admin.rs` (`op_admin_staff_import`), a kliensen `src/mailbox_remote_admin.rs`
(`RemoteAdmin::import_csv`, `resume_import`, `import_batch`), tesztek: `src/mailbox_import_tests.rs`, fuzz:
`admin_formats` (a kérés és a válasz). A panelek felülete a 3f-2b (lent). A sorok ellenőrzése **ugyanaz a kód**, mint a helyi importnál (`csv_import::check_batch_names`, `apply_batch`):
a kliens az előnézetben, a szerver minden kötegnél lefuttatja.

## Protokoll

* Képesség: `staff-import-v1` (`CAP_STAFF_IMPORT`). Művelet: `AdminStaffImport { request_id, run_id, totp_code,
  hours, names }`, legfeljebb 50 név; válasz: `AdminImportBody { rows: [{ staff_id, name, code, expires_unix }],
  run_rows, run_codes, window_until, day_rows_left }`. Mindenki `member`.
* **Régebbi szerver:** az ismeretlen műveletre a kapcsolatot bontja (szigorú kérésformátum). Ezért a kliens előbb a
  képességet nézi, és ha nincs, semmit nem küld: „This server cannot import employees remotely (it runs an older
  version). Use the command line on the server (`twobsecret-server staff import FILE.csv`), or update twobsecret-server.”
* Hibakódok: `bad_request` (hibás vagy ismétlődő név, 0 vagy 50-nél több név, rossz `run_id` vagy óraszám, más admin
  futása), `admin_exists` (meglévő név), `quota_exceeded` (`MAX_STAFF` = 500), `admin_import_limit` (új: a 24 órás
  korlát), `totp_required` (nincs nyitott ablak), `unauthorized` (a kapu, rossz vagy lejárt kód), `admin_request_reused`.
  Hibánál a kötegből semmi nem íródik (mindent vagy semmit, `admin.lock` alatt).

## Kockázati szint: „Ú-val nyitott futás” (szigorúbb, mint az S)

A tömeges fiókkészítés miatt az S szint (5 percen belül beírt kód) **nem elég**: annál a munkamenet-jegy hordozza a
frissességet, így egy ellopott jegy a kódbeírás utáni 5 percben tömegesen vehetne fel dolgozókat. Ezért:

* A futás első kötege **új, elhasználódó TOTP-kódot** visz a kérésben (mint az Ú szintnél). Ez nyitja meg a futás
  5 perces ablakát, a futás (`run_id`) a nyitó adminhoz kötve. Az ablakon belül a további kötegek kód nélkül mennek:
  **egy kód egy futásra**, ahogy a döntés kérte (500 sorhoz így nem kell 10 kód).
* Lejárt ablaknál `totp_required`: a kliens új kódot kér, és az újranyitja ugyanazt a futást (a számlálók maradnak).
* A munkamenet friss ablaka (`fresh_until`) az importnál nem számít. Egy ellopott munkamenet vagy jegy a telefon
  nélkül nem indíthat importot, és egy más által nyitott futást sem folytathat (a futás az admin `staff_id`-jához
  kötött; másik admin `bad_request`).
* Ami marad: aki a kódbeírás után 5 percen belül ugyanazt a munkamenetet birtokolja, az a nyitott futásba küldhet. A
  korlát ekkor is él: 500 sor / 24 óra, futásonként 256 kód, `MAX_STAFF`, admin nem lehet senki.

## Korlátok (mind a szerveren)

* **Futásonként legfeljebb 256 kód (f1):** a szerver adja ki a kódot, és futásonként számolja; a 257. sor kód
  nélkül jön létre (`code` üres, „no code yet … `staff code`”). Emellett a 256 nyitott kód korlátja (`enroll.json`)
  is él, mint helyben.
* **500 sor / 24 óra / szerver (f2 = (i)):** memóriabeli számláló, újraindításkor nullázódik (`docs/SCALING.md`). A
  kötegnél előre ellenőrzött: ha a köteg nem fér bele, `admin_import_limit`, és semmi nem íródik. A helyi `staff
  import` nem számít bele, és nincs ilyen korlátja (a hibaüzenet ezt mondja).
* A szokásos admin kvóta (120 kérés / 10 perc) kötegenként egyet számol.

## Kódok, gyorsítótár, napló

* A kódok csak a postaláda-kulccsal (MAK) hitelesített, rögzített kulcsú TLS-kapcsolaton mennek, a válasz testében.
* Idempotencia: ugyanaz a `request_id` 10 percig ugyanazt a választ kapja (ugyanazokkal a kódokkal), kétszer nem jön
  létre senki; más tartalommal `admin_request_reused`. A tárolt válasz csak memóriában van, `Zeroizing`, és a szerver
  percenként, forgalom nélkül is törli a lejártakat. Az újrakérés kód nélkül is megy (a tárolt válasz a futás
  ablaka után is visszajön), hogy a kliens egy elveszett választ pótolhasson.
* Napló: a szerver nevet és kódot nem ír. A hibaüzenetek (amik verbose módban, illetve a kapcsolat hibájánál a
  naplóba kerülhetnek) név nélküliek; az `admin-counters.json` csak `staff_import` darabszámot tart.

## Kliens (a panel 3f-2b felülete ezt hívja: `plan_import` + `run_import`)

* `import_csv`: előnézet a szerver dolgozólistájával (ugyanaz a CSV-ellenőrző, mint helyben; meglévő név: hiba
  sorszámmal, vagy a `skip_existing` kapcsolóval kihagyva, és a kihagyottak kiírva). Hibánál semmi nem megy el.
* A kódok kötegenként azonnal a `<kimenet>.partial` fájlba kerülnek (0600, új fájl, fsync); a kódfájl csak a sikeres
  import után kerül a végleges nevére. Mellette a napló, `<kimenet>.import-journal` (0600, **kód nélkül**: kötegenként
  a `request_id`, a nevek és az állapot), amibe a köteg elküldése előtt `pending` sor kerül.
* Ha a kódfájl írása elbukik, a kliens ugyanazzal a `request_id`-vel újrakéri a választ, és újra írja.
* Megszakadt import (hálózat, írás, áramszünet): `resume_import` a napló alapján. 10 percen belül a le nem zárt
  kötegeket ugyanazzal a `request_id`-vel kéri újra, és a kódokat a kódfájlba írja. 10 perc után (a szerver már
  elfelejtette a választ) a dolgozólistából **név szerint** megmondja, ki jött létre kód nélkül (új kód kell, `staff
  code`) és ki nem (újra kell importálni). A maradék a `skip_existing` kapcsolóval importálható, a kihagyottak kiírva.

# 3. fázis, 3f-2b: import a két admin panelen

Kód: `src/import_ui.rs` (közös felület, mint a csoportszerkesztő), bekötve a helyi panelbe (`src/staff_ui.rs`,
`twobsecret-admin --dir`) és a távoliba (`src/remote_admin_ui.rs`, `twobsecret-admin --server`). Tesztek:
`src/import_ui_tests.rs` (kirajzolás, helyi panel), `src/mailbox_import_panel_tests.rs` (a távoli panel végponttól
végpontig, valódi szerverrel).

**A felületben nincs szabály.** Az előnézet a közös kódból jön: helyben `csv_import::plan_import`, távolról
`RemoteAdmin::plan_import` (ugyanaz a `parse_staff_csv` / `split_existing` / `capacity_error`, plusz a távoli 500 soros
korlát). A kódfájl helyét a közös `codes_out_problem` ellenőrzi (távolról `remote_codes_out_problem`, a naplóval). A
futás a CLI-vel azonos `apply_import_with`, illetve a 3f-2a `run_import`.

## Menet

1. **Fájl:** „CSV file” + „Check file”. A panel legfeljebb 1 MiB + 1 bájtot olvas be; a túl nagy fájlt a közös
   ellenőrzés utasítja el.
2. **Előnézet:** hány dolgozót vesz fel, hányan kapnak most kódot, hányan nem (távolról ez becslés, a pontos számot
   a szerver adja), hány dolgozó van már. **Minden hiba sorszámmal**; hibás fájlnál az „Import…” gomb meg sem jelenik.
   A közös ellenőrzés előbb a fájl formai hibáit adja, a meglévő nevek ezek javítása után jönnek (mint a CLI-ben).
3. **A kódfájl helye:** új fájl, 0600, `create_new`; meglévőt nem ír felül, és egy előző import `.partial` fájlját
   név szerint jelenti.
4. **Megerősítés:** „Confirm the import”: hány dolgozó, hány kód, melyik fájl.
5. **Futás:** háttérszálon, előrehaladás-sávval („Batch 2 of 3: 100 of 120 employees added”). A futás alatt más
   művelet nem indul a panelen.

A meglévők kihagyása („Skip employees who already exist (they are listed)”) **alapból ki van kapcsolva**, és csak
kifejezett bejelöléssel működik. Ha a beállítást az előnézet után változtatják, a panel új előnézetet kér. A
kihagyottak sorszámmal, névvel és állapottal látszanak.

## Távoli panel: TOTP

* A futás elején a panel bekéri a kódot („Enter the code … to start the import”).
* Ha a futás 5 perces ablaka lejár, újra kéri („The 5-minute window of this import closed …”), és a futás
  ugyanazzal a köteggel folytatódik; az eddigiek megmaradnak.
* Ha a beírt kód ebben a 30 másodperces lépésben már elhasználódott (`totp_code_used`): „This code was already used.
  Wait for the next code in your app …”. A szerver ezt nem számolja hibás próbának.
* Rossz kód: a 3d-3 viselkedése marad (a munkamenet véget ér, a panel új kódot kér); a kötegből semmi nem jön létre.
* „Stop the import” a kódkérésnél: a futás megáll, és név szerint jelenti, mi készült el.

## Megszakadás és folytatás

* A panel ugyanazt mutatja, mint a CLI: kik jöttek létre (név szerint), hol a `.partial` kódfájl, és hogyan tovább.
* **Távoli, „Resume”:** ha a napló megvan (`<kimenet>.import-journal`), a panel kiírja, hogy az import nem fejeződött
  be. A 10 perces ablakon belül megmutatja a hátralévő időt; a „Resume” ugyanazzal a `request_id`-vel kéri vissza a
  választ (kétszer senki nem jön létre), és a kódokat a fájlba írja. Az ablak után név szerint jelenti, kik jöttek
  létre kód nélkül („New code” kell) és kik nem.
* **A maradék felkínálása:** ha a folytatás után maradt felveendő rész (lejárt az ablak, vagy egy köteg el sem ment),
  a panel felkínálja a maradék importját: a kihagyás jelölőnégyzetét az admin jelöli be (alapból ki), ugyanazzal a
  CSV-vel és egy ÚJ kódfájllal; a kihagyottak név szerint látszanak.
* **Helyben** nincs napló: a félbemaradt import `.partial` fájlját a közös üzenet név szerint jelenti, a maradék a
  jelölőnégyzettel importálható.

## Kódok

A futás a kódokat közvetlenül a fájlba írja, és utána nullázza (helyben az `AddedStaff`, távolról az `AdminImportRow`
kódjai, a kódfájl sorai `Zeroizing`-ben; a távoli válasz nyers bájtjai is). A felülethez csak darabszám, név és
fájlnév jut: kódot nem mutat, nem tart, és vágólapra sem tesz (az import eredményénél nincs „Copy” gomb). A tesztek
minden képkockán ellenőrzik, hogy kód nem jelenik meg.
