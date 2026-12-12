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
```
Az admin felület és a parancssor ugyanazt a nyilvántartást kezeli, bármikor, a szerver futása közben is.

## Az admin felületen
* **Add and create code**: név + a kód érvényessége (óra). A kód egy ablakban jelenik meg, **csak egyszer**;
  adj át egy megbízható csatornán (személyesen, telefonon, belső chaten).
* **New code**: új eszköz vagy pótlás (egy dolgozónak legfeljebb 5 eszköze lehet).
* **Disable / Enable**: a dolgozó összes eszköze letiltva (belépés, listázás, feltöltés is megszűnik; az adatok
  a lejáratig megmaradnak). A letiltott dolgozó nyitott kódjai is érvénytelenek.
* **Remove…**: végleges törlés, a postaládák és a bennük lévő fájlok is törlődnek.

## Parancssor
```
twobsecret-server --dir D staff list
twobsecret-server --dir D staff add "Kiss Anna" [--hours 72]
twobsecret-server --dir D staff code anna            # új eszköz
twobsecret-server --dir D staff disable anna | enable anna
twobsecret-server --dir D staff remove anna
```
A dolgozó megadható teljes névvel, az azonosító elejével vagy egy egyértelmű névrészlettel.

## Biztonsági megjegyzések
* A kód csak hash-ként van a lemezen; elveszett kódot nem lehet visszanézni, csak újat kiadni.
* **Az admin felületnek nincs saját belépése:** aki a szerver adatkönyvtárába írhat, az rendszergazda. A
  könyvtár legyen csak a szerver üzemeltetőjéé (`chmod 700`). Hitelesített távoli admin a 3. fázisban jön.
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
* Admin felület: *Require two-factor login* jelölőnégyzet; parancssor: `staff totp require on|off`.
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
* **Számláló:** `pin_state.json`, a borsból képzett HMAC-kal; Linuxon és macOS-en a kulcstárban is
  (`pin-fails-<ujjlenyomat>`), a nagyobbik számít. A próba előtt nő, sikerre nullázódik. A fejléc és a Settings
  mutatja a hátralévő próbákat. Sérült vagy hamisított számláló: zárt hiba.
* **Zárolás:** 10 hibás PIN után a PIN-burok, a számláló és a bors törlődik. A mesterjelszóval tovább lehet lépni,
  és új PIN állítható be. Újra-beléptetés nem kell, mert a mesterjelszós burkolás mindig megvan.
* **Munkamenet:** a PIN-es feloldás egy kifejezett `UnlockedIdentity` objektumot ad (a titok `Zeroizing`-ban, az
  ujjlenyomathoz kötve); rejtett globális állapot nincs. A felület tartja a kezében, és `Credential::Unlocked`-ként adja
  át a `*_with` függvényeknek (visszafejtés, küldés, meghívó, előkulcsok, céges beküldés). A régi, jelszót váró
  nyilvános függvények változatlanok: üres jelszóval továbbra is hibát adnak (teszt). 15 perc tétlenség után (a 3c
  házirendje majd állítja) és kilépéskor a kulcs törlődik a memóriából; a beírt jelszavak a régi, 5 perces szabály
  szerint mennek. A **mesterjelszó cseréje, az identitás mentése és a visszavonási tanúsítvány** a mesterjelszót kéri.
* **Biztonsági modell:** `SECURITY.md` (bors nélkül a PIN értelmetlen; a kulcstárhoz hozzáférő helyi támadó ellen a
  számláló nem véd; Windowson nincs kulcstár-tükör).

