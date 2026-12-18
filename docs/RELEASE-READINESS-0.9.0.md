# 0.9.0: kiadásra-késszég (3. fázis lezárása)

Állapot: 2026-12-16, `phase3e` ág (`540012d` + ez a dokumentum). A verzió a `Cargo.toml`-ban még **0.8.5**;
a 0.9.0-ra emelés a kiadás első lépése (lent, 8. szakasz), a tulajdonos dönt róla.

A 0.9.0 a 2. fázist (cégkönyvtár) és a teljes 3. fázist (3a–3f) hozza: az utolsó kiadott kód a 0.8.5
(`d4f001e`), a 0.8.6 (`release/0.8.6`) még nincs kiadva. A részletek: `docs/BUSINESS-MODE.md`,
`docs/BUSINESS-ROADMAP.md`, `docs/PHASE3-PLAN.md`.

## 1. Záró ellenőrzés (2026-12-16)

| Lépés | Eredmény |
|---|---|
| Teljes tesztcsomag, valódi kulcstár (Locked=false) | 222 lib (+3 ignored) + 1 + 36 + 1 (+1 ignored), 0 hiba; fordítás 5:40, tesztek 5:00 |
| Csak-szerver build (`--no-default-features --features server`) | rendben, 1:39 |
| Csak-szerver teszt | 182 lib (+3 ignored) + 1 + 36 + 1, 0 hiba |
| MSRV 1.88 (`check --all-targets`, és a csak-szerver lib + bin) | rendben |
| Clippy | lib 23, lib-test 31 figyelmeztetés (a határon belül); CI-kapu (`-D correctness -D suspicious`, minden cél) tiszta |
| Fuzz (11 cél, egyenként 120 s, `-rss_limit_mb=2048 -timeout=5`) | lásd lent |
| `cargo deny`, `cargo audit` | **nincs telepítve** ezen a gépen (nem telepítettem); a CI futtatja őket |
| Követett tiltott fájlok (`.key`, `.pem`, `.deb`, `.zip`, `release-out`, `eddig.md`) | nincs (`git ls-files` szűrve: 0 találat) |
| gitleaks v8.28.0 (a CI-vel azonos, digesttel rögzített image, teljes történet) | 93 commit, **no leaks found**; ez a dokumentum külön is tiszta |

**Fuzz** (helyben, egymás után, mindegyik előtt memóriaellenőrzés; 0 összeomlás, 0 időtúllépés, 0 memóriahiba):

| Cél | Futás (120 s) | Lefedettség (cov) | Legnagyobb RSS |
|---|---:|---:|---:|
| `admin_formats` | 2 413 621 | 3594 | 490MB |
| `csv_import` | 789 561 | 673 | 490MB |
| `groups_doc` | 3 713 620 | 2051 | 490MB |
| `invite_file` | 1 353 475 | 1221 | 184MB |
| `org_formats` | 3 280 220 | 2102 | 560MB |
| `pin_formats` | 5 686 213 | 1422 | 526MB |
| `policy_formats` | 3 746 869 | 2373 | 552MB |
| `proto_json` | 4 471 465 | 2580 | 423MB |
| `totp_formats` | 2 714 378 | 2041 | 563MB |
| `v6_header` | 11 092 015 | 1314 | 272MB |
| `v8_header` | 15 047 312 | 129 | 492MB |
| összesen | 54 308 749 | | |

A `v8_header` a sima futásban az első pillanattól 129-es lefedettségen állt: a kezdő korpusz (21 db, ≤ 71 bájt)
nem jut át a fejléc hosszképletén. A befagyasztott v8 vektorokkal mint kezdő korpusszal (másolatból) 120 s alatt
44 546 futás, **cov 323**, hiba nélkül. Javítás a CI-ben (`.github/workflows/fuzz.yml`, külön commit): a `v8_header`
ezekkel a vektorokkal indul (`-max_len=400000`), és a 3f-1 óta hiányzó `csv_import` cél bekerült a mátrixba;
minden cél `-timeout=5`-tel fut (mint helyben). A lépést helyben, a repó gyökeréből kipróbáltam (v8_header cov 276 már 10 s alatt).

**Windows tesztbuild (GitHub, `x86_64-pc-windows-msvc`), 2026-12-16:** 219 átment, 2 bukott, mindkettő javítva:

* `pin::…::counter_survives_file_restore_and_tampering_fails_closed`: **valódi hiba, nem a futtató korlátja.**
  Windowson nem volt kulcstár-tükör (`mirror_get` mindig `None`), így a `pin_state.json` régebbi példányának
  visszamásolása minden Windows-gépen visszaadta a próbákat (10 maradt 7 helyett). Javítás: a tükör Windowson a
  Hitelesítőadat-kezelőben (`keyring` `windows-native`), és a kikapcsolás és a zárolás nem törli, hanem kimerült
  értéket (sírkő) hagy benne, mert Windowson a bors (DPAPI-fájl) a visszamásolt mappával együtt visszajön. Új teszt:
  `restoring_an_old_copy_of_the_pin_files_gives_no_attempts_back` (a valódi kulcstáron, Windowson DPAPI-val és
  Hitelesítőadat-kezelővel). Ellenpróba helyben: ha a bors túléli a törlést, sírkő nélkül a teszt bukik.
* `update_ui::…::full_update_flow_consent_check_install`: a teszt hamis „programja” ELF-fejlécű volt, a termék
  Windowson `MZ`-t, macOS-en Mach-O-t vár (az ellenőrzés nem lazult). A teszt a futó rendszer fejlécét használja
  (`update::tests::native_program_header`), és Windowson a megmaradó `.exe.old`-ot is várja; új teszt:
  `only_this_systems_program_header_is_installed`. macOS-en ugyanez a teszt ugyanígy bukott volna.

## 2. Protokollváltozások (0.8.5 → 0.9.0)

Csak **új** műveletek és új, opcionális válaszmezők az új műveletek válaszában; a meglévő kérések és válaszok
mezői nem változtak (a 0.8.5 `Response`-a `deny_unknown_fields`, ezért ez kötelező volt). A 0.8.5 kliens éles
kódja nem hívja a `Ping`-et, így a `caps` mezővel sem találkozik.

**Képességek (`Ping` → `caps`, `proto::SERVER_CAPS`):** `org-v1`, `totp-v1`, `policy-v1`, `admin-v1`, `groups-v1`,
`staff-import-v1`. A kliens minden új műveletcsoport előtt ellenőrzi; régi szervernél érthető hibát ad, és nem
küld semmit.

**Új műveletek (28):**
* cégkönyvtár (2. fázis): `SubmitIdentity`, `OrgInfo`, `DirSnapshot`, `DirGet`;
* TOTP (3a): `TotpStatus`, `TotpEnrollBegin`, `TotpEnrollFinish`, `TotpVerify`, `AuthTicket`;
* házirend (3c): `PolicyGet`;
* csoportok (3e-2): `GroupsGet`, `FetchPrekeys` (≤ 256, kötegben);
* távoli admin (3d), olvasás: `AdminStaffList`, `AdminDevices`, `AdminPolicyGet`, `AdminRetentionPreview`,
  `AdminPublishInputs`;
* távoli admin, módosítás: `AdminStaffAdd`, `AdminStaffCode`, `AdminApprove`, `AdminStaffSetDisabled`,
  `AdminStaffRemove`, `AdminStaffSetRole`, `Admin2faReset`, `AdminPublishDirectory`, `AdminPublishPolicy`,
  `AdminPublishGroups`, `AdminStaffImport` (3f-2a).

**Új hibakódok (17):** `totp_required`, `totp_enrolled`, `totp_reset_needed`, `totp_code_used`, `policy_denied`,
`admin_disabled`, `admin_rate_limited`, `admin_self`, `admin_last`, `admin_not_disabled`, `admin_confirm_required`,
`admin_document_rejected`, `admin_request_reused`, `admin_target_disabled`, `admin_exists`, `admin_import_limit`,
`admin_stale`. Új válaszmező: `policy_version` (csak a `PolicyGet` és a házirendet érintő új válaszokban).

**Tagsági feltöltés:** a cég dolgozói üres tokennel és saját (tulajdonosi) belépéssel töltenek fel a kollégának;
a vendégtoken változatlanul működik, amíg a házirend engedi (`allow_guests`).

**Formátumok:**

| Formátum | Hol | Megjegyzés |
|---|---|---|
| Csatlakozási kód `v = 2` (előtag továbbra is `2bsrv1:`) | szerver → kliens | `org_fp` mező: a kliens ezt a cégkulcsot rögzíti |
| `OrgCert v1`, aláírt pillanatkép `v1` visszavonási listával | `directory.json` | szigorúan növekvő verzió, `MAX_ROOTS` = 4 |
| Házirend `v1` (`2BSecret-OrgPolicy-v1`) | `policy.json` | külön dokumentum, minden könyvtár-aláírással újra aláírva |
| Csoportok `v1` (`2BSecret-OrgGroups-v1`) | `groups.json` | dito |
| `org.json` v3 a kliensen (lepecsételve, `ORG_SEAL_DOMAIN`) | eszközmappa | v1 → v2 → v3 egyirányú átalakítás |
| PIN: `pin_unlock.json`, `pin_state.json` | eszközmappa | az `identity.json` nem változik |
| **v8 fájl** (`sharing::v8`) | titkosított fájl | > 64 különböző címzettnél (és csoportnál), legfeljebb 256 |
| Import: `<kimenet>.partial`, `<kimenet>.import-journal` | admin gépe | 0600; a napló kódot nem tartalmaz |

A v5/v6/v7 kód és formátum nem változott; a befagyasztott vektorok (`tests/fixtures/formats/`,
`tests/fixtures/v8/`) rögzített SHA-256-tal ellenőrzöttek.

## 3. Visszafelé nem kompatibilis változások: mit lát a régi kliens

| Helyzet | 0.8.2–0.8.5 kliens | 0.8.6 kliens |
|---|---|---|
| v8 fájl (> 64 címzett vagy csoport) | „Unsupported file version 8; only v3, v4 and v5 are supported” | érthető üzenet: frissíts 0.9.0-ra |
| 2-es csatlakozási kód (a szerveren van cégkulcs) | „The server code is damaged” (a `deny_unknown_fields` miatt az `org_fp` mezőn elakad) | ugyanez (a 0.8.6 nem változtatott itt) |
| `staff totp require on` | a postaláda-műveletek (`List`, `Download`, tagsági feltöltés stb.) „The server reported an error. [totp_required]” hibát adnak: a régi kliens **nem éri el a postaládáját** | ugyanez |
| Házirend `allow_guests = false` | a tokenes (vendég) feltöltés „The server reported an error. [policy_denied]”: a régi kliens a kollégának sem tud küldeni, mert ő is tokennel tölt fel | ugyanez |
| `max_file_mb`, `retention_days` a házirendben | a szerver érvényesíti: „too large” / a régi üzenetek törlődnek | ugyanez |
| Kliensoldali házirend (`unknown_sender`, `autolock_minutes`, `min_client_version` stb.) | nem érvényesül (becsületes kliensek, nem DLP) | ugyanez |
| A 0.8.5 dolgozó a cégkönyvtárban | nem tud identitást beküldeni (`SubmitIdentity` új), ezért nincs a könyvtárban; a 0.9.0 kollégák vállalati módban csak névjegyként fogadják a fájlját | ugyanez |

**Egyirányú frissítések a 0.9.0 kliensen:**
* `org.json` v1/v2 → v3: a 0.9.0 átalakítja, egy korábbi fejlesztői build nem olvassa vissza. Kiadott kliens
  (0.8.x) `org.json`-t egyáltalán nem használ, ezért visszaállás 0.8.x-re: a cégkönyvtár és a házirend kiesik, a
  személyes mód és a mesterjelszó működik.
* PIN: a mesterjelszós burkolás mellett megmarad, az `identity.json` nem változik (teszt); visszaállás után a
  mesterjelszó nyit.
* A szerver adatkönyvtára: az új fájlok (`org.key.json`, `directory.json`, `policy.json`, `groups.json`, `totp/`,
  `remote-admin` stb.) mellett a 0.8.5 szerver tovább fut, de a 2. és 3. fázist nem ismeri. Szerver-visszaállás
  nem tesztelt, ezért **nem ajánlott**.

**A bevezetés sorrendje (tanács a cégeknek, a notes/warnings is mondja):** előbb minden dolgozó kliense 0.9.0,
csak utána `staff totp require on`, `allow_guests = false`, és a csoportos (v8) küldés.

## 4. Új állapot

**Szerveren:** a teljes lista a négy oszloppal a `docs/SCALING.md` „Megosztott állapot” táblájában van; ott a
2. és 3. fázis minden sora. Fájlok: `enroll.json`, `staff.json`, `admin.lock`, `totp/<staff>.json`, `totp/required`,
`org.key.json`, `org.pub.json`, `directory.json`, `policy.json`, `policy.version`, `groups.json`, `groups.version`,
`remote-admin`, `admin-counters.json`, `mailboxes/<id>/identity.json`, `mailboxes/<id>/disabled`. **Csak memóriában**
(újraindításkor elveszik, nem osztható meg példányok között; a kiút a SCALING.md-ben): TOTP-jegyek (`tickets`),
`PolicyCache`, `admin.certs`, `admin.quota`, `admin.idem` (10 perc), `admin.destructive` (5/óra, 10/24 óra),
`admin.imports.runs`, `admin.imports.day` (500 sor / 24 óra).

**Kliensen:** `org.json` v3 (lepecsételve), `pin_unlock.json`, `pin_state.json`, kulcstár: `pin-pepper-<fp>`,
`pin-fails-<fp>` (Windowson a bors DPAPI-fájl, a tükör a Hitelesítőadat-kezelőben); memóriában: TOTP-jegy (12 óra), feloldott identitás (`Zeroizing`, 15 perc
tétlenség vagy a házirend). Admin gépén import közben: `<kimenet>.partial` és `.import-journal` (0600).

## 5. Amit élesben még nem teszteltünk

* **Valódi hitelesítő alkalmazás** (Google Authenticator, Aegis, 1Password stb.): a TOTP-t csak a saját
  implementációnk és az RFC 6238 tesztvektorai ellenőrzik; a titok kézi beírása (base32), az `otpauth://` hivatkozás
  és az óraeltérés valódi telefonnal nem. QR-kódot a 0.9.0 nem mutat.
* **PIN valódi kulcstárral, ember kezében:** a tesztek valódi gnome-keyringgel futnak, de a GUI-folyamat (beállítás,
  10 hibás próba, kulcstár zárolása közben) kézzel nem volt végigjátszva; Windowson (DPAPI-bors, a számláló tükre a
  Hitelesítőadat-kezelőben) csak a CI Windows-tesztje fut, kézzel nem. A Windows-ágat helyben nem lehet fordítani
  (nincs Windows célplatform a gépen): a 2026-12-16-i javítást (tükör + sírkő) a CI Windows-futása igazolja.
* **Két valódi kliens egy tesztszerveren, hálózaton át** (két gép vagy VM): a tesztek egy folyamatban, localhoston
  futnak; valódi TLS-útvonal, NAT, újracsatlakozás, 15 perces szinkron és lejárt könyvtár kézzel nem.
* **Windows natív build** (MSVC): a `tests_windows_gui.rs` létezik, de 0.9.0 kóddal nem futott; a valódi Windows
  frissítő sem tesztelt (régóta nyitott).
* **macOS:** nincs build és nincs teszt; a kulcstár (Keychain) útvonala nem kipróbált.
* **v8 nagy címzettszámmal valódi szerveren:** 256 címzett × N MB = N × 256 feltöltés (3e-3 elhalasztva); a
  sávszélesség és a szerver kvótái valós méretben nem mértek.
* **Távoli admin és távoli import valódi hálózaton** egy második gépről, exportált cégkulccsal.
* **Régi glibc-s build** (`--old-glibc`) a 0.9.0 kóddal: a konténeres build a 0.8.6 ágon ellenőrzött (GLIBC_2.35);
  a 0.9.0 kóddal (az új függőségekkel) még nem futott.

## 6. A tulajdonos kézi tesztlistája a kiadás előtt

Két kliensgép (A = admin, B = dolgozó; lehet két VM vagy két felhasználó két eszközmappával) és egy tesztszerver.
Mindegyik lépésnél: a várt eredmény, és ha nem az, megállni.

1. **Build:** `cargo build --release --locked`; és a konténeres build: `bash release/build-old-glibc.sh`
   (szabad futtatni), `objdump -T` a GLIBC verzióra (≤ 2.36).
2. **Szerver:** `twobsecret-server --dir D init --public HOST:PORT`, `… run`; `org init` (16+ karakteres admin-jelszó),
   `org status`: ujjlenyomat feljegyezve.
3. **Dolgozók:** `staff add "Admin Anna"`, `staff add "Dolgozo Bela"`; a kódokkal A és B csatlakozik. B-n a
   csatlakozás után a cégkulcs-ujjlenyomat **egyezik** a 2. lépésével.
4. **Jóváhagyás:** `org devices`, `org approve … --fingerprint` mindkettőre (az ujjlenyomatot a kliens mutatja);
   A és B *Update company directory*: látják egymást név szerint.
5. **Küldés:** A → B fájl, B megnyitja; B → A vissza. Ismeretlen feladó vállalati módban: elutasítva.
6. **TOTP valódi telefonnal:** `staff totp require on`; A és B beállítja (a base32 titkot beírja a hitelesítő alkalmazásba, vagy
   az `otpauth://` hivatkozást megnyitja), belép;
   rossz kód → hiba; ugyanaz a kód kétszer → „already used”; 5 rossz kód → 15 perc zár.
7. **PIN:** B-n *Set up PIN…*, kilépés, *Unlock with PIN*; 3 rossz PIN után a mesterjelszó még nyit; *Turn off PIN*.
   Kulcstár zárolása közben (képernyőzár) próbálni: érthető hiba, nincs összeomlás.
   **Windowson is:** PIN beállítása után a Hitelesítőadat-kezelőben (*Windows-hitelesítő adatok → Általános*) van egy
   `pin-fails-<ujjlenyomat>.2bsecret` bejegyzés; a `pin_state.json` és a `pin_pepper.dpapi` mentése, 3 rossz PIN, a
   mentés visszamásolása után a program 7 hátralévő próbát mutat, nem 10-et.
8. **Házirend:** `org policy set autolock_minutes=2 --yes`; B szinkron után 2 perc tétlenség → zár.
   `allow_guests=false`: vendégtoken-feltöltés elutasítva, a tagsági küldés működik.
9. **Csoport:** `org groups …` (vagy a panel) 3 fős csoport; A a *Files* fülön csoportnak küld; a fájl v8
   (`inspect`), mindenki megnyitja. Egy 0.8.5 kliens ugyanerre a fájlra: régi hibaüzenet; 0.8.6: frissítést kér.
10. **Távoli admin:** `org key export --out F`, `org key remove-from-server --exported F`, `admin remote on`;
    A gépén `twobsecret-admin --server`: TOTP, dolgozó felvétele, letiltás (új kód kell), házirend közzététele.
11. **Távoli import:** 5 soros CSV a panelen: előnézet, hibás fájl (nincs gomb), kódfájl 0600 (`ls -l`), futás;
    közben a szerver leállítása → a panel név szerint jelent, újraindítás után *Resume*.
12. **Visszavonás:** `org revoke` B eszközére; A szinkron után a küldésnél ez az eszköz kimarad (BUSINESS-MODE.md);
    `staff disable` B-re: B egyik eszköze sem éri el a postaládát.
13. **Régi kliens a cégben:** egy 0.8.5 kliens a TOTP bekapcsolása után: `[totp_required]` hiba (dokumentált).
14. **Frissítő:** egy telepített 0.8.4/0.8.5 a tesztcsatornán felajánlja a 0.9.0-t, letölti, ellenőrzi az
    aláírást (ha van tesztcsatorna; különben a 9. szakasz 6. lépése).
15. **Vezetett beállítás:** egy ideiglenes mappában (pl. `mktemp -d`) `twobsecret-server --dir T/szemelyes setup`
    személyes módban és `twobsecret-server --dir T/ceges setup` üzleti módban (admin-név, 16+ karakteres jelszó
    kétszer), mindkettő után `… run`. A kiírt kóddal egy kliens csatlakozik (a csatlakozás csak egyező pinnel
    sikerül); a kliens eszközmappájának `server.json` fájljában a `pins` **egyezik** a varázsló által kiírt pinnel és a
    `… pins` kimenetével (a kliens felülete a pint nem mutatja). Üzleti módban a kliens cégkulcs-ujjlenyomata
    egyezik a kiírt ujjlenyomattal, és a kiírt `org devices` / `org approve` paranccsal az admin eszköze jóváhagyható.
    Közben ellenőrizni: a jelszó sehol nem látszik a terminálon; meglévő mappára (`setup` újra ugyanarra) a varázsló
    azonnal megáll; `setup < /dev/null` 2-es kóddal kilép, és nem ír semmit. Végül a `T` mappa törlése.

## 7. Ismert korlátok és nyitott kockázatok

* **3e-3 (szerveroldali szétosztás) elhalasztva:** csoportküldésnél a kliens minden címzettnek külön tölti fel a
  fájlt (256 × méret). A `max_file_mb` előtte ellenőrzött, de nagy csoport + nagy fájl lassú és kvótát eszik.
* **A futásállapot memóriában van:** TOTP-jegyek, idempotencia-gyorsítótár, a romboló műveletek és a távoli import
  napi korlátja (500 sor / 24 óra) **újraindításkor nullázódik**. Egy szerver-újraindítás feloldja a napi
  korlátokat, és mindenkit új TOTP-kódra kényszerít. Egy példány: több példányhoz a SCALING.md kiútjai kellenek
  (5. fázis).
* **Távoli import:** 500 sor / 24 óra, futásonként 256 kód, kötegenként 50 sor; ennél nagyobb cég helyben, a
  `staff import` paranccsal.
* **TOFU-migráció:** a 2. fázis előtti (0.8.5-ös) eszközök a cégkulcsot a szervertől veszik át (`pin_source =
  server`); az admin feladata az ujjlenyomat egyeztetése. A felület állandóan figyelmeztet.
* **Becsületes kliensek:** a kliensoldali házirend nem DLP; módosított vagy régi kliens megkerüli.
* **Nincs külső audit, nincs formális protokollmodell** (a README is mondja); a 4. fázisban.
* **A kiszivárgott kiadási kulcs átmeneti időszaka** 2027-01-31-ig: a 0.9.0, ha addig jelenik meg, átmeneti
  kiadás (a régi kulccsal is aláírva), és a SECURITY.md biztonságos verziólistájába be kell kerülnie.
* **Mixed-version cégek:** lásd a 3. szakaszt; a régi kliensek általános hibakódot látnak, nem magyarázatot.
  **Kezelve (2026-12-16):** a kötelező TOTP bekapcsolása (parancssor, helyi panel) és az `allow_guests` kikapcsolása
  (parancssor, helyi és távoli panel) előtt a program kiírja, hogy a 0.8.x kliensek ezután nem érik el a postaládát,
  illetve nem tudnak küldeni, és csak általános hibakódot kapnak; megerősítést kér (`--yes`, a paneleken
  jelölőnégyzet vagy gomb). Megerősítés nélkül nem változik semmi (tesztek: `tests/server_cli_confirm.rs`, a két panel
  tesztje). A régi kliens hibaüzenete maga nem változhat.
* **Windows .exe: ikon, verzióinfó és manifest** (a 0.8.6-ig nem volt bekötve). **Bekötve 2026-12-17, ág
  `feature/win-resources`:** gyökér `build.rs` (`build = "build.rs"`), `winres` csak
  `[target.'cfg(windows)'.build-dependencies]` alatt (új függőség nincs, Cargo.lock változatlan), UTF-8 manifest
  `windows/app.manifest.in` (assemblyIdentity a Cargo-verzióval, asInvoker, supportedOS Windows 10/11), ikon
  `wix/AppIconn.ico`. A `testbuilds.yml` Windows-jobja minden binárist elindít (side-by-side hiba = piros) és ellenőrzi
  a verzióinfót. Nyitott: a Windows-futás eredménye; a `winres` 0.1 2019 óta nem karbantartott (a `winresource` fork
  új függőség lenne: Cargo.lock, deny/audit); Linuxról keresztfordított .exe-be nem kerül erőforrás.

* **Jelszóerősség: heurisztika, nem teljes erősségbecslés.** Feljegyezve 2026-12-18: a `passwordpassword1` átment
  a `check_admin_password_strength`-en. **Javítva 2026-12-18 (ág `fix/admin-password-strength`):** mindkét szabály
  (általános 12, admin 16 karakter, változatlan) a széleken lehántja a számjegyeket és jeleket, elutasítja az
  ismétlődő blokkot (`abcabc`, `passwordpassword1`) és a rövid, beépített listából (`COMMON_PASSWORD_WORDS`,
  `src/lib.rs`: password, admin, letmein, qwerty, évszakok, billentyűsorok…) összerakott alapot egyszerű
  kiegészítéssel (`Password123456!!`, `Summer2024!!`, `p@ssw0rd`). Csak új jelszóra hat; meglévő kulcsok és
  jelszavak ugyanúgy nyílnak. A szabály szövege egy helyen él (`PASSWORD_RULE`, `ADMIN_PASSWORD_RULE`). Korlát:
  ritkább szótári szót, nevet + születésnapot nem ismer fel.
* **Jelszó a memóriában (`setup` és a többi jelszókérés):** az `rpassword` belső puffere és a `check_*`
  jelszó-ellenőrző függvények `Vec<char>` másolata nem törlődik (zeroize). A `setup` varázsló a jelszót
  `Zeroizing`-ben tartja, az `org init` után azonnal eldobja, és semmilyen kimenetben nem mutatja.
* **`setup` Windowson:** a célmappa cseréje Windowson `remove_dir` + átnevezés (unixon atomikus `rename`); ez az ág
  helyben nem fordult (nincs Windows-target), csak a Windows CI ellenőrzi.
* **Szerverzár (`DirLock`, `admin.lock`) Windowson:** az „Access is denied” hibára legfeljebb 2 másodpercig vár
  (víruskereső vagy más folyamat tarthatja nyitva a törölt `admin.lock`-ot). Ha tartósan fogja, az admin parancs
  hibával áll meg (újrapróbálható).
* **A varázsló kiírt parancsai Windowson:** az idézett forma (`"…"`) a PowerShellben kifejti a `$`-t, a cmd-ben a
  `%VAR%` alakot. Ez a mappanevet és az admin nevét érinti, ha ilyen karaktert tartalmaz; ilyenkor a parancsot
  másolás előtt kézzel kell igazítani.

### 7.1 Ismert tesztlefedettségi hiányok (Windows)

A tesztek zöldek, de ezeket az ágakat Windowson semmi nem ellenőrzi (felmérés 2026-12-17, csak olvasva; nem hiba,
hanem hiányzó lefedettség):

* **DPAPI-ág a védelmi kulcsnál:** a `lib.rs` `keyring_error_never_replaces_the_protection_key` teljes törzse
  `cfg(not(target_os = "windows"))` alatt van, Windowson üresen fut le.
* **Privát fájljogok:** a 0600-ellenőrzések csak Unixon futnak (`lib.rs` `written_files_are_private_on_unix`,
  `import_ui_tests`, `mailbox_admin_tests`, `mailbox_import_panel_tests`, `mailbox_import_tests`,
  `server_staff_import_tests`); Windowson nincs ACL-ellenőrzés, mert a kód nem is állít ACL-t.
* **Symlink:** a mappacsomagolás symlink-kihagyása (`cli.rs` `folder_pack_unpack_roundtrip_skips_links`) és a
  `.partial` symlink elutasítása (`server_staff_import_tests`) csak Unixon tesztelt.
* **`.exe.old` csere:** a frissítő saját tesztje (`update.rs` `replace_executable_keeps_permissions_and_removes_old`)
  Unix-only; a Windowsos átnevezést csak az `update_ui` teljes folyamattesztje fedi le.
* **CLI-megerősítés:** a régi kliensekről szóló figyelmeztetés és a `--yes` (`tests/server_cli_confirm.rs`) csak
  Unixon fut.

### 7.2 A 4. fázis nyitott tételei (szerverpin és beléptetés)

A szerverpin bizalmi modellje rendben van (a beléptető kód hordozza a pint, nincs TOFU; átnézve 2026-12-18). Ezek
későbbre maradnak, a 0.9.0-ban nincsenek benne:

* **Aláírt pinváltás (kulcscsere):** a kliens a pineket soha nem frissíti; az `extra_pins` csak az új kódokba kerül, így
  a TLS-kulcs cseréje most minden beléptetett klienst újrabeléptetésre kényszerít.
* **A beléptető token TLS-exporterhez kötése:** az `Enroll` a tokent most csatornakötés nélkül küldi (a pin védi);
  például HMAC(token, exporter), hogy egy TLS-t lezáró proxy naplójából se legyen visszajátszható. Protokollváltozás.
* **A pin rövidített megjelenítése a *Server* fülön (opcionális):** biztonsághoz nem kell (a pin a kóddal érkezik),
  a támogatást és a 6. szakasz 15. lépését segítené; most a `server.json` mutatja.

## 8. Javasolt `notes.txt` és `warnings.txt` a 0.9.0-hoz

A jegyzék szabálya (0.8.2 óta változatlan, `src/update.rs`): legfeljebb 40 újdonság- és 20 figyelmeztető sor,
soronként legfeljebb 400 bájt, vezérlőkarakter nélkül. Az alábbi sorok bájtszámát ellenőriztem (14 + 2 sor; a leghosszabb
újdonság 147, a leghosszabb figyelmeztetés 314 bájt).

`notes.txt` (angol, majd magyar, soronként egy újdonság):

```
Company directory: employees find each other by name; the company's signed key vouches for every device, no manual fingerprint check
Two-factor login (authenticator app code) for company servers
Unlock with a PIN on this device; the master password keeps working
Signed company policy set by the admin: guests, file size, retention, auto-lock, minimum app version
Groups: send one file to a whole group; files for more than 64 recipients (up to 256) use the new v8 format
Remote admin panel (twobsecret-admin --server) with a fresh authenticator code for every risky change
Add many employees from a CSV file, in both admin panels or with twobsecret-server staff import
Cégkönyvtár: a dolgozók név szerint találják egymást; minden eszközt a cég aláírt kulcsa igazol, kézi ujjlenyomat-egyeztetés nélkül
Kétlépcsős belépés (hitelesítő alkalmazás kódja) a vállalati szerverekhez
Feloldás PIN-nel ezen az eszközön; a mesterjelszó továbbra is működik
Az admin által beállított, aláírt céges házirend: vendégek, fájlméret, megőrzés, automatikus zárolás, legkisebb verzió
Csoportok: egy fájl a teljes csoportnak; 64-nél több (legfeljebb 256) címzettnél az új v8 formátum
Távoli admin felület (twobsecret-admin --server), minden kockázatos változtatáshoz új hitelesítő kóddal
Sok dolgozó felvétele CSV-fájlból, mindkét admin felületen vagy a twobsecret-server staff import paranccsal
```

`warnings.txt`:

```
A 64-nél több címzettes (v8) fájlokat csak a 0.9.0 vagy újabb nyitja meg; a 0.8.6 frissítést kér, a régebbiek „nem támogatott verzió” hibát adnak. / Files for more than 64 recipients (v8) open only in 0.9.0 or newer; 0.8.6 asks for an update, older versions show an unsupported-version error.
Cégeknek: a kötelező kétlépcsős belépés és a vendégek tiltása előtt minden dolgozó frissítsen 0.9.0-ra, különben a régi app nem éri el a postaládáját. / Companies: update every employee to 0.9.0 before requiring two-factor login or turning guests off; older apps then cannot use their mailbox.
```

## 9. A kiadás lépései sorrendben

0. **Előfeltétel: a 0.8.6 menjen ki előbb** (`release/0.8.6`), hogy a régi olvasók a v8 fájlnál érthető
   üzenetet kapjanak, és legyen pár nap a terjedésére. A 0.8.6 átmeneti kiadás (a régi kulcs még megvan).
1. **Ágak összefésülése** (a tulajdonos, a 10. szakasz szerint): `release/0.8.6` → `main`, majd
   `phase3e` → `main`; az ütközések feloldása ott leírva, utána teljes tesztcsomag.
2. **Verzióemelés** egy commitban (az `integrate/0.9.0` ágon, ami most 0.8.6): `Cargo.toml` 0.9.0,
   `cargo update -p twobsecret --offline` (a `Cargo.lock` sora), README „legutóbbi kiadás”, `notes.txt` és
   `warnings.txt` a 8. szakaszból, CLAUDE.md verziószáma.
2a. **A kiadás napján, a feltöltéssel egy időben: SECURITY.md „biztonságos verziók”.** A 0.9.0 kerüljön be
   (magyarul és angolul): az „Átmeneti időszak” sorba („A 0.8.4, 0.8.5, 0.8.6 és 0.9.0 jegyzékét …”), a
   „beépített frissítő … biztonságos, ha a felajánlott verzió …” pontba és a támogatott verziók táblájába
   („legutóbb: 0.9.0”). Előbb nem, mert addig a 0.9.0 nincs kiadva; később sem, mert különben a 0.8.2/0.8.3
   felhasználók a „ne telepítsd, ha nem szerepel itt” szabályt olvassák rá a felajánlott 0.9.0-ra.
3. **Kézi tesztlista** (6. szakasz) a verzióemelt builddel.
4. **Kiadás:** `bash release/kiadas.sh --old-glibc` (a tulajdonos futtatja; teszt + konténeres build + .deb +
   ellenőrzés + aláírás). Amíg `~/release-old.key` létezik, a kiadás **átmeneti**: a `latest.json`-t a régi
   kulccsal is aláírja, az app csak az újat ismeri. A szkript a glibc-t ellenőrzi (> 2.36 = hiba).
5. **Feltöltés:** a 4. lépés kész `release-out/0.9.0/` mappájának kézi feltöltése, a `latest.json` **utoljára**
   (a szkript ezt írja ki). Egy újabb `kiadas.sh --upload` futás a fel nem töltött mappát **újraépíti** (új hash),
   ezért vagy már a 4. lépés fusson `--upload`-dal, vagy kézi feltöltés. Ugyanazt a verziót kétszer, eltérő
   hash-sel tilos kiadni.
6. **Utóellenőrzés:** egy 0.8.2/0.8.4/0.8.5 telepítés felajánlja és ellenőrzi a 0.9.0-t; a `.deb` telepítése egy
   tiszta Debian 12-n; `twobsecret --version`.
7. **Átmeneti időszak vége (2027-01-31, kitolható):** egy `--no-transition` kiadás (pl. 0.9.1), utána a régi kulcs
   megsemmisítése; a SECURITY.md és a README dátumai ehhez igazítva. Ha a 0.9.0 ez után jelenne meg, eleve
   `--no-transition`, és a 0.8.2/0.8.3 kliensek már nem frissülnek automatikusan (kézi telepítés kell).

## 10. Az ágak összefésülése (csak helyi adatokból, `git fetch` nélkül)

Helyzet: `main` = `b8794a6` (47 commit előrébb az `origin/main`-nél, ami még a 0.8.4); `phase3e` = ez az ág
(az elágazás `e182dcf`); `release/0.8.6` = `7a7b42d`, a 0.8.5-ből (`d4f001e`) ágazik, és a `main`-ben nincs
benne. A szimuláció egy ideiglenes, leválasztott munkafán futott (`git merge-tree`, illetve `merge --no-commit`),
utána törölve; egyik ág és az `origin/main` sem változott.

**`phase3e` → `main` (önmagában):** ütközés nélkül összefésülhető.

**Mi jön vissza a `release/0.8.6`-ról a `main`-be** (`git cherry`): `b6a0d4f` (a régi olvasó a 7 fölötti
fájlverziónál frissítést kér, + teszt), `2fdca0b` (konténeres build: tartalmilag már a `main`-ben, a `release/`
mappa és a teszt azonos), `ad10dcc` (0.8.6 verzió, `notes.txt`), `e3e87d8` és `7a7b42d` (SECURITY.md és README.md:
a 0.8.6 is átmeneti és biztonságos verzió, „legutóbbi: 0.8.6”, `warnings.txt`). A `6becfa7` (kulcs-közlemény) és a
`64666e9` (csak olvasható csatolás) tartalma már a `main`-ben van.

**`release/0.8.6` → `main` ütközései:**
* `README.md` (4 hely) és `SECURITY.md` (6 hely): mindenütt csak a verziólista („0.8.4 és 0.8.5” ↔ „0.8.4, 0.8.5
  és 0.8.6”, „legutóbb: 0.8.5” ↔ „0.8.6”). Feloldás: a 0.8.6-os oldal; a `main` többi szövege (2. és 3. fázis
  bekezdései) automatikusan megmarad.
* `src/lib.rs`: két új teszt ugyanazon a helyen (`keystore_probe_times_out_…` a `main`-ből, `newer_file_versions_…`
  a 0.8.6-ból). Feloldás: mindkettő marad.
* `Cargo.toml` / `Cargo.lock`: **nem ütközik**, automatikusan 0.8.6 lesz (a `main` 0.8.5-ön volt).

**Utána `phase3e` → `main` (a 0.8.6 már benne) ütközései:**
* `SECURITY.md` (2 hely, az „Átmeneti időszak” sor magyarul és angolul): a `phase3e` saját dátumjavító commitja
  (`d8600f5`) ugyanazt a sort írta. Feloldás: a `main` oldala (0.8.6-tal).
* `src/lib.rs`, `decrypt_on_this_device_with`: 0.8.6 `if file_version > 7` (üzenet: „0.9.0 or newer”) ↔ `phase3e`
  `if file_version > 8`. Feloldás: **`> 8`** (a v8 a 0.9.0-ban érvényes; a `6..=8` ág előtte elviszi), az üzenet a
  verziószámmal együtt, a „0.9.0 or newer” rész nélkül. **Szemantikus ütközés:** a 0.8.6 tesztje
  (`newer_file_versions_ask_for_an_update`) `[8, 9, 255]`-re fut és „0.9.0 or newer”-t vár; a `phase3e`-ben a v8 már
  a v8-olvasóhoz megy, ezért a tesztet `[9, 255]`-re és az új szövegre kell igazítani, különben elbukik.
* A `Cargo.toml` itt sem ütközik (a `phase3e` nem nyúlt a verzióhoz): 0.8.6 marad, a 0.9.0-ra emelés külön lépés.

Javasolt sorrend: (1) `release/0.8.6` kiadása; (2) `release/0.8.6` → `main`; (3) `phase3e` → `main` a fenti
feloldásokkal és a teszt igazításával; (4) teljes tesztcsomag; (5) verzióemelés (9. szakasz, 2. lépés).

**Elvégezve helyben (2026-12-16), az `integrate/0.9.0` ágon** (a `main`-ből; a `main`, a `phase3e` és az
`origin/main` nem változott): `dc804a4` (`release/0.8.6` → itt), `644803f` (`phase3e` → itt), a fenti
feloldásokkal. A `--union` feloldás a `src/lib.rs` két tesztjénél egy közös záró `}`-t hagyott volna (az egyik
teszt a másikba ágyazódott), ezt kézzel külön függvényekre bontottam. `Cargo.toml` 0.8.6. A tulajdonos
döntése: a `main`-be fésüli (fast-forward) vagy újra elvégzi a leírás szerint.
