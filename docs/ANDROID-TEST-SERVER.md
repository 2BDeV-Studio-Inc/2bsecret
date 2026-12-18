# Tesztszerver Android telefonon (Termux)

## Mire jó, és mire nem
Egy régi Android telefon a helyi Wi-Fin **tesztszervernek** elég: a kliensek (asztali 2BSecret) csatlakoznak
hozzá, kipróbálható a cégkönyvtár, a jóváhagyás, a küldés és a kétlépcsős belépés. **Éles szervernek nem
való**: a telefon elalszik, az Android leállíthatja a háttérfolyamatokat, a Wi-Fi-cím változhat, és nincs
mentés. Az éles szerver Linuxos gépre vagy VPS-re kerüljön (`docs/BUSINESS-MODE.md`).

A telefonon csak a **GUI nélküli szerver** fut (`twobsecret-server`). Az asztali alkalmazás és a grafikus
admin felület (`twobsecret-admin`) Androidon nem fordul; az adminisztráció a szerver parancssorával megy.

## Amit kell
* **Termux** az F-Droidról (vagy a GitHubról). A Google Play-es változat elavult, azzal a csomagok nem frissülnek.
* Kb. 2 GB szabad hely a fordításhoz (Rust + függőségek + `target/`), és lehetőleg 3+ GB RAM.
* A telefon és a kliensek **ugyanazon a Wi-Fin** legyenek.

## Telepítés
```bash
pkg update
pkg install rust clang git
```
A `clang` a **`ring`** miatt kell: a TLS (rustls) kriptográfiai könyvtára C- és assembly-részeket fordít.
Ha hiányzik, a build `linker 'cc' not found` vagy `failed to find tool "clang"` hibával áll le. A Termux
`rust` csomagja általában magával hozza, de érdemes kifejezetten feltenni. CMake és Android NDK **nem**
kell (a projekt nem használ `aws-lc-rs`-t).

A Rust legalább **1.88** legyen (a projekt MSRV-je): `rustc --version`. Régebbinél: `pkg upgrade rust`.

## Fordítás
```bash
git clone https://github.com/2BDeV-Studio-Inc/2bsecret.git
cd 2bsecret
cargo build --release --locked --no-default-features --features server --bin twobsecret-server
```
Telefonon ez 10–40 perc is lehet. Ha a fordítás elfogy a memóriából (a Termux bezáródik vagy `signal: 9`),
futtasd egy szálon: `cargo build -j 1 ...` (ugyanazokkal a kapcsolókkal).

## Indítás a tesztszkripttel
```bash
termux-wake-lock                       # a CPU ne aludjon el, amíg a szerver fut
bash scripts/test-server.sh            # vagy: --2fa (kötelező kétlépcsős belépés)
```
A szkript lefordítja (vagy `--bin target/release/twobsecret-server`-rel a kész binárist használja),
ideiglenes adatmappát készít a Termux saját `$TMPDIR`-jében, létrehozza a cégkulcsot, felveszi Annát
és Bélát, és kiírja a kódjaikat meg a jóváhagyó parancsokat. **Ctrl+C**-re leáll, és mindent töröl.
A végén: `termux-wake-unlock`.

A jóváhagyáshoz nyiss egy második Termux-munkamenetet (balról behúzott menü → *New session*), és ott
futtasd a szkript által kiírt `org devices` / `org approve` parancsot.

A `--check --client` önteszt Termuxon **nem fut**: a teljes (GUI-s) buildet és gnome-keyringet kér. Azt
asztali Linuxon kell futtatni.

## Tartós szerver a vezetett beállítással
A tesztszkript mindent töröl a végén. Ha a szerver maradjon (újraindítás után is ugyanazok a kódok és pinek):
```bash
./target/release/twobsecret-server --dir ~/2bsecret-data setup
```
Az adatmappa a Termux saját könyvtárában legyen (`~`), ne a `$TMPDIR`-ben és ne a megosztott tárhelyen
(`~/storage/...`: ott nincsenek Unix-jogok). A varázsló Termuxon is felajánlja a telefon címét (a `/proc/net`
nélkül, egy csomagot nem küldő UDP-„kapcsolódással” nézi meg, melyik helyi címről menne ki a forgalom); mobilnet
mellett ellenőrizd, hogy a Wi-Fi-címet választod-e. 1024 alatti portnál figyelmeztet (rootolatlan telefonon nem
megy). Tűzfalparancsot Termuxon nem ír (nincs mit beállítani), a végén emlékeztet a `termux-wake-lock`-ra.
Üzleti módban a cégkulcsot és az első admint is létrehozza (docs/BUSINESS-MODE.md, „Vezetett beállítás”).
Később: `./target/release/twobsecret-server --dir ~/2bsecret-data run`.

## Elérés a helyi hálózaton
* **Cím:** a szkript magától keresi a telefon Wi-Fi-címét. Az újabb Androidok tiltják az `ip` parancs
  hálózati lekérdezését (`Cannot bind netlink socket: Permission denied`); ilyenkor `pkg install net-tools`
  (az `ifconfig` még működik), vagy add meg kézzel: a cím a *Beállítások → Wi-Fi → a hálózat részletei*
  alatt látszik, és `bash scripts/test-server.sh --public 192.168.1.50`.
* **A cím benne van a kódban.** Ha a telefon új címet kap (újracsatlakozás, DHCP), a kiadott kódok és a már
  csatlakozott kliensek a régi címet keresik. Tartós teszthez kérj fix címet a routerben (DHCP-foglalás).
* **Port:** alapból 7443. Rootolatlan telefonon 1024 alatti port nem használható.
* **Vendég Wi-Fi / „AP isolation”:** sok router a vendéghálózaton nem engedi, hogy az eszközök egymást
  elérjék. Ilyenkor a kliens nem csatlakozik, akkor sem, ha a szerver fut.
* **Ellenőrizd a kiírt címet:** ha a mobilnet is be van kapcsolva, az automatikus keresés a mobilhálózat
  címét is találhatja. Ilyenkor add meg a Wi-Fi-címet `--public`-kal.
* **Hotspot:** ha a telefon maga a hotspot, a kliensek a hotspot címén érik el; ezt add meg `--public`-kal
  (eszközfüggő, gyakran `192.168.43.1`).
* A telefonon nincs tűzfal, amit be kellene állítani; a szkript TCP-próbája a telefon saját címére megy.

## Korlátok és Android-sajátosságok
* **Alvás és akkumulátor-optimalizálás:** a `termux-wake-lock` mellett vedd ki a Termuxot az
  akkumulátor-optimalizálás alól (*Beállítások → Alkalmazások → Termux → Akkumulátor → Nem korlátozott*),
  különben a szerver percek múlva megállhat.
* **Android 12+ „phantom process killer”:** a rendszer leállíthatja a Termux háttérfolyamatait. Android 14+
  rendszeren a *Fejlesztői beállítások → Gyermekfolyamatokra vonatkozó korlátozások letiltása* kapcsolja ki;
  régebbin csak `adb`-vel lehet. Teszthez rendszerint nem kell, ha a Termux előtérben marad.
* **Kulcstár nincs**, és nem is kell: a szerver nem használ OS-kulcstárat. A TLS-kulcs fájlban van az
  adatmappában, a cégkulcs a cégjelszóval titkosítva. Kliens-identitást ez a build nem kezel (zárt hibát ad).
* **Adatok:** a szkript az adatmappát kilépéskor törli. `--keep`-pel megmarad a Termux privát tárhelyén;
  a Termux eltávolítása azt is törli. Biztonsági mentés nincs.
* **Sebesség:** a cégjelszót védő Argon2id és az ML-DSA-aláírás telefonon lassabb (az `org approve` és az
  `org publish` pár másodperc); a szerver napi forgalma ettől nem lassul.
* **Csak teszt:** önaláírt tanúsítvány, nincs naplózás, nincs felügyelet; a kódokat ne add ki valódi dolgozóknak.

## Keresztfordítás PC-n (nincs kipróbálva)
PC-n is lehetne Androidra fordítani (`rustup target add aarch64-linux-android`), de ehhez az **Android NDK**
kell (a `ring` C-részéhez és a linkeléshez a NDK clangja). A fejlesztőgépen sem a cél, sem az NDK nincs
telepítve (2026-12-13), ezért ezt nem próbáltuk; a Termuxon belüli fordítás egyszerűbb, és NDK nélkül megy.

## Hibaelhárítás
| Tünet | Teendő |
|---|---|
| `linker 'cc' not found`, `failed to find tool "clang"` | `pkg install clang` |
| `rustc 1.xx is not supported by ... (requires 1.88)` | `pkg upgrade rust` |
| A Termux bezáródik fordítás közben | `cargo build -j 1 ...`, a többi alkalmazás bezárása |
| `Cannot listen on 0.0.0.0:7443: Address already in use` | fut még egy szerver; vagy `--port 7444` |
| A kliens nem éri el | ugyanaz a Wi-Fi? vendéghálózat? jó cím (`--public`)? a telefon nem aludt el? |
