# 2BSecret önfrissítés (0.8.1+)

A program **csak kérésre** (Settings → Updates → *Check for updates*) és **egyszeri
beleegyezés után** fordul a CDN-hez. Semmit nem tölt le magától.

## Mit csinál a program

1. Letölti az aláírt `latest.json`-t (max. 256 KiB, csak HTTPS, átirányítást nem követ).
2. Ellenőrzi a **hibrid aláírást** (Ed25519 **és** ML-DSA-65) a programba fordított
   kulcsokkal. Rossz/hiányzó aláírás, lejárt jegyzék, nem újabb verzió → elutasítja.
3. Megmutatja az **újdonságokat**, és **figyelmeztet**, ha a fájlformátum változik
   (az új verzió újabb formátumot ír, vagy régi formátumokat már nem olvas).
4. *Download and install*: letölti a fájlt a program mellé, ellenőrzi a méretet és a
   SHA-256-ot (az aláírt jegyzékből), majd lecseréli a futó binárist. A régi
   verzió megszűnik (Linux: az átnevezés eltávolítja; Windows: `.old` marad a
   következő indulásig, akkor törlődik).
5. *Restart now* elindítja az újat. A jelszavak az újraindításkor törlődnek.

Ha a program mappája nem írható (pl. `/usr/bin`, .deb telepítés), a program **nem**
cseréli magát: letölti és ellenőrzi a `deb` (vagy a `binary`) fájlt a Letöltések
mappába, és kiírja a telepítő parancsot (`sudo apt install '…deb'`).

A szerver programot (`twobsecret-server`) ez nem frissíti.

## Egyszeri beállítás (te, a kiadó gépen)

### 1. Függőség
A `Cargo.toml` `[dependencies]` részébe (pl. az `x509-parser` sor alá):

```toml
ureq = { version = "2.12", default-features = false, features = ["tls"] }
```

és cseréld a `Cargo.lock`-ot a mellékeltre (csak `ureq` és `webpki-roots` jön be).

### 2. Kiadási kulcs
```
cargo run --release --bin twobsecret-release -- keygen --out release.key
```
* A `release.key` a **titkos kulcs**. Tartsd offline, készíts róla biztonsági
  másolatot. Ha elvész, nem tudsz több frissítést kiadni; ha kiszivárog, bárki
  tud hamis frissítést aláírni (kulcscsere: új kulcs a `UPDATE_KEYS` listába, új
  kiadás a régi kulccsal aláírva).
* A parancs kiírja a két publikus kulcsot: másold a `src/update_keys.rs`
  `UPDATE_KEYS` tömbjébe.
* Állítsd be ugyanott a `DEFAULT_UPDATE_URL`-t (a CDN-en lévő `latest.json` címe).
* **Amíg a `UPDATE_KEYS` üres, a program minden frissítést elutasít.**

### 3. Kiadás
```
cargo build --release
cargo run --release --bin twobsecret-release -- sign \
  --key release.key --version 0.9.0 \
  --base-url https://updates.2bdevon.top/2bsecret \
  --artifact linux-x86_64:binary=target/release/twobsecret \
  --artifact linux-x86_64:deb=target/debian/twobsecret_0.9.0_amd64.deb \
  --notes notes.txt --warnings warnings.txt \
  --out latest.json
```
* `notes.txt`: soronként egy újdonság. `warnings.txt`: soronként egy figyelmeztetés
  (pl. „a 0.9 már nem nyitja meg a v3 fájlokat").
* A fájlformátum-adatok alapból az aktuális kódból jönnek (`--writes-format`,
  `--reads-min`, `--reads-max` felülírja). A program ezeket hasonlítja össze a
  sajátjával, és külön figyelmeztetést ír ki.
* Windowsra: `--artifact windows-x86_64:binary=target\release\twobsecret.exe`.
* Töltsd fel a `latest.json`-t és a fájlokat **ugyanabba a mappába** (a `--base-url`).
  A program csak arról a gépről tölt le, ahonnan a jegyzék jött.
* A jegyzék alapból 365 napig érvényes (`--expires-days`). Lejárat után a
  program nem hisz neki: adj ki újat időben (akár ugyanazzal a verzióval).
* Ellenőrzés: `twobsecret-release verify --key release.key --file latest.json`.

### Kipróbálás helyben
```
cd kiadas && python3 -m http.server 8000      # ebben van a latest.json és a fájlok
TWOBSECRET_UPDATE_URL=http://127.0.0.1:8000/latest.json ./target/release/twobsecret
```
Csak HTTPS vagy loopback HTTP fogadható el. A jegyzékben a `--base-url` is
`http://127.0.0.1:8000` legyen ehhez a próbához.

## Mit véd, mit nem

* Feltört CDN / MITM nem tud hamis frissítést betolni: a jegyzék és a fájl hash-e
  aláírt. Régebbi (sebezhető) verzió visszaadása sem megy (csak újabb fogadható el).
* Egy befagyasztó támadó (régi, de még érvényes jegyzéket mutat) a lejárat miatt
  időben korlátozott.
* A **titkos kiadási kulcs** a gyenge pont: aki ezt megszerzi, hamis frissítést ír
  alá. Offline tartsd.
* A CDN látja az IP-címet és a program verzióját a `User-Agent`-ben; mást nem.
