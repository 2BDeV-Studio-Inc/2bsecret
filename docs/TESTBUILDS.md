# Tesztbuildek Windowsra és macOS-re (GitHub Actions)

## Mi ez
A `.github/workflows/testbuilds.yml` egy **kézzel indítható** workflow. Lefordítja a programot:

| Platform | Cél (target) | Futtató |
|---|---|---|
| Windows (64 bites) | `x86_64-pc-windows-msvc` | `windows-latest` |
| macOS, Apple Silicon (M1 és újabb) | `aarch64-apple-darwin` | `macos-latest` |
| macOS, Intel | `x86_64-apple-darwin` | `macos-15-intel` |

Mindhárom a `twobsecret`, `twobsecret-server` és `twobsecret-admin` binárist adja, `SHA256SUMS.txt`-vel
és egy `TESTBUILD.txt`-vel (commit, cél, a futás címe). Ha be van kapcsolva, a teljes tesztsor is lefut.

**Ez nem kiadás.** Nincs verzióemelés (a program a `Cargo.toml` verzióját mutatja), nincs `latest.json`,
nem kerül a CDN-re vagy a GitHub Releases-be, és a workflow semmilyen titkot nem használ
(`permissions: contents: read`). A kiadás továbbra is `release/kiadas.sh`-val megy, ettől függetlenül.

## Mi NINCS aláírva
* **Nincs kódaláírás:** Windowson nincs Authenticode, macOS-en nincs Apple Developer ID és notarizáció.
  Ezért figyelmeztet a SmartScreen és a Gatekeeper (lásd lent).
* **Nincs kiadási aláírás:** a binárisokat a kiadási kulcs (Ed25519 + ML-DSA-65) nem írja alá, és a
  `latest.json`-ban sincsenek benne. A beépített frissítő nem ezeket ajánlja fel.
* Az **SHA-256** csak azt bizonyítja, hogy a letöltött fájl ugyanaz, amit a GitHub-futás épített (a
  futás oldalán látható összeg ugyanaz, mint a fájlé). Azt nem, hogy kitől származik. Valódi
  felhasználónak ne add oda; arra a rendes, aláírt kiadás való.

## Indítás a GitHubon
1. A repó oldalán: **Actions** → bal oldalt **Test builds (Windows, macOS)** → **Run workflow**.
2. Válaszd ki az ágat (általában `main`), hagyd bepipálva a **Run the test suite** mezőt (kivéve, ha csak
   gyorsan kell egy build), majd **Run workflow**.
3. Egy futás kb. 20–40 perc (a három platform párhuzamosan fut).

A kézi indítás gombja csak akkor látszik, ha a workflow-fájl már az alapértelmezett ágon (`main`) van.

Parancssorból (GitHub CLI):
```bash
gh workflow run testbuilds.yml --ref main -f run_tests=true
gh run watch                                  # a futás követése
gh run download <run-id> -D testbuild/        # az artifactok letöltése
```

## Hol az artifact
A futás oldalán, alul az **Artifacts** részben (bejelentkezés kell):
* `twobsecret-testbuild-windows-x86_64-<commit>`: a `.exe` fájlok, `SHA256SUMS.txt`, `TESTBUILD.txt`;
* `twobsecret-testbuild-macos-aarch64-<commit>` és `...-macos-x86_64-<commit>`: egy `.tar.gz` (benne a
  binárisok futtathatósági joggal) és a `SHA256SUMS.txt`.

**Megőrzés: 7 nap**, utána a GitHub törli. A futás **összegzése** (Summary) platformonként mutatja a
binárisok és az artifact-fájlok SHA-256 összegét, a teszteredményt, a kihagyott és a `#[ignore]`-os teszteket.

Ellenőrzés kicsomagolás után (a mappában, ahol a `SHA256SUMS.txt` van):
```bash
shasum -a 256 -c SHA256SUMS.txt              # macOS
sha256sum -c SHA256SUMS.txt                  # Linux / Git Bash
```
```powershell
Get-FileHash .\twobsecret.exe -Algorithm SHA256   # Windows PowerShell; vesd össze a SHA256SUMS.txt-vel
```

## macOS: első indítás (Gatekeeper)
Melyik kell? `uname -m`: `arm64` → **aarch64**, `x86_64` → **x86_64**.
```bash
tar -xzf twobsecret-testbuild-macos-aarch64.tar.gz -C ~/2bsecret-test
cd ~/2bsecret-test
xattr -d com.apple.quarantine twobsecret twobsecret-server twobsecret-admin
./twobsecret
```
* A böngészőből letöltött fájlok „karantén” jelölést kapnak; aláírás nélkül a macOS ezért nem engedi
  futtatni („nem ellenőrizhető a fejlesztő”). Az `xattr -d com.apple.quarantine` ezt a jelölést veszi le,
  csak ezekről a fájlokról. Ha „No such xattr” a válasz, a jelölés nem volt rajta; ez nem hiba.
* Grafikus út: az első próbálkozás után *Rendszerbeállítások → Adatvédelem és biztonság →
  Megnyitás mindenképp*.
* Ez egyszerű bináris, nem `.app` csomag: nincs Dock-ikon, fájltársítás és Launchpad-bejegyzés.
* Első használatkor a macOS megkérdezheti, hogy a program hozzáférhet-e a kulcskarikához
  (`2bsecret` / `device-protection-key`): **Engedélyezés**. Ebben tárolja az eszközkulcs védelmét.

## Windows: első indítás (SmartScreen)
1. Csomagold ki a letöltött zipet egy saját mappába (például `C:\2bsecret-test\`).
2. Indítsd a `twobsecret.exe`-t. Aláírás nélkül a SmartScreen ezt mutatja: „A Windows megvédte a
   számítógépet”. Kattints a **További információ** linkre, majd a **Futtatás mindenképp** gombra.
3. Másik út: jobb klikk a fájlon → **Tulajdonságok** → alul **Feloldás** (Unblock) → OK. PowerShellben:
   ```powershell
   Get-ChildItem C:\2bsecret-test\*.exe | Unblock-File
   ```
   Ez csak a letöltési jelölést (Mark of the Web) veszi le ezekről a fájlokról; a SmartScreent és a
   Defendert nem kapcsolja ki. Ezeket ne kapcsold ki.
4. Nincs telepítő: nincs Start menü-bejegyzés és fájltársítás. Az eszközkulcsot a DPAPI védi, mint a rendes
   verzióban.

## Adatok
A tesztbuild **ugyanazt** a helyet használja, mint a rendes program: az eszközkulcs a felhasználói
adatmappa `2BSecret/device_keys` alkönyvtárába kerül (Windows: `%LOCALAPPDATA%\2BSecret\device_keys`,
macOS: `~/Library/Application Support/2BSecret/device_keys`). Ha a gépen a rendes 2BSecret is használatban
van, a tesztbuild azt az identitást látja. Teszthez lehetőleg külön felhasználói fiókot vagy gépet használj.

## A tesztek
* Windowson a kulcsvédelem DPAPI, ez a futtatón mindig működik, így minden teszt lefut.
* Windowson a *Windows resources* lépés minden binárist elindít (`twobsecret --version`, `twobsecret-admin --help`,
  `twobsecret-server` paraméter nélkül): egy hibás manifest „side-by-side” hibával itt bukik el. Kiírja a fájlok
  verzióinformációját is, és pirosra vált, ha a `ProductName` nem `2BSecret`, vagy a `ProductVersion` nem a
  `Cargo.toml` verziója (erőforrás nélküli .exe).
* macOS-en a kulcskarika a futtatón nem mindig használható. A kulcstárat igénylő tesztek ilyenkor
  **maguk hagyják ki magukat** (`SKIPPED <teszt> (OS key store unavailable)`), és az összegzés
  *Skipped at run time* része név szerint listázza őket. Ha ott szerepel teszt, az a platformon nincs
  ellenőrizve.
* *Ignored (#[ignore])*: a szándékosan kihagyott tesztek. A `tests/test_server_client.rs` csak Linuxon
  fordul (futó tesztszerver kell hozzá, lásd `scripts/test-server.sh --check --client`), ezért itt nem
  is jelenik meg.
* Ha egy teszt elbukik, a futás piros, de a binárisok ekkor is feltöltődnek, hogy kipróbálhatók
  legyenek. Ilyenkor az összegzés és a napló mutatja, mi bukott el.
