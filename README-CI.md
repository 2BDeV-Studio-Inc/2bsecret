# CI beüzemelése (GitHub Actions)

Másold a repó gyökerébe (a meglévő fájlokat ne írd felül értelmetlenül):

```
.github/workflows/{ci,security,codeql,fuzz}.yml
.github/dependabot.yml
.github/codeql/codeql-config.yml
.cargo/audit.toml
deny.toml
fuzz/            (Cargo.toml, Cargo.lock, fuzz_targets/*.rs)
```

## Egyszeri teendők

1. **Függőségek frissítése** (két valódi RustSec-találat, köztük az ML-KEM/ML-DSA által használt állandó idejű segédkönyvtár):
   ```
   cargo update -p ctutils -p url -p pin-project-lite -p clipboard-win -p async-executor
   cargo test --release --locked
   git add Cargo.lock
   ```
2. **CodeQL**: GitHub → Settings → Code security → "CodeQL analysis" → ha "Default setup" be van kapcsolva, váltsd ki (Disable/Switch to advanced), különben a `codeql.yml` ütközik vele.
3. **Branch protection** (opcionális, ajánlott): Settings → Branches → `main` → "Require status checks": `Test (Linux)`, `Test (Windows)`, `Clippy`, `cargo-deny`.
4. A `fuzz` workflow `nightly` Rustot használ; az első futás hosszabb (cargo-fuzz telepítés).

## Mit csinál mindegyik

- **ci.yml**: build + teszt Linuxon (valódi kulcstárral: ideiglenes D-Bus + gnome-keyring) és Windowson, clippy (csak a correctness/suspicious találatok buktatnak).
- **security.yml**: cargo-deny (sebezhetőség, licenc, forrás) + cargo-audit; hetente is lefut, mert új RustSec-bejegyzés a változatlan kódot is elbuktathatja.
- **codeql.yml**: Rust CodeQL, a teszt/fuzz/site/packaging mappák nélkül.
- **fuzz.yml**: 3 célpont (fájlfejléc, protokoll-JSON, meghívó/visszavonás) PR-nál 60 mp, hetente 15 perc; összeomlásnál feltölti a bemenetet.
- **dependabot.yml**: heti frissítési PR-ok (cargo + actions).

## Tudnivalók

- `cargo fmt --check` nincs bekapcsolva: a kód jelenleg nincs rustfmt-tel formázva (~360 eltérés). Ha egyszer lefuttatod a `cargo fmt`-ot és commitolod, felvehető.
- Az `ignore`-olt két RustSec-azonosító indoklása a `deny.toml`-ban van; az eframe frissítésekor a webbrowser-é megszűnik.
- A fuzz-célpontok lefordulnak (`cargo check`), de a tényleges libFuzzer-futást nem tudtam kipróbálni (nincs itt nightly Rust). Az első CI-futás mutatja meg.
- A workflow-k `@v4`/`@v2` címkékre hivatkoznak. Szigorúbb védelemhez rögzítheted őket commit-hash-re (Dependabot ezt is tudja frissíteni).
