#!/usr/bin/env bash
# 2BSecret kiadás: tesztel, épít, csomagol, aláír, összeállítja a feltöltendő mappát.
#
# A projekt gyökeréből vagy bárhonnan futtatható:
#   bash release/release.sh
#
# Előfeltétel:
#   - a Cargo.toml-ban a kiadandó verzió áll (ez adja a verziószámot),
#   - van release.key (a titkos kiadási kulcs) a projekt gyökerében, vagy add meg: --key FÁJL,
#   - van notes.txt (soronként egy újdonság) és opcionálisan warnings.txt a projekt gyökerében,
#   - telepítve: cargo, cargo-deb (cargo install cargo-deb), sha256sum.
#
# Kapcsolók:
#   --notes FÁJL       újdonságok            (alap: notes.txt)
#   --warnings FÁJL    figyelmeztetések      (alap: warnings.txt, ha létezik)
#   --key FÁJL         titkos kiadási kulcs  (alap: ~/release.key, a repón KÍVÜL; vagy RELEASE_KEY)
#   --transition-key F kulcscsere: a jegyzéket EZZEL (a régi, a már telepített példányok által
#                      ismert) kulccsal írja alá, miközben a programba az új --key kerül.
#   --base-url URL     a CDN mappa címe      (alap: https://cdn.2bdevon.top/2bsecret)
#   --windows-exe FÁJL egy Windowson fordított twobsecret.exe is kerüljön a jegyzékbe
#   --skip-tests       a tesztek kihagyása (nem ajánlott)
#   --prebuilt MAPPA   nem fordít: a MAPPA/twobsecret és MAPPA/twobsecret_<verzió>-1_amd64.deb kerül a
#                      kiadásba (release/build-old-glibc.sh kimenete: target/old-glibc/dist)
#   --upload           építés után feltöltés rsync-kel az UPLOAD_TARGET címre (pl. user@host:/var/www/2bsecret/)
#   --upload-only      nem épít újra: a már kész release-out/<verzió> mappát tölti fel
#   --dry-run          csak kiírja a lépéseket, nem épít és nem ír alá
#
# Kimenet: release-out/<verzió>/  (twobsecret, .deb, latest.json, install.sh, index.html, SHA256SUMS)
# A titkos kulcsot a szkript soha nem másolja és nem tölti fel.

set -euo pipefail

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
ROOT="$(cd "$(dirname "$SELF")/.." && pwd)"
TPL="$ROOT/release"
cd "$ROOT"

KEY="${RELEASE_KEY:-$HOME/release.key}"
TRANSITION_KEY=""
NOTES="$ROOT/notes.txt"
WARNINGS="$ROOT/warnings.txt"
BASE_URL="https://cdn.2bdevon.top/2bsecret"
WIN_EXE=""
SKIP_TESTS=0
UPLOAD=0
UPLOAD_ONLY=0
DRY=0
PREBUILT=""

while [ $# -gt 0 ]; do
  case "$1" in
    --notes) NOTES="$2"; shift 2 ;;
    --warnings) WARNINGS="$2"; shift 2 ;;
    --key) KEY="$2"; shift 2 ;;
    --transition-key) TRANSITION_KEY="$2"; shift 2 ;;
    --base-url) BASE_URL="${2%/}"; shift 2 ;;
    --windows-exe) WIN_EXE="$2"; shift 2 ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    --upload) UPLOAD=1; shift ;;
    --upload-only) UPLOAD=1; UPLOAD_ONLY=1; shift ;;
    --dry-run) DRY=1; shift ;;
    --prebuilt) PREBUILT="${2%/}"; shift 2 ;;
    -h|--help) sed -n '2,30p' "$SELF"; exit 0 ;;
    *) echo "Ismeretlen kapcsoló: $1 (lásd: bash release/release.sh --help)" >&2; exit 2 ;;
  esac
done

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '\033[32m✓ %s\033[0m\n' "$*"; }
warn() { printf '\033[33m! %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[31mHIBA: %s\033[0m\n' "$*" >&2; exit 1; }
run()  { if [ "$DRY" = 1 ]; then echo "[dry-run] $*"; else "$@"; fi; }

# ---- 0. előellenőrzések ------------------------------------------------------
say "0. Előellenőrzések"
command -v cargo >/dev/null || die "A cargo nincs telepítve."
command -v sha256sum >/dev/null || die "A sha256sum hiányzik."
[ -f Cargo.toml ] || die "Nem találom a Cargo.toml-t itt: $ROOT"
cargo deb --version >/dev/null 2>&1 || die "A cargo-deb hiányzik. Telepítés: cargo install cargo-deb"
[ -f "$TPL/install.sh.tpl" ] && [ -f "$TPL/index.html.tpl" ] || die "Hiányoznak a sablonok a $TPL mappából."
[ -f "$KEY" ] || die "Nincs kiadási kulcs: $KEY (létrehozás: cargo run --release --bin twobsecret-release -- keygen --out release.key)"
[ -z "$TRANSITION_KEY" ] || [ -f "$TRANSITION_KEY" ] || die "Nincs átmeneti kulcs: $TRANSITION_KEY"
[ -f "$NOTES" ] || die "Nincs újdonság-fájl: $NOTES (soronként egy újdonság)."
if [ ! -f "$WARNINGS" ]; then warn "Nincs figyelmeztetés-fájl ($WARNINGS), figyelmeztetés nélkül adom ki."; WARNINGS=""; fi
[ -z "$WIN_EXE" ] || [ -f "$WIN_EXE" ] || die "Nem találom a Windows exe-t: $WIN_EXE"

VERSION="$(sed -n 's/^version *= *"\([^"]*\)".*/\1/p' Cargo.toml | head -1)"
[ -n "$VERSION" ] || die "Nem olvasható a verzió a Cargo.toml-ból."
ok "Kiadandó verzió (Cargo.toml): $VERSION"

# A kulcs egyezik-e azzal, ami a programba van fordítva? Ha nem, a program elutasítaná a frissítést.
if [ "$DRY" = 0 ]; then
  cargo build --release --locked --bin twobsecret-release >/dev/null 2>&1 || die "A kiadó-eszköz nem fordul (cargo build --release --bin twobsecret-release)."
  TOOL="$ROOT/target/release/twobsecret-release"
  PUBKEYS="$("$TOOL" pubkeys --key "$KEY")" || die "A kulcsfájl nem olvasható."
  ED_PK="$(printf '%s\n' "$PUBKEYS" | grep -o '"[A-Za-z0-9+/=]\{40,\}"' | sed -n 1p | tr -d '"')"
  [ -n "$ED_PK" ] || die "Nem sikerült kiolvasni a publikus kulcsot a kulcsfájlból."
  grep -qF "$ED_PK" src/update_keys.rs || die "A release.key publikus kulcsa NINCS benne a src/update_keys.rs fájlban.
  A mostani kulccsal aláírt frissítést a program elutasítaná.
  Futtasd: cargo run --release --bin twobsecret-release -- pubkeys --key release.key
  és másold az eredményt a src/update_keys.rs UPDATE_KEYS tömbjébe."
  ok "A release.key megegyezik a programba fordított kulccsal."
  if [ -n "$TRANSITION_KEY" ]; then
    OLD_ED="$("$TOOL" pubkeys --key "$TRANSITION_KEY" | grep -o '"[A-Za-z0-9+/=]\{40,\}"' | sed -n 1p | tr -d '"')"
    [ -n "$OLD_ED" ] || die "Az átmeneti kulcs nem olvasható."
    [ "$OLD_ED" != "$ED_PK" ] || die "Az --transition-key ugyanaz, mint a --key: ilyenkor nincs szükség rá."
    if grep -qF "$OLD_ED" src/update_keys.rs; then
      die "A régi (átmeneti) kulcs még benne van a src/update_keys.rs fájlban: a kicserélendő kulcsot onnan ki kell venni, különben az új verzió is megbízna benne."
    fi
    warn "ÁTMENETI KIADÁS: a latest.json a régi kulccsal lesz aláírva, hogy a régi példányok elfogadják; az új verzió már csak az új kulcsot ismeri."
  fi
else
  TOOL="$ROOT/target/release/twobsecret-release"
fi

OUT="$ROOT/release-out/$VERSION"
DEB_NAME="twobsecret_${VERSION}-1_amd64.deb"

if [ "$UPLOAD_ONLY" = 1 ]; then
  [ -d "$OUT" ] || die "Nincs kész kimeneti mappa: $OUT (előbb futtasd a kiadást feltöltés nélkül)."
  ok "Meglévő kimenet feltöltése: $OUT"
else
  # ---- 1. tesztek --------------------------------------------------------------
  say "1. Tesztek"
  if [ "$SKIP_TESTS" = 1 ]; then warn "A tesztek kihagyva."; else run cargo test --release --locked; fi

  # ---- 2. fordítás és csomag ---------------------------------------------------
  DEB_NAME="twobsecret_${VERSION}-1_amd64.deb"
  if [ -n "$PREBUILT" ]; then
    say "2. Előre fordított bináris és .deb: $PREBUILT"
    BIN="$PREBUILT/twobsecret"
    DEB="$PREBUILT/$DEB_NAME"
  else
    say "2. Fordítás és .deb csomag"
    run cargo build --release --locked
    run cargo deb --locked --no-build
    BIN="$ROOT/target/release/twobsecret"
    DEB="$ROOT/target/debian/$DEB_NAME"
  fi
  if [ "$DRY" = 0 ]; then
    [ -f "$BIN" ] || die "Hiányzik a bináris: $BIN"
    [ -f "$DEB" ] || die "Hiányzik a csomag: $DEB (a cargo-deb másik nevet adott? lásd: ls target/debian/)"
  fi
  ok "Bináris: $BIN"
  ok "Csomag: $DEB"

  # ---- 3. aláírás --------------------------------------------------------------
  say "3. Aláírt jegyzék (latest.json)"
  OUT="$ROOT/release-out/$VERSION"
  if [ -e "$OUT" ] && [ "$DRY" = 0 ]; then
    die "Már létezik: $OUT. Ugyanazt a verziót ne adjuk ki kétszer (a hash-ek megváltoznának). Növeld a verziót, vagy töröld a mappát, ha tudod, hogy még nem töltötted fel."
  fi
  run mkdir -p "$OUT"

  SIGN_KEY="${TRANSITION_KEY:-$KEY}"
  SIGN=("$TOOL" sign --key "$SIGN_KEY" --version "$VERSION" --base-url "$BASE_URL"
        --artifact "linux-x86_64:binary=$BIN" --artifact "linux-x86_64:deb=$DEB"
        --notes "$NOTES" --out "$OUT/latest.json")
  [ -z "$WARNINGS" ] || SIGN+=(--warnings "$WARNINGS")
  [ -z "$WIN_EXE" ] || SIGN+=(--artifact "windows-x86_64:binary=$WIN_EXE")
  run "${SIGN[@]}"
  run "$TOOL" verify --key "$SIGN_KEY" --file "$OUT/latest.json"

  # ---- 4. a feltöltendő mappa összeállítása -----------------------------------
  say "4. Kimeneti mappa: $OUT"
  if [ "$DRY" = 1 ]; then
    echo "[dry-run] fájlok másolása, sablonok kitöltése, SHA256SUMS"
  else
    cp "$BIN" "$OUT/twobsecret"
    cp "$DEB" "$OUT/$DEB_NAME"
    [ -z "$WIN_EXE" ] || cp "$WIN_EXE" "$OUT/twobsecret.exe"

    DEB_SHA="$(sha256sum "$OUT/$DEB_NAME" | awk '{print $1}')"
    BIN_SHA="$(sha256sum "$OUT/twobsecret" | awk '{print $1}')"
    DEB_SIZE="$(awk -v b="$(stat -c %s "$OUT/$DEB_NAME")" 'BEGIN{printf "%.1f", b/1000000}')"
    BIN_SIZE="$(awk -v b="$(stat -c %s "$OUT/twobsecret")" 'BEGIN{printf "%.1f", b/1000000}')"

    render() {
      sed -e "s|{{VERSION}}|$VERSION|g" -e "s|{{DEB_SHA}}|$DEB_SHA|g" -e "s|{{BIN_SHA}}|$BIN_SHA|g" \
          -e "s|{{DEB_SIZE}}|$DEB_SIZE|g" -e "s|{{BIN_SIZE}}|$BIN_SIZE|g" "$1" > "$2"
    }
    render "$TPL/install.sh.tpl" "$OUT/install.sh"
    render "$TPL/index.html.tpl" "$OUT/index.html"
    chmod +x "$OUT/install.sh"
    if grep -q '{{' "$OUT/install.sh" "$OUT/index.html"; then die "Kitöltetlen helyőrző maradt a sablonokban."; fi
    bash -n "$OUT/install.sh" || die "Az install.sh szintaxishibás."

    ( cd "$OUT" && sha256sum twobsecret "$DEB_NAME" $( [ -z "$WIN_EXE" ] || echo twobsecret.exe ) install.sh index.html latest.json > SHA256SUMS )
    ok "Elkészült:"
    ls -l "$OUT" | sed 's/^/    /'
  fi
fi

# ---- 5. feltöltés (opcionális) -----------------------------------------------
if [ "$UPLOAD" = 1 ]; then
  say "5. Feltöltés"
  [ -n "${UPLOAD_TARGET:-}" ] || die "Állítsd be az UPLOAD_TARGET környezeti változót, pl. UPLOAD_TARGET=user@host:/var/www/cdn/2bsecret/"
  command -v rsync >/dev/null || die "Az rsync nincs telepítve."
  echo "Cél: $UPLOAD_TARGET"
  if [ "$DRY" = 0 ]; then
    read -r -p "Feltöltöd? (i/N) " a
    [ "$a" = "i" ] || [ "$a" = "I" ] || die "Megszakítva, nem töltöttem fel semmit."
  fi
  # Előbb a fájlok, a jegyzék utoljára: így a latest.json soha nem mutat hiányzó fájlra.
  run rsync -av --exclude latest.json --exclude SHA256SUMS "$OUT/" "$UPLOAD_TARGET"
  run rsync -av "$OUT/latest.json" "$UPLOAD_TARGET"

  if [ "$DRY" = 0 ] && command -v curl >/dev/null; then
    say "Ellenőrzés a CDN-ről"
    fail=0
    for f in twobsecret "$DEB_NAME"; do
      want="$(sha256sum "$OUT/$f" | awk '{print $1}')"
      got="$(curl -fsSL "$BASE_URL/$f" | sha256sum | awk '{print $1}')" || got="letöltési hiba"
      if [ "$want" = "$got" ]; then ok "$f egyezik a CDN-en"; else warn "$f ELTÉR a CDN-en (várt $want, kapott $got)"; fail=1; fi
    done
    [ "$fail" = 0 ] || die "A CDN-en lévő fájlok nem egyeznek az aláírttal. Ellenőrizd a gyorsítótárat, a feltöltést."
  fi
else
  say "Feltöltés"
  echo "Töltsd fel a $OUT mappa tartalmát (latest.json utoljára) ide: $BASE_URL/"
  echo "Vagy futtasd újra: UPLOAD_TARGET=user@host:/út/ bash release/release.sh --upload"
fi

say "Kész: $VERSION"
echo "Mentsd el a release.key-t offline helyre, és ne töltsd fel sehová."
