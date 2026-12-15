#!/usr/bin/env bash
# 2BSecret: EGY PARANCSOS KIADÁS.
#   bash release/kiadas.sh              teszt + build + .deb + ellenőrzés + aláírás + kimeneti mappa
#   bash release/kiadas.sh --upload     ugyanez, és feltölti (UPLOAD_TARGET kell)
#
# Amit magától megcsinál:
#   - a verziót a Cargo.toml-ból veszi, ellenőrzi a kulcsot és a notes.txt-t,
#   - ha ugyanennek a verziónak már van kész kimeneti mappája, TÖRLI és újraépíti
#     (kivéve, ha az már fel volt töltve: ekkor megáll, vagy --force-ra újraépít),
#   - lefuttatja a teszteket, buildel, .deb-et csomagol, és MEGNÉZI a deb tartalmát,
#   - ha van ~/release-old.key, átmeneti (kulcscserés) kiadást csinál vele,
#   - aláír, ellenőriz, összeállítja a release-out/<verzió>/ mappát.
#
# Kapcsolók:
#   --skip-tests     a tesztek kihagyása (gyors újraépítéshez)
#   --upload         feltöltés rsync-kel (UPLOAD_TARGET=user@host:/út/), a latest.json utoljára
#   --force          már feltöltött verzió újraépítése is (a CDN-en lévő fájl hash-e eltérni fog!)
#   --prune          a régebbi verziók kimeneti mappáinak törlése (csak a mostani marad)
#   --no-transition  a ~/release-old.key-t ne használja, akkor sem, ha létezik
#   --key FÁJL       másik kiadási kulcs (alap: ~/release.key vagy RELEASE_KEY)
#   --notes FÁJL     másik újdonság-fájl (alap: notes.txt)
#   --windows-exe F  Windowson fordított twobsecret.exe is kerüljön a jegyzékbe
#   --old-glibc      a bináris és a .deb Debian 12 konténerben épül (release/build-old-glibc.sh,
#                    glibc <= 2.36); docker vagy podman kell. Alapból a hoston épül, mint eddig.
#   -h, --help       ez a súgó
set -euo pipefail

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
ROOT="$(cd "$(dirname "$SELF")/.." && pwd)"
cd "$ROOT"

SKIP_TESTS=0; UPLOAD=0; FORCE=0; PRUNE=0; NO_TRANSITION=0; OLD_GLIBC=0
KEY="${RELEASE_KEY:-$HOME/release.key}"
OLD_KEY="${RELEASE_OLD_KEY:-$HOME/release-old.key}"
NOTES="$ROOT/notes.txt"; WIN_EXE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --skip-tests) SKIP_TESTS=1; shift ;;
    --upload) UPLOAD=1; shift ;;
    --force) FORCE=1; shift ;;
    --prune) PRUNE=1; shift ;;
    --no-transition) NO_TRANSITION=1; shift ;;
    --old-glibc) OLD_GLIBC=1; shift ;;
    --key) KEY="$2"; shift 2 ;;
    --notes) NOTES="$2"; shift 2 ;;
    --windows-exe) WIN_EXE="$2"; shift 2 ;;
    -h|--help) sed -n '2,25p' "$SELF"; exit 0 ;;
    *) echo "Ismeretlen kapcsoló: $1 (súgó: bash release/kiadas.sh --help)" >&2; exit 2 ;;
  esac
done

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '\033[32m✓ %s\033[0m\n' "$*"; }
warn() { printf '\033[33m! %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[31mHIBA: %s\033[0m\n' "$*" >&2; exit 1; }

say "A. Előkészítés"
[ -f Cargo.toml ] || die "Nincs Cargo.toml itt: $ROOT"
VERSION="$(sed -n 's/^version *= *"\([^"]*\)".*/\1/p' Cargo.toml | head -1)"
[ -n "$VERSION" ] || die "Nem olvasható a verzió a Cargo.toml-ból."
ok "Verzió: $VERSION"
for c in cargo sha256sum dpkg-deb; do command -v "$c" >/dev/null || die "Hiányzik: $c"; done
if ! cargo deb --version >/dev/null 2>&1; then
  warn "A cargo-deb hiányzik, telepítem (egyszeri, pár perc)."
  cargo install cargo-deb --locked || die "A cargo-deb telepítése nem sikerült."
fi
[ -f "$KEY" ] || die "Nincs kiadási kulcs: $KEY"
[ -f "$NOTES" ] || die "Nincs újdonság-fájl: $NOTES (soronként egy újdonság)."
[ -s "$NOTES" ] || die "Üres az újdonság-fájl: $NOTES"

# A titkos kulcs ne lehessen a repó része.
if command -v git >/dev/null && git rev-parse --git-dir >/dev/null 2>&1; then
  if git ls-files --error-unmatch release.key >/dev/null 2>&1; then
    die "A release.key be van téve a git-be! Vedd ki: git rm --cached release.key"
  fi
  case "$(cd "$(dirname "$KEY")" && pwd)/$(basename "$KEY")" in
    "$ROOT"/*) warn "A kulcs a projektmappán belül van ($KEY). Tedd át a repón kívülre." ;;
  esac
  if [ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]; then
    warn "Vannak nem commitolt módosítások: a kiadott bináris eltérhet a gitben lévő forrástól."
  fi
fi

TRANS=()
if [ "$NO_TRANSITION" = 0 ] && [ -f "$OLD_KEY" ]; then
  warn "Van régi kulcs ($OLD_KEY): ÁTMENETI KIADÁS, a jegyzéket a régi kulccsal írom alá."
  warn "Ha az átmeneti kiadás már kint van, töröld a régi kulcsot, vagy használd a --no-transition kapcsolót."
  TRANS=(--transition-key "$OLD_KEY")
fi

OUT="$ROOT/release-out/$VERSION"
if [ -e "$OUT" ]; then
  if [ -e "$OUT/.uploaded" ] && [ "$FORCE" = 0 ]; then
    die "A $VERSION már fel lett töltve. Az újraépítés más hash-t adna, a kliensek hibát kapnának. Növeld a verziót a Cargo.toml-ban, vagy --force (ha tudod, mit csinálsz)."
  fi
  ok "Már létező $VERSION kimenet törlése, újraépítés."
  rm -rf -- "$OUT"
fi
if [ "$PRUNE" = 1 ] && [ -d "$ROOT/release-out" ]; then
  for d in "$ROOT"/release-out/*/; do
    [ -d "$d" ] || continue
    [ "$(basename "$d")" = "$VERSION" ] || { rm -rf -- "$d"; ok "Régi kimenet törölve: $(basename "$d")"; }
  done
fi

if [ "$OLD_GLIBC" = 1 ]; then
  say "B0. Build Debian 12 konténerben (glibc <= 2.36)"
  bash "$ROOT/release/build-old-glibc.sh" || die "A konténeres build vagy a glibc-ellenőrzés nem sikerült."
fi

say "B. Teszt, build, csomag, aláírás (release.sh)"
ARGS=(--key "$KEY" --notes "$NOTES")
[ "$OLD_GLIBC" = 0 ] || ARGS+=(--prebuilt "$ROOT/target/old-glibc/dist")
[ "${#TRANS[@]}" -eq 0 ] || ARGS+=("${TRANS[@]}")
[ "$SKIP_TESTS" = 0 ] || ARGS+=(--skip-tests)
[ -z "$WIN_EXE" ] || ARGS+=(--windows-exe "$WIN_EXE")
bash "$ROOT/release/release.sh" "${ARGS[@]}"

say "C. A kész csomag ellenőrzése"
DEB="$OUT/twobsecret_${VERSION}-1_amd64.deb"
[ -f "$DEB" ] || die "Nincs deb a kimenetben: $DEB"
LIST="$(dpkg-deb -c "$DEB")"
bad=0
echo "$LIST" | grep -q 'usr/bin/twobsecret$'  && ok "twobsecret a csomagban" || { warn "HIÁNYZIK a /usr/bin/twobsecret"; bad=1; }
echo "$LIST" | grep -q 'twobsecret-server$'   && ok "twobsecret-server a csomagban" || warn "nincs twobsecret-server a csomagban (szándékos?)"
echo "$LIST" | grep -q 'twobsecret-release'   && { warn "A twobsecret-release NE legyen a csomagban (kiadói eszköz)"; bad=1; } || ok "twobsecret-release nincs a csomagban"
echo "$LIST" | grep -q '\.desktop$'           && ok ".desktop fájl a csomagban" || { warn "HIÁNYZIK a .desktop fájl (nem lesz az alkalmazásközpontban)"; bad=1; }
echo "$LIST" | grep -qi 'mime'                && ok "MIME-leírás a csomagban" || warn "nincs MIME-leírás a csomagban"
echo "$LIST" | grep -Eq 'icons?/|\.png$|\.svg$' && ok "ikon a csomagban" || warn "nincs ikon a csomagban"
DEPS="$(dpkg-deb -f "$DEB" Depends)"
echo "$DEPS" | grep -Eq 'libxkbcommon([^0-9a-z]|$)' && { warn "Hibás függőségnév: libxkbcommon (helyesen libxkbcommon0)"; bad=1; }
# glibc-igény: a csomag ELF-fájljainak tényleges GLIBC_x.y szimbólumai (objdump -T) és a Depends.
# 2.36 fölött HIBA: az önfrissítő ezt a binárist tenné a régebbi gépekre is.
bash "$ROOT/release/build-old-glibc.sh" --check-only "$DEB" \
  || die "A csomag glibc-igénye 2.36 fölött van. Építsd Debian 12 konténerben: bash release/kiadas.sh --old-glibc
  (a most létrejött $OUT mappa nincs feltöltve; a következő futás újraépíti)."
[ "$bad" = 0 ] || warn "A csomagban hibák vannak (fent). A kiadást fel tudod tölteni, de érdemes előbb javítani és újra futtatni."

ver_out="$("$OUT/twobsecret" --version 2>/dev/null || true)"
case "$ver_out" in *"$VERSION"*) ok "A bináris verziója egyezik: $ver_out" ;; *) warn "A bináris --version kimenete nem tartalmazza a $VERSION-t: '$ver_out'" ;; esac
( cd "$OUT" && sha256sum -c SHA256SUMS >/dev/null ) && ok "SHA256SUMS rendben" || die "A SHA256SUMS nem egyezik a fájlokkal."

if [ "$UPLOAD" = 1 ]; then
  say "D. Feltöltés"
  bash "$ROOT/release/release.sh" --upload-only --key "$KEY" ${TRANS[@]+"${TRANS[@]}"} --notes "$NOTES"
  touch "$OUT/.uploaded"
  ok "Feltöltve; a mappa megjelölve (.uploaded), a következő futás nem építi újra véletlenül."
else
  say "D. Feltöltés"
  echo "Nincs feltöltve. Kézzel: a $OUT mappa tartalmát töltsd fel, a latest.json LEGUTOLJÁRA."
  echo "Vagy: UPLOAD_TARGET=user@host:/út/ bash release/kiadas.sh --upload"
fi

say "Kész: $VERSION"
echo "Kimenet: $OUT"
[ "${#TRANS[@]}" -eq 0 ] || warn "Átmeneti kiadás volt: a feltöltés és a tesztelés után töröld a $OLD_KEY fájlt."
