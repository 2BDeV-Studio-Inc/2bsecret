#!/usr/bin/env bash
# 2BSecret: kiadási build Debian 12 (bookworm, glibc 2.36) konténerben.
#
#   bash release/build-old-glibc.sh            build + .deb + glibc-ellenőrzés
#   bash release/build-old-glibc.sh --check-only [DEB]   csak ellenőrzés (alap: a meglévő kimenet .deb-je)
#   bash release/build-old-glibc.sh --show-mounts        kiírja a konténer csatolásait, nem fut semmi
#
# Miért: a fejlesztői gépen fordított bináris a gép glibc-jét kéri (pl. >= 2.43), így a .deb csak nagyon
# új rendszeren települ, és az önfrissítő is ilyen binárist tenne a régebbi gépekre. A Debian 12-ben
# fordított bináris glibc 2.36-tal (Debian 12, Ubuntu 22.10+) és újabbal is fut.
#
# Kimenet: target/old-glibc/dist/  (twobsecret, twobsecret_<verzió>-1_amd64.deb)
#   - ezt a mappát a release.sh --prebuilt kapcsolója, illetve a kiadas.sh --old-glibc használja;
#   - a fordítás a target/old-glibc/ mappában történik, a host target/release-ét nem érinti.
#
# Kell: docker vagy podman (CONTAINER=podman kényszeríthető). Az első futás letölti a képet és
# felteszi a rendszercsomagokat és a cargo-deb-et (pár perc); utána a réteg gyorsítótárból jön.
# A Rust verziója a hoston futó rustc-é (RUST_VERSION felülírja), hogy a két build egyezzen.
# Kulcsot, jelszót a szkript nem olvas és nem lát; a konténer csak a projektmappát kapja meg,
# azt is CSAK OLVASHATÓAN: írni egyedül a target/old-glibc/ mappába tud (a fordítás és a cargo-deb
# kimenete, a cargo-home). Így a konténerben futó build-szkriptek sem írhatnak, mozgathatnak vagy
# törölhetnek semmit a repóban (pl. a scripts/ vagy a release-out/ mappában).
set -euo pipefail

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
ROOT="$(cd "$(dirname "$SELF")/.." && pwd)"
cd "$ROOT"

MAX_GLIBC="2.36"
CHECK_ONLY=0
CHECK_DEB=""
SHOW_MOUNTS=0
while [ $# -gt 0 ]; do
  case "$1" in
    --check-only) CHECK_ONLY=1; shift; if [ $# -gt 0 ] && [ "${1#-}" = "$1" ]; then CHECK_DEB="$1"; shift; fi ;;
    --show-mounts) SHOW_MOUNTS=1; shift ;;
    -h|--help) sed -n '2,22p' "$SELF"; exit 0 ;;
    *) echo "Ismeretlen kapcsoló: $1 (súgó: --help)" >&2; exit 2 ;;
  esac
done

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '\033[32m✓ %s\033[0m\n' "$*"; }
die()  { printf '\033[31mHIBA: %s\033[0m\n' "$*" >&2; exit 1; }

VERSION="$(sed -n 's/^version *= *"\([^"]*\)".*/\1/p' Cargo.toml | sed -n 1p)"
[ -n "$VERSION" ] || die "Nem olvasható a verzió a Cargo.toml-ból."
TDIR="$ROOT/target/old-glibc"
DIST="$TDIR/dist"
# A konténer csatolásai: a repó csak olvasható, egyedül a target/old-glibc írható.
MOUNTS=(-v "$ROOT:/src:ro" -v "$TDIR:/src/target/old-glibc:rw")
if [ "$SHOW_MOUNTS" = 1 ]; then
  printf '%s\n' "${MOUNTS[@]}"
  exit 0
fi
DEB_NAME="twobsecret_${VERSION}-1_amd64.deb"

# Verzió-összehasonlítás: igaz, ha $1 <= $2 (pl. 2.34 <= 2.36).
ver_le() { [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | sed -n 1p)" = "$1" ]; }

# A .deb tényleges glibc-igénye: a csomagból kicsomagolt ELF-fájlok GLIBC_x.y szimbólumverziói
# (objdump -T) és a Depends mező libc6-feltétele. Bármelyik 2.36 fölött: hiba.
check_deb() {
  local deb="$1" tmp maxsym maxdep f v
  command -v objdump >/dev/null || die "Hiányzik az objdump (binutils)."
  command -v dpkg-deb >/dev/null || die "Hiányzik a dpkg-deb."
  [ -f "$deb" ] || die "Nincs ilyen csomag: $deb"
  tmp="$(mktemp -d)"; trap 'rm -rf -- "$tmp"' RETURN
  dpkg-deb -x "$deb" "$tmp"
  maxsym=""
  while IFS= read -r -d '' f; do
    [ "$(od -An -tx1 -N4 "$f" | tr -d ' \n')" = 7f454c46 ] || continue
    v="$(objdump -T "$f" | grep -o 'GLIBC_[0-9]\+\.[0-9]\+\(\.[0-9]\+\)\?' | sed 's/GLIBC_//' | sort -V | tail -1)"
    [ -n "$v" ] || continue
    printf '  %-40s GLIBC_%s\n' "${f#"$tmp"}" "$v"
    if [ -z "$maxsym" ] || ! ver_le "$v" "$maxsym"; then maxsym="$v"; fi
  done < <(find "$tmp" -type f -print0)
  [ -n "$maxsym" ] || die "A csomagban nincs glibc-t használó ELF-fájl (hibás csomag?)."
  maxdep="$(dpkg-deb -f "$deb" Depends | grep -o 'libc6 (>= [0-9.]*)' | sed 's/^libc6 (>= //; s/)$//' | sort -V | tail -1)"
  echo "  Depends: libc6 (>= ${maxdep:-?})"
  ver_le "$maxsym" "$MAX_GLIBC" || die "A csomag binárisai GLIBC_$maxsym-t kérnek (megengedett: legfeljebb $MAX_GLIBC)."
  [ -z "$maxdep" ] || ver_le "$maxdep" "$MAX_GLIBC" || die "A Depends libc6 >= $maxdep-t kér (megengedett: legfeljebb $MAX_GLIBC)."
  ok "glibc-igény: GLIBC_$maxsym (Depends: libc6 >= ${maxdep:-?}), legfeljebb $MAX_GLIBC"
}

if [ "$CHECK_ONLY" = 1 ]; then
  CHECK_DEB="${CHECK_DEB:-$DIST/$DEB_NAME}"
  say "Ellenőrzés: $CHECK_DEB"
  check_deb "$CHECK_DEB"
  exit 0
fi

say "A. Konténer-futtató"
ENGINE="${CONTAINER:-}"
if [ -z "$ENGINE" ]; then
  if command -v docker >/dev/null && docker info >/dev/null 2>&1; then ENGINE=docker
  elif command -v podman >/dev/null; then ENGINE=podman
  else die "Nincs használható docker vagy podman (vagy a docker démon nem érhető el ezzel a felhasználóval)."
  fi
fi
ok "Futtató: $ENGINE"

RUST_VERSION="${RUST_VERSION:-$(rustc --version 2>/dev/null | awk '{print $2}')}"
[ -n "$RUST_VERSION" ] || RUST_VERSION="latest"
BASE="docker.io/library/rust:${RUST_VERSION}-slim-bookworm"
[ "$RUST_VERSION" != "latest" ] || BASE="docker.io/library/rust:slim-bookworm"
CARGO_DEB_VERSION="${CARGO_DEB_VERSION:-$(cargo deb --version 2>/dev/null | awk '{print $2}')}"
IMAGE="twobsecret-build:bookworm-rust${RUST_VERSION}-deb${CARGO_DEB_VERSION:-latest}"
ok "Alapkép: $BASE"

say "B. Build-kép ($IMAGE)"
if ! "$ENGINE" image inspect "$IMAGE" >/dev/null 2>&1; then
  DEB_PIN=""; [ -z "$CARGO_DEB_VERSION" ] || DEB_PIN="--version $CARGO_DEB_VERSION"
  # A rendszercsomagok ugyanazok, mint a CI-ban (.github/workflows/ci.yml); dpkg-dev a $auto függőségekhez.
  "$ENGINE" build -t "$IMAGE" - <<EOF
FROM $BASE
RUN apt-get update && apt-get install -y --no-install-recommends \
      pkg-config libdbus-1-dev libxkbcommon-dev libgtk-3-dev dpkg-dev binutils \
    && rm -rf /var/lib/apt/lists/*
RUN cargo install cargo-deb --locked $DEB_PIN && rm -rf /usr/local/cargo/registry
EOF
fi
ok "Build-kép kész"

say "C. Fordítás és .deb a konténerben"
mkdir -p "$TDIR/cargo-home" "$DIST"
USER_ARGS=(--user "$(id -u):$(id -g)")
[ "$ENGINE" != podman ] || USER_ARGS=(--userns=keep-id --user "$(id -u):$(id -g)")
"$ENGINE" run --rm "${USER_ARGS[@]}" \
  "${MOUNTS[@]}" -w /src \
  -e HOME=/tmp \
  -e CARGO_HOME=/src/target/old-glibc/cargo-home \
  -e CARGO_TARGET_DIR=/src/target/old-glibc \
  -e PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  "$IMAGE" \
  bash -euo pipefail -c '
    ldd --version 2>&1 | sed -n 1p
    cargo build --release --locked --bin twobsecret --bin twobsecret-server --bin twobsecret-admin
    cargo deb --locked --no-build
  '

BUILT_DEB="$TDIR/debian/$DEB_NAME"
[ -f "$BUILT_DEB" ] || die "Hiányzik a csomag: $BUILT_DEB"
cp "$TDIR/release/twobsecret" "$DIST/twobsecret"
cp "$BUILT_DEB" "$DIST/$DEB_NAME"
ok "Kimenet: $DIST"

say "D. A .deb tényleges glibc-igénye"
check_deb "$DIST/$DEB_NAME"
# A külön szállított bináris is (az önfrissítő ezt tölti le).
v="$(objdump -T "$DIST/twobsecret" | grep -o 'GLIBC_[0-9]\+\.[0-9]\+\(\.[0-9]\+\)\?' | sed 's/GLIBC_//' | sort -V | tail -1)"
ver_le "$v" "$MAX_GLIBC" || die "A különálló twobsecret bináris GLIBC_$v-t kér (legfeljebb $MAX_GLIBC)."
ok "A különálló bináris: GLIBC_$v"
# A csomagban lévő bináris ugyanaz-e, mint a különálló (a cargo-deb a konténeres buildet csomagolta-e).
tmp="$(mktemp -d)"; dpkg-deb -x "$DIST/$DEB_NAME" "$tmp"
cmp -s "$tmp/usr/bin/twobsecret" "$DIST/twobsecret" || { rm -rf -- "$tmp"; die "A .deb-ben lévő twobsecret nem a konténerben fordított bináris."; }
rm -rf -- "$tmp"
ok "A .deb a konténerben fordított binárist tartalmazza"
echo
echo "Kiadás ezzel: bash release/kiadas.sh --old-glibc   (a tulajdonos futtatja)"
