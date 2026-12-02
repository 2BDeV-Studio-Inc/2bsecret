#!/usr/bin/env bash
# 2BSecret telepítő Debian / Ubuntu rendszerre.
#
# Mit csinál:
#   1. feltelepíti azokat a rendszerkönyvtárakat, amelyek a program futásához kellenek,
#   2. letölti a .deb csomagot a CDN-ről,
#   3. ellenőrzi a SHA-256 értékét,
#   4. telepíti (apt install ./fájl.deb).
#
# Használat (olvasd el, mielőtt futtatod):
#   bash install.sh              teljes telepítés
#   bash install.sh --deps-only  csak a függőségek (ha a .deb-et már letöltötted)
#   bash install.sh --dry-run    kiírja, mit tenne, de nem változtat semmit
#
# Új kiadásnál csak az alábbi három sort kell átírni.
VERSION="{{VERSION}}"
DEB="twobsecret_${VERSION}-1_amd64.deb"
SHA256="{{DEB_SHA}}"
BASE_URL="https://cdn.2bdevon.top/2bsecret"

set -euo pipefail

DRY=0
DEPS_ONLY=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    --deps-only) DEPS_ONLY=1 ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "Ismeretlen kapcsoló: $a (lásd: bash install.sh --help)" >&2; exit 2 ;;
  esac
done

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
warn() { printf '\033[33m%s\033[0m\n' "$*" >&2; }
die()  { printf '\033[31mHiba: %s\033[0m\n' "$*" >&2; exit 1; }
run()  { if [ "$DRY" = 1 ]; then echo "[dry-run] $*"; else "$@"; fi; }

# ---- környezet ellenőrzése ------------------------------------------------
command -v apt-get >/dev/null 2>&1 || die "Ez a telepítő csak apt-alapú rendszerre (Debian, Ubuntu, Mint, Pop!_OS) való. Más rendszeren használd az önálló 'twobsecret' bináris letöltését."

ARCH="$(dpkg --print-architecture 2>/dev/null || echo unknown)"
[ "$ARCH" = "amd64" ] || die "A csomag amd64 rendszerre készült, ez a gép: $ARCH."

if [ "$(id -u)" -eq 0 ]; then
  SUDO=""
else
  command -v sudo >/dev/null 2>&1 || die "Root jog kell hozzá, és a sudo nincs telepítve. Futtasd rootként."
  SUDO="sudo"
fi

# ---- 1. függőségek ----------------------------------------------------------
# Egy részük a .deb-ben is szerepel, de a grafikus felület néhány könyvtárat futás közben tölt be
# (dlopen), ezeket a csomagkezelő nem látja előre.
PKGS=(
  ca-certificates
  libdbus-1-3          # kulcstár (D-Bus)
  libgl1               # grafikus megjelenítés
  libegl1
  libxkbcommon0        # billentyűzet
  libxkbcommon-x11-0
  libx11-6
  libxcb1
  libxcb-render0
  libxcb-shape0
  libxcb-xfixes0
  libxcursor1
  libxi6
  libxrandr2
  libwayland-client0   # Wayland
  libwayland-cursor0
  libwayland-egl1
  libfontconfig1
  libgtk-3-0           # fájlkiválasztó ablak
  gnome-keyring        # a privát kulcs védelme a rendszer kulcstárában
)

say "1/3  Függőségek telepítése"
run $SUDO apt-get update
MISSING=()
for p in "${PKGS[@]}"; do
  if [ "$DRY" = 1 ]; then echo "[dry-run] apt-get install -y $p"; continue; fi
  if dpkg -s "$p" >/dev/null 2>&1; then continue; fi
  # Egyenként telepítünk: ha egy csomag neve az adott kiadásban eltér (pl. t64 átnevezés), nem áll meg az egész.
  if ! $SUDO apt-get install -y --no-install-recommends "$p" >/dev/null 2>&1; then
    MISSING+=("$p")
  fi
done
if [ "${#MISSING[@]}" -gt 0 ]; then
  warn "Ezeket nem sikerült telepíteni (lehet, hogy más a nevük ezen a rendszeren): ${MISSING[*]}"
  warn "Ha a program nem indul, ezek hiánya lehet az oka."
fi

if [ "$DEPS_ONLY" = 1 ]; then
  say "Kész: a függőségek telepítve. Telepítsd a csomagot: sudo apt install ./$DEB"
  exit 0
fi

# ---- 2. letöltés ------------------------------------------------------------
say "2/3  Letöltés és ellenőrzés"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
URL="$BASE_URL/$DEB"

if [ "$DRY" = 1 ]; then
  echo "[dry-run] letöltés: $URL"
  echo "[dry-run] sha256 ellenőrzés: $SHA256"
else
  if command -v curl >/dev/null 2>&1; then
    curl -fL --proto '=https' --tlsv1.2 -o "$TMP/$DEB" "$URL" || die "A letöltés nem sikerült: $URL"
  elif command -v wget >/dev/null 2>&1; then
    wget --https-only -O "$TMP/$DEB" "$URL" || die "A letöltés nem sikerült: $URL"
  else
    die "Sem a curl, sem a wget nincs telepítve (sudo apt install curl)."
  fi
  GOT="$(sha256sum "$TMP/$DEB" | awk '{print $1}')"
  if [ "$GOT" != "$SHA256" ]; then
    die "Az ellenőrző összeg nem egyezik, a fájlt nem telepítem.
  várt:  $SHA256
  kapott: $GOT"
  fi
  echo "SHA-256 rendben."
fi

# ---- 3. telepítés -------------------------------------------------------------
say "3/3  Telepítés"
run $SUDO apt-get install -y "$TMP/$DEB"

say "Kész. Indítás: twobsecret"
