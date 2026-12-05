#!/usr/bin/env bash
# Felhasználói szintű fájlhozzárendelés + jobb klikk menü (root nélkül).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
APPS="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
MIME="${XDG_DATA_HOME:-$HOME/.local/share}/mime"
KIO="${XDG_DATA_HOME:-$HOME/.local/share}/kio/servicemenus"

if [ "${1:-}" = "--remove" ]; then
  rm -f "$APPS/twobsecret.desktop" "$MIME/packages/twobsecret.xml" "$KIO/twobsecret.desktop"
  command -v update-mime-database >/dev/null && update-mime-database "$MIME" || true
  command -v update-desktop-database >/dev/null && update-desktop-database "$APPS" || true
  echo "Eltávolítva."; exit 0
fi

command -v twobsecret >/dev/null 2>&1 || echo "Figyelem: a 'twobsecret' nincs a PATH-on; a menüpontok csak telepítés után működnek." >&2
mkdir -p "$APPS" "$MIME/packages" "$KIO"
install -m 644 "$HERE/twobsecret.desktop" "$APPS/twobsecret.desktop"
install -m 644 "$HERE/twobsecret-mime.xml" "$MIME/packages/twobsecret.xml"
install -m 755 "$HERE/twobsecret-dolphin.desktop" "$KIO/twobsecret.desktop"
command -v update-mime-database >/dev/null && update-mime-database "$MIME" || echo "update-mime-database hiányzik (sudo apt install shared-mime-info)" >&2
command -v update-desktop-database >/dev/null && update-desktop-database "$APPS" || true
for t in application/x-2bsecret-encrypted application/x-2bsecret-invite application/x-2bsecret-revocation; do
  xdg-mime default twobsecret.desktop "$t" 2>/dev/null || true
done
echo "Kész. Jelentkezz ki/be, ha a fájlkezelő nem veszi észre azonnal."
