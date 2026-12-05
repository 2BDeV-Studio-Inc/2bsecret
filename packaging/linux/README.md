# Linux: fájlhozzárendelés és jobb klikk

Telepítés a felhasználónak (nem kell root): `bash install-integration.sh`

Mit tesz:
- a `.2brecip`, `.2binvite`, `.2brevoke` kiterjesztést a 2BSecret-hez rendeli (dupla kattintás megnyitja),
- a "Megnyitás ezzel…" listában minden fájlnál és mappánál felkínálja a 2BSecret-et (ott a kijelölt fájllal indul a Files fülön),
- KDE/Dolphin alatt "Encrypt with 2BSecret" jobb klikk menüpontot ad.

A Nautilus (GNOME) nem enged külső jobb klikk-bővítést szkript nélkül; ott a "Megnyitás ezzel…" használható.

Eltávolítás: `bash install-integration.sh --remove`

## .deb csomagba

A `Cargo.toml`-ban a `[package.metadata.deb]` alá (az `assets` felülírja az alapértelmezett listát, ezért
a binárisokat is fel kell sorolni; a csomagod jelenlegi tartalmát ellenőrizd `dpkg -c`-vel):

```toml
assets = [
  ["target/release/twobsecret", "usr/bin/", "755"],
  ["packaging/linux/twobsecret.desktop", "usr/share/applications/", "644"],
  ["packaging/linux/twobsecret-mime.xml", "usr/share/mime/packages/twobsecret.xml", "644"],
  ["packaging/linux/twobsecret-dolphin.desktop", "usr/share/kio/servicemenus/twobsecret.desktop", "755"],
]
```
A dpkg triggerek maguk frissítik a MIME- és asztali-adatbázist.
