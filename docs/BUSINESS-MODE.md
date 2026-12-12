# Vállalati szerver: dolgozók kezelése (1. fázis)

## Mire jó
A szerver üzemeltetője **névvel** vesz fel dolgozókat, és mindegyikhez kap egy **egyszer használatos
csatlakozási kódot**. A dolgozó a programban beilleti a kódot (`Server` fül → csatlakozás kóddal),
és kész: nincs fájlimportálás. A kód a használat után megszűnik. A dolgozó eszközén helyben jön létre a
kulcs, a szerver továbbra sem lát tartalmat.

## Indítás
```bash
twobsecret-server --dir /srv/2bsecret init --public szerver.ceg.hu:7443
twobsecret-server --dir /srv/2bsecret run            # a szerver
twobsecret-admin  --dir /srv/2bsecret                # az admin felület (grafikus)
```
Az admin felület és a parancssor ugyanazt a nyilvántartást kezeli, bármikor, a szerver futása közben is.

## Az admin felületen
* **Add and create code**: név + a kód érvényessége (óra). A kód egy ablakban jelenik meg, **csak egyszer**;
  adj át egy megbízható csatornán (személyesen, telefonon, belső chaten).
* **New code**: új eszköz vagy pótlás (egy dolgozónak legfeljebb 5 eszköze lehet).
* **Disable / Enable**: a dolgozó összes eszköze letiltva (belépés, listázás, feltöltés is megszűnik; az adatok
  a lejáratig megmaradnak). A letiltott dolgozó nyitott kódjai is érvénytelenek.
* **Remove…**: végleges törlés, a postaládák és a bennük lévő fájlok is törlődnek.

## Parancssor
```
twobsecret-server --dir D staff list
twobsecret-server --dir D staff add "Kiss Anna" [--hours 72]
twobsecret-server --dir D staff code anna            # új eszköz
twobsecret-server --dir D staff disable anna | enable anna
twobsecret-server --dir D staff remove anna
```
A dolgozó megadható teljes névvel, az azonosító elejével vagy egy egyértelmű névrészlettel.

## Biztonsági megjegyzések
* A kód csak hash-ként van a lemezen; elveszett kódot nem lehet visszanézni, csak újat kiadni.
* **Az admin felületnek nincs saját belépése:** aki a szerver adatkönyvtárába írhat, az rendszergazda. A
  könyvtár legyen csak a szerver üzemeltetőjéé (`chmod 700`). Távoli admin hitelesítéssel a 2. fázisban jön.
* A nyilvántartást (`staff.json`) és a kódokat (`enroll.json`) egy `admin.lock` zárfájl védi a párhuzamos
  írás ellen (szerver, parancssor, felület); a megragadt zár 20 mp után magától megszűnik.
* A letiltás egy `disabled` jelzőfájl a postaláda mappájában; nem módosítja a `mailbox.json`-t.
* A 2. fázisig (cégkönyvtár, céges aláírású azonosítók, TOTP) a partnerek közti kulcsmegerősítés ugyanaz, mint
  a személyes módban (meghívó + biztonsági szám). Az 1. fázis a **beléptetést és a hozzáférés-kezelést** oldja meg.
