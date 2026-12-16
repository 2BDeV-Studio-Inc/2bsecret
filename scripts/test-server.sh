#!/usr/bin/env bash
# 2BSecret: TESZTSZERVER egy paranccsal (nem kiadás, nem éles szerver).
#   bash scripts/test-server.sh            build (csak szerver) + ideiglenes adatmappa + Anna és Béla,
#                                          a szerver fut a LAN-on, amíg Ctrl+C-t nem nyomsz
#   bash scripts/test-server.sh --2fa      ugyanez, kötelező kétlépcsős belépéssel (TOTP)
#
# Amit csinál:
#   - lefordítja a GUI nélküli szervert külön target-mappába (target/test-server/), így a
#     kiadási target/release/ binárisait és a .deb-et nem érinti,
#   - ideiglenes adatmappát hoz létre, `init` (önaláírt tanúsítvány), `org init` (cégkulcs),
#     a cég jelszava véletlen, egy 0600-as fájlban van (SOHA nem kerül parancssorba),
#   - felveszi Annát és Bélát, kiírja az egyszer használatos kódjaikat és a címet,
#   - elindítja a szervert 0.0.0.0-n, megnézi, hogy a LAN-címen elérhető-e,
#   - kilépéskor (Ctrl+C, hiba) leállítja a szervert és TÖRLI az egész ideiglenes mappát.
#
# Kapcsolók:
#   --2fa            kötelező kétlépcsős belépés (staff totp require on)
#   --port N         port (alap: 7443)
#   --public HOST    ezen a címen érik el a kliensek (alap: a gép LAN-címe, automatikusan)
#   --hours N        a kódok érvényessége órában (alap: 72)
#   --bin FÁJL       kész twobsecret-server bináris, nincs build (pl. Termuxon, vagy a teljes build)
#   --keep           kilépéskor NEM törli az adatmappát (kiírja, hol van)
#   --check          mindent felállít, ellenőriz, majd rögtön leáll és takarít (gyors önteszt)
#   --client         (--check-kel együtt) kliensteszt: a kiírt Anna-kódot a valódi klienskód váltja be
#                    (tests/test_server_client.rs): beváltás, 2FA-beállítás (ha --2fa), identitás,
#                    jóváhagyás a szerver parancssorával, cégkönyvtár-szinkron. A teljes (GUI-s)
#                    buildet fordítja, és egy ideiglenes, elszigetelt gnome-keyringet használ
#                    (dbus-run-session), a kernel-kulcstárat (keyutils) pedig nem használja; a saját
#                    kulcstáradhoz nem nyúl, ezt a teszt maga ellenőrzi. Termuxon nem fut.
#   --self-test      csak a takarítás biztonsági ellenőrzése (nincs build, nincs szerver): üres, /,
#                    a projekten belüli, a TMPDIR-en kívüli, idegen nevű, beágyazott, symlink útvonalat
#                    nem törölhet; a tests/test_server_script.rs futtatja
#   -h, --help       ez a súgó
set -euo pipefail

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
ROOT="$(cd "$(dirname "$SELF")/.." && pwd -P)"

SELFTEST=0; TWOFA=0; PORT=7443; PUBLIC_HOST=""; HOURS=72; BIN=""; KEEP=0; CHECK=0; CLIENT=0
while [ $# -gt 0 ]; do
  case "$1" in
    --2fa) TWOFA=1; shift ;;
    --port) PORT="${2:?--port N}"; shift 2 ;;
    --public) PUBLIC_HOST="${2:?--public HOST}"; shift 2 ;;
    --hours) HOURS="${2:?--hours N}"; shift 2 ;;
    --bin) BIN="${2:?--bin FÁJL}"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    --check) CHECK=1; shift ;;
    --client) CLIENT=1; shift ;;
    --self-test) SELFTEST=1; shift ;;
    -h|--help) sed -n '2,33p' "$SELF"; exit 0 ;;
    *) echo "Ismeretlen kapcsoló: $1 (súgó: bash scripts/test-server.sh --help)" >&2; exit 2 ;;
  esac
done

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '\033[32m✓ %s\033[0m\n' "$*"; }
warn() { printf '\033[33m! %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[31mHIBA: %s\033[0m\n' "$*" >&2; exit 1; }

case "$PORT" in ''|*[!0-9]*) die "A port szám legyen: $PORT" ;; esac
[ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "A port 1 és 65535 között legyen: $PORT"
case "$HOURS" in ''|*[!0-9]*|0) die "A --hours pozitív egész legyen: $HOURS" ;; esac
if [ "$CLIENT" = 1 ]; then
  # A kliensteszt beváltja Anna kódját; utána a kód már nem használható, ezért csak --check-kel.
  [ "$CHECK" = 1 ] || die "A --client csak a --check-kel együtt használható (a teszt felhasználja Anna kódját)."
  for c in cargo dbus-run-session dbus-send gnome-keyring-daemon; do
    command -v "$c" >/dev/null || die "A --client-hez kell: $c (Debian/Ubuntu: apt install dbus gnome-keyring)"
  done
fi

# ── Biztonságos törlés: csak a saját ideiglenes mappánkat ──
# Az ideiglenes mappák gyökere kanonikus útvonalként (TMPDIR vagy /tmp). Nem lehet üres, nem lehet /,
# és nem lehet a projekten belül, így rossz TMPDIR-rel sem kerülhet a repóba semmi.
tmp_root() {
  local r="${TMPDIR:-/tmp}"
  r="$(cd -- "$r" 2>/dev/null && pwd -P)" || return 1
  [ -n "$r" ] && [ "$r" != "/" ] || return 1
  case "$r/" in "$ROOT"/*) return 1 ;; esac
  printf '%s' "$r"
}
# safe_rm_tmpdir MAPPA GYÖKÉR: csak akkor töröl, ha a MAPPA nem üres, közvetlenül a GYÖKÉR alatt van,
# a neve 2bsecret-testsrv.*, létező valódi mappa (nem symlink). Különben semmit nem töröl, 1-gyel tér vissza.
safe_rm_tmpdir() {
  local dir="$1" root="$2" rest
  [ -n "$dir" ] && [ -n "$root" ] && [ "$root" != "/" ] || return 1
  case "$dir" in "$root"/2bsecret-testsrv.?*) ;; *) return 1 ;; esac
  rest="${dir#"$root"/}"
  case "$rest" in */*|*..*) return 1 ;; esac
  [ -d "$dir" ] && [ ! -L "$dir" ] || return 1
  rm -rf -- "$dir"
}

# ── Takarítás: minden kilépési úton (Ctrl+C, hiba, normál vég) ──
TMP=""; TMPROOT=""; SRV_PID=""
cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  if [ -n "$SRV_PID" ] && kill -0 "$SRV_PID" 2>/dev/null; then
    kill "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
    printf '\nSzerver leállítva.\n'
  fi
  if [ -n "$TMP" ] && [ -d "$TMP" ]; then
    if [ "$KEEP" = 1 ]; then
      printf 'Az adatmappa megmaradt (--keep): %s\n' "$TMP"
      printf 'Ha már nem kell: rm -rf "%s"\n' "$TMP"
    else
      # Csak a saját mktemp-mappánkat töröljük; minden más esetben hibával állunk meg.
      if safe_rm_tmpdir "$TMP" "$TMPROOT"; then
        printf 'Ideiglenes adatmappa törölve.\n'
      else
        printf '\033[31mHIBA: nem törlöm, mert nem a saját ideiglenes mappánk: %s\033[0m\n' "$TMP" >&2
        rc=1
      fi
    fi
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ── Önteszt: a takarítás semmi mást nem törölhet ──
if [ "$SELFTEST" = 1 ]; then
  TMPROOT="$(tmp_root)" || die "Az ideiglenes mappa (TMPDIR) nem használható"
  base="$(mktemp -d "$TMPROOT/2bsecret-testsrv.XXXXXXXX")"
  st_fail=0
  st_bad() { printf '\033[31m✗ %s\033[0m\n' "$*" >&2; st_fail=1; }
  root="$base/root"
  mkdir -p "$root/2bsecret-testsrv.ok/sub" "$root/other.x" "$base/victim"
  touch "$root/2bsecret-testsrv.ok/sub/keep" "$root/other.x/keep" "$base/victim/keep"
  ln -s "$base/victim" "$root/2bsecret-testsrv.link"
  refuse() {   # a hívásnak meg kell tagadnia, és semmi nem tűnhet el
    if safe_rm_tmpdir "$1" "$2"; then st_bad "törölt: dir='$1' root='$2'"; fi
    for k in "$base/victim/keep" "$root/other.x/keep" "$root/2bsecret-testsrv.ok/sub/keep"; do
      [ -e "$k" ] || st_bad "eltűnt: $k (dir='$1' root='$2')"
    done
  }
  refuse "" "$root"
  refuse "$root/2bsecret-testsrv.ok" ""
  refuse "/" "$root"
  refuse "$root" "$root"
  refuse "$root/" "$root"
  refuse "$root/2bsecret-testsrv." "$root"
  refuse "$base/victim" "$root"
  refuse "$root/other.x" "$root"
  refuse "$root/2bsecret-testsrv.ok/sub" "$root"
  refuse "$root/2bsecret-testsrv.ok/../other.x" "$root"
  refuse "$root/2bsecret-testsrv.link" "$root"
  refuse "$root/2bsecret-testsrv.missing" "$root"
  refuse "/2bsecret-testsrv.x" "/"
  refuse "$ROOT/scripts" "$ROOT"
  refuse "$ROOT" "$(dirname "$ROOT")"
  [ -L "$root/2bsecret-testsrv.link" ] && [ -e "$base/victim/keep" ] || st_bad "a symlink vagy a célja sérült"
  safe_rm_tmpdir "$root/2bsecret-testsrv.ok" "$root" || st_bad "a jó mappát nem törölte"
  [ -e "$root/2bsecret-testsrv.ok" ] && st_bad "a jó mappa megmaradt"
  [ -e "$base/victim/keep" ] && [ -e "$root/other.x/keep" ] || st_bad "a jó mappa törlése mást is vitt"
  # Rossz TMPDIR: /, a projekt, a projekten belüli mappa, nem létező mappa.
  for bad in / "$ROOT" "$ROOT/scripts" "$base/nincs-ilyen"; do
    if ( TMPDIR="$bad"; tmp_root >/dev/null ); then st_bad "tmp_root elfogadta: $bad"; fi
  done
  ( TMPDIR="$base"; tmp_root >/dev/null ) || st_bad "tmp_root elutasította a jó mappát"
  [ -f "$SELF" ] || st_bad "a szkript maga eltűnt"
  rm -f -- "$root/2bsecret-testsrv.link"
  safe_rm_tmpdir "$base" "$TMPROOT" || st_bad "az önteszt mappáját nem törölte: $base"
  [ "$st_fail" = 0 ] || die "Önteszt: HIBA"
  ok "Önteszt: a takarítás csak a saját ideiglenes mappát törli"
  exit 0
fi

# ── 1. Bináris ──
say "1. Szerver bináris"
if [ -n "$BIN" ]; then
  [ -x "$BIN" ] || die "Nem futtatható: $BIN"
  SRV="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
  ok "Kész bináris: $SRV"
else
  command -v cargo >/dev/null || die "Nincs cargo. Telepítsd a Rustot, vagy adj meg kész binárist: --bin FÁJL"
  # Külön target-mappa: a kiadási target/release/twobsecret-server (teljes feature-készlet) érintetlen.
  ( cd "$ROOT" && cargo build --release --locked --no-default-features --features server \
      --bin twobsecret-server --target-dir "$ROOT/target/test-server" ) || die "A build nem sikerült."
  SRV="$ROOT/target/test-server/release/twobsecret-server"
  ok "Lefordítva (GUI nélkül): $SRV"
fi

# ── 2. Cím ──
detect_lan_ip() {
  local ip=""
  if command -v ip >/dev/null 2>&1; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)"
    [ -n "$ip" ] || ip="$(ip -4 -o addr show scope global 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4; exit}')"
  fi
  if [ -z "$ip" ] && command -v hostname >/dev/null 2>&1; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  fi
  if [ -z "$ip" ] && command -v ifconfig >/dev/null 2>&1; then   # Termux: net-tools
    ip="$(ifconfig 2>/dev/null | awk '/inet / && $2 != "127.0.0.1" {print $2; exit}' | sed 's/addr://')"
  fi
  printf '%s' "$ip"
}
if [ -z "$PUBLIC_HOST" ]; then
  PUBLIC_HOST="$(detect_lan_ip)"
  if [ -z "$PUBLIC_HOST" ]; then
    warn "Nem találtam LAN-címet; 127.0.0.1-et használok (csak erről a gépről érhető el). Megadható: --public HOST"
    PUBLIC_HOST="127.0.0.1"
  fi
fi
ADDR="$PUBLIC_HOST:$PORT"

# ── 3. Adatmappa, cégkulcs, dolgozók ──
say "2. Ideiglenes szerver: $ADDR"
umask 077
TMPROOT="$(tmp_root)" || die "Az ideiglenes mappa (TMPDIR=${TMPDIR:-/tmp}) nem használható: létező mappa legyen, ne a /, és ne a projekten belül"
TMP="$(mktemp -d "$TMPROOT/2bsecret-testsrv.XXXXXXXX")"
DATA="$TMP/data"
PWFILE="$TMP/org-password.txt"
LOG="$TMP/server.log"

"$SRV" --dir "$DATA" init --public "$ADDR" --listen "0.0.0.0:$PORT" >/dev/null || die "init nem sikerült"
ok "Szerver inicializálva (önaláírt tanúsítvány)"

# Véletlen cégjelszó fájlba; nem kerül parancssorba, és nem írjuk ki.
pw="$(head -c 24 /dev/urandom | base64 | tr -d '\n/+=')"
[ "${#pw}" -ge 24 ] || die "Nem sikerült véletlen jelszót előállítani"
printf '%s\n' "$pw" > "$PWFILE"
unset pw
chmod 600 "$PWFILE"
ORG_OUT="$("$SRV" --dir "$DATA" org init --password-file "$PWFILE")" || die "org init nem sikerült"
ORG_FP="$(printf '%s\n' "$ORG_OUT" | sed -n 's/^Fingerprint: //p')"
ok "Cégkulcs létrehozva"

if [ "$TWOFA" = 1 ]; then
  "$SRV" --dir "$DATA" staff totp require on --yes >/dev/null || die "A 2FA bekapcsolása nem sikerült"
  ok "Kétlépcsős belépés: KÖTELEZŐ"
fi

add_staff() {   # név → a kódja a stdout-on (a kód csak itt látszik, a szerver nem tárolja olvashatóan)
  local out code
  out="$("$SRV" --dir "$DATA" staff add "$1" --hours "$HOURS")" || die "staff add $1 nem sikerült"
  code="$(printf '%s\n' "$out" | grep -m1 '^2bsrv' || true)"
  [ -n "$code" ] || die "Nem találom $1 kódját a kimenetben"
  printf '%s' "$code"
}
CODE_ANNA="$(add_staff "Anna")"; ok "Dolgozó felvéve: Anna"
CODE_BELA="$(add_staff "Béla")"; ok "Dolgozó felvéve: Béla"

# ── 4. Indítás ──
say "3. Indítás"
"$SRV" --dir "$DATA" run >"$LOG" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 50); do
  grep -q 'listening on' "$LOG" 2>/dev/null && break
  kill -0 "$SRV_PID" 2>/dev/null || { cat "$LOG" >&2; SRV_PID=""; die "A szerver nem indult el (foglalt a $PORT port?)"; }
  sleep 0.2
done
grep -q 'listening on' "$LOG" || { cat "$LOG" >&2; die "A szerver 10 mp alatt sem indult el"; }
ok "$(grep -m1 'listening on' "$LOG")"

# Elérhető-e a LAN-címen (sima TCP-kapcsolat; a TLS-t a kliens ellenőrzi a kódban lévő tűvel).
if command -v timeout >/dev/null 2>&1; then
  if timeout 3 bash -c "exec 3<>/dev/tcp/$PUBLIC_HOST/$PORT" 2>/dev/null; then
    ok "TCP-kapcsolat a $ADDR címre: rendben"
  else
    warn "Ezen a gépen sem érem el a $ADDR címet. Tűzfal? Más hálózati csatoló? (--public HOST)"
  fi
fi

# ── 5. Összefoglaló ──
say "Kész: a teszt-szerver fut"
cat <<EOF
Cím:              $ADDR   (a többi gép ugyanazon a Wi-Fin/LAN-on éri el)
Cég ujjlenyomata: ${ORG_FP:-?}
Kétlépcsős:       $([ "$TWOFA" = 1 ] && echo "KÖTELEZŐ (első belépéskor beállítják)" || echo "nincs (--2fa kapcsolja be)")
Kódok érvényesek: $HOURS óra, egyszer használhatók

Anna kódja:
$CODE_ANNA

Béla kódja:
$CODE_BELA

A kódot az alkalmazásban kell beilleszteni (Szerver / csatlakozás). Ha a kliens jelentkezett,
jóváhagyás egy MÁSIK terminálból (az ujjlenyomatot a dolgozó olvassa fel az appjából):
  "$SRV" --dir "$DATA" org devices
  "$SRV" --dir "$DATA" org approve Anna --fingerprint "UJJLENYOMAT" --password-file "$PWFILE"
Napló: $LOG
EOF
if [ "$PUBLIC_HOST" != "127.0.0.1" ]; then
  echo "Ha más gép nem éri el: nyisd meg a $PORT/tcp portot a tűzfalon (pl. ufw allow $PORT/tcp), majd zárd vissza."
fi

if [ "$CLIENT" = 1 ]; then
  say "4. Kliensteszt: Anna kódjának beváltása valódi klienskóddal"
  ( cd "$ROOT" && cargo test --release --locked --test test_server_client --no-run ) \
    || die "A kliensteszt nem fordul."
  # Elszigetelt kulcstár: saját adat- és futásidejű mappa, így a gnome-keyring nem a felhasználó
  # login-kulcstárát és nem a futó démonját használja. Üres jelszóval jön létre, a mappával együtt törlődik.
  KR="$TMP/keyring"
  mkdir -p "$KR/data" "$KR/run" && chmod 700 "$KR/run"
  TWOBSECRET_TESTSRV_CODE="$CODE_ANNA" TWOBSECRET_TESTSRV_BIN="$SRV" TWOBSECRET_TESTSRV_DIR="$DATA" \
  TWOBSECRET_TESTSRV_ORG_FP="$ORG_FP" TWOBSECRET_ORG_PASSWORD_FILE="$PWFILE" \
  XDG_DATA_HOME="$KR/data" XDG_RUNTIME_DIR="$KR/run" \
    dbus-run-session -- bash -c '
      set -euo pipefail
      # Előtérben, saját PID-del: a teszt végén biztosan leáll (különben a démon túlélné a munkamenetet).
      echo "" | gnome-keyring-daemon --foreground --unlock --components=secrets \
          --control-directory="$XDG_RUNTIME_DIR/keyring" >/dev/null 2>&1 &
      kpid=$!
      trap "kill $kpid 2>/dev/null || true; wait $kpid 2>/dev/null || true" EXIT
      for _ in $(seq 1 50); do
        dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus \
          org.freedesktop.DBus.NameHasOwner string:org.freedesktop.secrets 2>/dev/null | grep -q "boolean true" && break
        sleep 0.1
      done
      cd "$1" && cargo test --release --locked --test test_server_client -- --ignored --nocapture
    ' _ "$ROOT" || die "A kliensteszt nem sikerült (a szerver naplója: $LOG)"
  ok "Kliensteszt: beváltás, jóváhagyás, szinkron rendben"
fi

if [ "$CHECK" = 1 ]; then
  ok "--check: minden lépés rendben, leállítom és takarítok."
  exit 0
fi
printf '\nLeállítás és takarítás: Ctrl+C\n'
wait "$SRV_PID" || true
SRV_PID=""
warn "A szerver magától leállt; napló:"
cat "$LOG" >&2 || true
exit 1
