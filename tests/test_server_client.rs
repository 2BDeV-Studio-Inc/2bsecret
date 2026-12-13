//! Kliensteszt a `scripts/test-server.sh`-hoz: a szkript által KIÍRT Anna-kódot a valódi
//! klienskód váltja be a külön folyamatban futó szerveren (TLS, tű, cégujjlenyomat), majd:
//! identitás beküldése, jóváhagyás a szerver parancssorával (ugyanaz a parancs, amit a szkript
//! kiír), cégkönyvtár-szinkron, postaláda-lista. Ha a szerveren kötelező a 2FA, a TOTP-beállítás
//! is a kliens függvényeivel megy.
//!
//! Alapból kimarad (`#[ignore]`), mert futó tesztszerver és valódi OS-kulcstár kell hozzá.
//! A szkript futtatja: `bash scripts/test-server.sh --check --client [--2fa]`.
//! Környezeti változók (a szkript állítja be):
//!   TWOBSECRET_TESTSRV_CODE    Anna egyszer használatos kódja (2bsrv1:…)
//!   TWOBSECRET_TESTSRV_BIN     a futó szerver binárisa (twobsecret-server)
//!   TWOBSECRET_TESTSRV_DIR     a szerver adatmappája
//!   TWOBSECRET_TESTSRV_ORG_FP  a cég ujjlenyomata, ahogy a szerver kiírta
//!   TWOBSECRET_ORG_PASSWORD_FILE  a cégjelszó fájlja (a jelszó soha nincs parancssorban)
//!
//! Kulcstár-izoláció (kötelező, a teszt maga ellenőrzi, és HIBÁVAL áll meg, ha hiányzik):
//!   * `XDG_RUNTIME_DIR`, `XDG_DATA_HOME` és `DBUS_SESSION_BUS_ADDRESS` a szkript ideiglenes
//!     mappájára / saját buszára mutat, nem a felhasználóéra (`/run/user/…`, `~/.local/share`),
//!     és ott fut a saját gnome-keyring (`$XDG_RUNTIME_DIR/keyring` vezérlőmappa);
//!   * a kernel-kulcstár (keyutils) ki van kapcsolva: az alapértelmezett `keyring`-backend a
//!     felhasználó UID-jához tartozó, munkamenetek közt közös „persistent” kernel-kulcstárat is
//!     gyorsítótárként használja, ami környezeti változókkal nem választható le. Ha ott új
//!     védelmi kulcs jönne létre, az a valódi alkalmazásban elfedné a valódit. Ezért a teszt
//!     csak a (saját, ideiglenes) Secret Service-t használja.

#![cfg(all(target_os = "linux", feature = "keystore"))]

use rand::{rngs::OsRng, RngCore};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use twobsecret::mailbox::{
    connect_with_server_code, load_org_state, submit_org_identity, sync_org_directory, totp_enroll_begin,
    totp_enroll_finish, totp_status, Inbox,
};
use twobsecret::{generate_device_identity, own_identity_fingerprint, totp};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        panic!("{name} is not set: run this test through `bash scripts/test-server.sh --check --client`")
    })
}

/// Elszigetelt kulcstár, különben hiba (soha nem a felhasználó vezérlőmappája, busza, kulcstára).
fn isolate_keystore() {
    let var = |n: &str| {
        std::env::var(n).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| {
            panic!("{n} is not set: this test must run in the isolated keyring of `scripts/test-server.sh --check --client`")
        })
    };
    let runtime = var("XDG_RUNTIME_DIR");
    let data = var("XDG_DATA_HOME");
    let bus = var("DBUS_SESSION_BUS_ADDRESS");
    let home = std::env::var("HOME").unwrap_or_default();
    assert!(
        Path::new(&runtime).is_absolute() && !runtime.starts_with("/run/user/"),
        "XDG_RUNTIME_DIR={runtime} is the user's own runtime directory; refusing to touch the real keyring"
    );
    assert!(
        Path::new(&data).is_absolute() && Path::new(&data) != Path::new(&home).join(".local/share"),
        "XDG_DATA_HOME={data} is the user's own data directory; refusing to touch the real keyring"
    );
    assert!(
        !bus.contains("/run/user/"),
        "DBUS_SESSION_BUS_ADDRESS points to the user's session bus; refusing to touch the real keyring"
    );
    assert!(
        Path::new(&runtime).join("keyring").is_dir(),
        "no isolated gnome-keyring control directory in {runtime}/keyring"
    );
    // Csak Secret Service (az elszigetelt buszon); a közös kernel-kulcstárat nem érinti.
    keyring::set_default_credential_builder(keyring::secret_service::default_credential_builder());
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// Véletlen, erős mesterjelszó az ideiglenes kliens-eszközhöz (csak a memóriában).
fn random_password() -> Vec<u8> {
    let mut b = [0u8; 24];
    OsRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect::<String>().into_bytes()
}

#[test]
#[ignore = "needs a running scripts/test-server.sh and a real OS key store"]
fn printed_code_is_redeemed_approved_and_synced() {
    isolate_keystore();
    let code = env("TWOBSECRET_TESTSRV_CODE");
    let bin = PathBuf::from(env("TWOBSECRET_TESTSRV_BIN"));
    let data = PathBuf::from(env("TWOBSECRET_TESTSRV_DIR"));
    let pwfile = PathBuf::from(env("TWOBSECRET_ORG_PASSWORD_FILE"));
    let org_fp: String = env("TWOBSECRET_TESTSRV_ORG_FP").chars().filter(|c| !c.is_whitespace()).collect();

    let root = tempfile::tempdir().unwrap();
    let anna = root.path().join("anna");
    let pw = random_password();
    generate_device_identity(&anna, &pw)
        .expect("creating a device identity needs the OS key store (desktop session or dbus-run-session)");

    // 1. Beváltás: a kódban lévő cím, tű és cégujjlenyomat.
    let profile = connect_with_server_code(&anna, &code).expect("redeem Anna's code");
    assert_eq!(profile.org_fp.as_deref(), Some(org_fp.as_str()), "the code pins the printed org fingerprint");
    println!("enrolled: mailbox {}", &profile.mailbox_id[..8]);

    // Egyszer használatos: egy második eszköz ugyanezzel a kóddal nem jut be.
    let other = root.path().join("other");
    generate_device_identity(&other, &pw).unwrap();
    assert!(connect_with_server_code(&other, &code).is_err(), "the code must be single-use");

    // 2. Ha a szerveren kötelező a 2FA: beállítás a kliens függvényeivel (a hitelesítő-app helyett
    //    a teszt számolja a kódot), utána a munkamenet 12 óráig a memóriában él.
    let st = totp_status(&anna).unwrap();
    assert!(st.supported, "the test server must report totp-v1");
    if st.required {
        let (b32, _uri) = totp_enroll_begin(&anna).unwrap();
        let secret = totp::base32_decode(&b32).unwrap();
        let code = totp::totp_at(totp::Alg::Sha1, &secret, now(), totp::DIGITS);
        totp_enroll_finish(&anna, &code).expect("two-factor setup");
        let st = totp_status(&anna).unwrap();
        assert!(st.enrolled && st.session_expires.is_some());
        println!("two-factor login set up");
    }

    // 3. Identitás beküldése; az ujjlenyomat a saját eszközé.
    let fp = submit_org_identity(&anna, &pw).expect("submit identity");
    assert_eq!(fp, own_identity_fingerprint(&anna).unwrap());

    // 4. Jóváhagyás pontosan úgy, ahogy a szkript kiírja (szerver parancssor, jelszó fájlból).
    let out = Command::new(&bin)
        .arg("--dir")
        .arg(&data)
        .args(["org", "approve", "Anna", "--fingerprint", &fp, "--password-file"])
        .arg(&pwfile)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "org approve failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    print!("{}", String::from_utf8_lossy(&out.stdout));

    // 5. Cégkönyvtár-szinkron: a saját tanúsítvány megvan, a könyvtár friss és a kódban rögzített
    //    cégkulccsal aláírt. (Béla még nincs jóváhagyva, ezért a könyvtárban egy eszköz van.)
    let r = sync_org_directory(&anna).expect("directory sync");
    assert!(r.changed && r.own_cert && !r.stale, "{r:?}");
    assert_eq!(r.entries, 1);
    let state = load_org_state(&anna).unwrap().unwrap();
    assert_eq!(state.org_fp(), org_fp);
    assert_eq!(state.own_cert.as_ref().unwrap().display_name, "Anna");

    // 6. A postaláda használható (hitelesített lista; még üres).
    assert!(Inbox::open(&anna).unwrap().list().unwrap().is_empty());
    println!("client test OK: enrol, approve, directory sync, mailbox list");
}
