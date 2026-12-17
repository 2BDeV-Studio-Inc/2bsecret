// Build-szkript: Windows CÉLRA ikont, verzióinformációt és manifestet ágyaz a binárisokba.
// Más célon (Linux, macOS, Android) semmit nem csinál, és nem hibázhat.
//
// Egy csomagnak egy build-szkriptje van, így ugyanaz az erőforrás kerül MINDEN binárisba
// (twobsecret, twobsecret-admin, twobsecret-server, twobsecret-release). Ezért minden érték
// általános: nincs OriginalFilename / InternalName, a leírás a termék neve.
//
// A célplatformot a Cargo env-jéből nézzük (CARGO_CFG_TARGET_OS), nem `cfg!(windows)`-zal:
// a build-szkript a GAZDAGÉPEN fut, a `cfg!` itt a gazdagépet jelenti.
// A `winres` viszont csak Windows-gazdagépen build-függőség
// (`[target.'cfg(windows)'.build-dependencies]`: a build-függőségek cfg-je a gazdagépre
// vonatkozik). Linuxról/macOS-ről Windowsra keresztfordításnál ezért nincs erőforrás:
// ezt figyelmeztetés jelzi, nem hiba. Kiadási .exe Windowson készül.

use std::env;

/// A manifest sablonja (UTF-8, ASCII); a `@VERSION@` helyére kerül a verzió.
const MANIFEST_TEMPLATE: &str = "windows/app.manifest.in";
/// Az alkalmazás ikonja (ugyanaz, mint a WiX-telepítőé).
const ICON: &str = "wix/AppIconn.ico";

fn main() {
    // Az útvonalak a csomag gyökeréhez képest értendők (ott van ez a fájl is).
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={MANIFEST_TEMPLATE}");
    println!("cargo:rerun-if-changed={ICON}");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    embed_windows_resources();
}

/// A manifest `assemblyIdentity` verziója: négy 16 bites szám („a.b.c.0”). Csak a Cargo
/// numerikus mezőiből készül, így egy „-rc1” utótag sem ad érvénytelen manifestet
/// (érvénytelen verzió = „side-by-side” hiba, a program el sem indul).
#[cfg_attr(not(windows), allow(dead_code))]
fn manifest_version() -> String {
    let part = |key: &str| -> u16 {
        let v = env::var(key).unwrap_or_else(|_| panic!("{key} is always set by Cargo"));
        v.parse()
            .unwrap_or_else(|_| panic!("{key}={v} does not fit a Windows version field (0..=65535)"))
    };
    format!(
        "{}.{}.{}.0",
        part("CARGO_PKG_VERSION_MAJOR"),
        part("CARGO_PKG_VERSION_MINOR"),
        part("CARGO_PKG_VERSION_PATCH")
    )
}

/// A sablonból a kész manifest. Pontosan egy `@VERSION@` kell, és csak ASCII (a manifestet
/// a Windows betöltője olvassa, egy elrontott fájl minden indítást megakaszt).
#[cfg_attr(not(windows), allow(dead_code))]
fn render_manifest(template: &str, version: &str) -> String {
    assert!(template.is_ascii(), "{MANIFEST_TEMPLATE} must be ASCII");
    assert_eq!(
        template.matches("@VERSION@").count(),
        1,
        "{MANIFEST_TEMPLATE} must contain @VERSION@ exactly once"
    );
    template.replace("@VERSION@", version)
}

#[cfg(windows)]
fn embed_windows_resources() {
    use std::path::PathBuf;

    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is always set by Cargo"));
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR is always set by Cargo"));

    let template = std::fs::read_to_string(root.join(MANIFEST_TEMPLATE))
        .unwrap_or_else(|e| panic!("cannot read {MANIFEST_TEMPLATE}: {e}"));
    let manifest = out.join("app.manifest");
    std::fs::write(&manifest, render_manifest(&template, &manifest_version()))
        .unwrap_or_else(|e| panic!("cannot write {}: {e}", manifest.display()));

    // Abszolút útvonalak: az rc.exe / windres a build-könyvtárban fut, ahol a relatív
    // útvonal nem oldódna fel.
    let icon = root.join(ICON);
    let mut res = winres::WindowsResource::new();
    res.set_icon(icon.to_str().expect("icon path must be valid UTF-8"))
        .set_manifest_file(manifest.to_str().expect("manifest path must be valid UTF-8"))
        // FileVersion / ProductVersion (szöveg és szám) a winres alapértéke: CARGO_PKG_VERSION.
        .set("ProductName", "2BSecret")
        .set("FileDescription", "2BSecret")
        .set("CompanyName", "2BDeV Studio")
        // A LICENSE fájl szerzői jogi sora.
        .set("LegalCopyright", "Copyright (c) 2026 2BDeV Studio Inc. MIT License.");
    // Ha nem sikerül (pl. nincs Windows SDK / rc.exe), a build álljon meg: erőforrás nélküli
    // kiadási .exe ne készüljön csendben.
    res.compile()
        .unwrap_or_else(|e| panic!("failed to embed the Windows resources (icon, version info, manifest): {e}"));

    // MinGW (gnu) célon a winres statikus könyvtárként linkeli az erőforrást, amiből a linker
    // csak a hivatkozott tagokat venné be; az erőforrásra semmi nem hivatkozik, így csendben
    // kimaradna. A whole-archive kikényszeríti. (MSVC-n a .res közvetlenül a linkerhez megy.)
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
        println!("cargo:rustc-link-arg-bins=-Wl,--whole-archive");
        println!("cargo:rustc-link-arg-bins=-lresource");
        println!("cargo:rustc-link-arg-bins=-Wl,--no-whole-archive");
    }
}

#[cfg(not(windows))]
fn embed_windows_resources() {
    println!(
        "cargo:warning=Windows target built on a non-Windows host: icon, version info and manifest \
         are NOT embedded (winres is a Windows-host build dependency). Build release .exe files on Windows."
    );
}
