//! 2BSecret szerver-adminisztráció (vállalati mód): dolgozók felvétele, kódkiadás,
//! letiltás, törlés. Használat:
//!   twobsecret-admin [--dir MAPPA]      (alap: $TWOBSECRET_SERVER_DIR vagy ./2bsecret-server-data)
//!   twobsecret-admin --server [--device-dir MAPPA]
//!                                       távoli mód (3d-3): az admin saját eszközével, a szerver
//!                                       adatkönyvtára nélkül (alap: az alkalmazás eszközmappája)

use std::path::PathBuf;

const HELP: &str = "\
twobsecret-admin [--dir SERVER_DATA_DIR]
    Local panel on the server machine (whoever can write the data directory is admin).
twobsecret-admin --server [--device-dir DEVICE_DIR]
    Remote panel: administer the company server from your own 2BSecret device. You need to be an
    administrator with two-factor login, remote mode must be on, and the organisation key must be
    on this machine only (exported with `twobsecret-server org key export`).";

/// Egy `--kapcsoló ÉRTÉK` pár kivétele.
fn take_value(args: &mut Vec<String>, flag: &str) -> Option<PathBuf> {
    let i = args.iter().position(|a| a == flag)?;
    if i + 1 >= args.len() {
        eprintln!("{flag} needs a value");
        std::process::exit(2);
    }
    let v = PathBuf::from(args.remove(i + 1));
    args.remove(i);
    Some(v)
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{HELP}");
        return;
    }
    let remote = if let Some(i) = args.iter().position(|a| a == "--server") {
        args.remove(i);
        true
    } else {
        false
    };
    let device_dir = take_value(&mut args, "--device-dir");
    let dir = take_value(&mut args, "--dir");
    if let Some(a) = args.first() {
        eprintln!("Unknown argument: {a}\n\n{HELP}");
        std::process::exit(2);
    }
    let r = if remote {
        if dir.is_some() {
            eprintln!("--server and --dir cannot be used together");
            std::process::exit(2);
        }
        twobsecret::remote_admin_ui::run_remote_admin(device_dir.unwrap_or_else(twobsecret::default_device_dir))
    } else {
        if device_dir.is_some() {
            eprintln!("--device-dir is only used with --server");
            std::process::exit(2);
        }
        let dir = dir.unwrap_or_else(|| {
            std::env::var_os("TWOBSECRET_SERVER_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("2bsecret-server-data"))
        });
        twobsecret::staff_ui::run_admin(dir)
    };
    if let Err(e) = r {
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
}
