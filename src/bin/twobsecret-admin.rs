//! 2BSecret szerver-adminisztráció (vállalati mód): dolgozók felvétele, kódkiadás,
//! letiltás, törlés. Használat:
//!   twobsecret-admin [--dir MAPPA]      (alap: $TWOBSECRET_SERVER_DIR vagy ./2bsecret-server-data)

use std::path::PathBuf;

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("twobsecret-admin [--dir SERVER_DATA_DIR]\nGUI for managing employees of a 2BSecret mailbox server.");
        return;
    }
    let mut dir = std::env::var_os("TWOBSECRET_SERVER_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("2bsecret-server-data"));
    if let Some(i) = args.iter().position(|a| a == "--dir") {
        if i + 1 >= args.len() {
            eprintln!("--dir needs a value");
            std::process::exit(2);
        }
        dir = PathBuf::from(args.remove(i + 1));
        args.remove(i);
    }
    if let Err(e) = twobsecret::staff_ui::run_admin(dir) {
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
}
