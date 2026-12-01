//! 2BSecret postaláda-szerver (2. fázis). A szerver csak titkosított, átlátszatlan
//! bájtokat tárol; fiókok nincsenek, a naplózás alapból kikapcsolt.

use std::path::PathBuf;
use twobsecret::server;

const USAGE: &str = "\
2BSecret mailbox server

USAGE:
  twobsecret-server [--dir DIR] <command> [options]

COMMANDS:
  init --public HOST:PORT [--listen ADDR:PORT] [--cert FILE --key FILE]
        Create the data directory, configuration and (unless --cert/--key is
        given) a self-signed certificate. HOST:PORT is how clients reach you.
  enroll [--hours N]
        Print a one-time code for a new user (default validity: 24 hours).
  run   Start the server (runs until stopped).
  status
        Show counts only (mailboxes, files, bytes) and the key pins.
  pins  Print the server key pins.
  list  List mailbox ids.
  delete-mailbox ID
        Delete a mailbox and everything in it.

The data directory defaults to ./2bsecret-server-data (or $TWOBSECRET_SERVER_DIR).
";

fn main() {
    if let Err(e) = real_main() {
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
}

fn real_main() -> anyhow::Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut dir = std::env::var_os("TWOBSECRET_SERVER_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("2bsecret-server-data"));
    if let Some(i) = args.iter().position(|a| a == "--dir") {
        if i + 1 >= args.len() {
            anyhow::bail!("--dir needs a value");
        }
        dir = PathBuf::from(args.remove(i + 1));
        args.remove(i);
    }
    let Some(cmd) = args.first().cloned() else {
        print!("{USAGE}");
        return Ok(());
    };
    let rest = &args[1..];
    let opt = |name: &str| -> Option<String> {
        rest.iter()
            .position(|a| a == name)
            .and_then(|i| rest.get(i + 1))
            .cloned()
    };
    match cmd.as_str() {
        "init" => {
            let public = opt("--public").ok_or_else(|| anyhow::anyhow!("--public HOST:PORT is required"))?;
            let listen = opt("--listen").unwrap_or_else(|| "0.0.0.0:7443".into());
            let cert = opt("--cert");
            let key = opt("--key");
            let ext = match (&cert, &key) {
                (Some(c), Some(k)) => Some((PathBuf::from(c), PathBuf::from(k))),
                (None, None) => None,
                _ => anyhow::bail!("--cert and --key must be given together"),
            };
            let s = server::init(
                &dir,
                &listen,
                &public,
                ext.as_ref().map(|(c, k)| (c.as_path(), k.as_path())),
            )?;
            println!("Initialised {}", dir.display());
            println!("Listening on {}, public address {}", s.listen, s.public_addr);
            println!("Key pin(s): {}", server::server_pins(&dir)?.join(", "));
            println!("Next: `twobsecret-server enroll` to create a code for a user, then `twobsecret-server run`.");
        }
        "enroll" => {
            let hours: u64 = opt("--hours").map(|h| h.parse()).transpose()?.unwrap_or(24);
            println!("{}", server::create_enroll_code(&dir, hours.saturating_mul(3600))?);
        }
        "run" => {
            let srv = server::start(&dir, None)?;
            eprintln!("2BSecret server listening on {}", srv.addr);
            srv.wait();
        }
        "status" => println!("{}", server::status(&dir)?),
        "pins" => println!("{}", server::server_pins(&dir)?.join("\n")),
        "list" => {
            for m in server::list_mailboxes(&dir)? {
                println!("{m}");
            }
        }
        "delete-mailbox" => {
            let id = rest.first().ok_or_else(|| anyhow::anyhow!("mailbox id required"))?;
            server::delete_mailbox(&dir, id)?;
            println!("Deleted.");
        }
        _ => print!("{USAGE}"),
    }
    Ok(())
}
