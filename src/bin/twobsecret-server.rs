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
  staff list
        List employees (business mode): name, status, devices.
  staff add NAME [--hours N]
        Add an employee and print their one-time enrolment code (default 72 h).
  staff code NAME|ID [--hours N]
        New one-time code for an existing employee (additional device).
  staff disable NAME|ID  |  staff enable NAME|ID
        Block / unblock all of the employee's devices.
  staff remove NAME|ID
        Delete the employee and their mailboxes.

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
        "staff" => staff_cmd(&dir, rest)?,
        _ => print!("{USAGE}"),
    }
    Ok(())
}

fn staff_cmd(dir: &std::path::Path, rest: &[String]) -> anyhow::Result<()> {
    use twobsecret::server::staff;
    let hours = |rest: &[String], default: u64| -> anyhow::Result<u64> {
        Ok(rest
            .iter()
            .position(|a| a == "--hours")
            .and_then(|i| rest.get(i + 1))
            .map(|h| h.parse::<u64>())
            .transpose()?
            .unwrap_or(default))
    };
    let sub = rest.first().map(String::as_str).unwrap_or("list");
    let key = rest.get(1).filter(|k| !k.starts_with("--")).cloned();
    let need = || key.clone().ok_or_else(|| anyhow::anyhow!("employee name or id required"));
    match sub {
        "list" => {
            let all = staff::list_staff(dir)?;
            if all.is_empty() {
                println!("No employees yet. Add one: twobsecret-server staff add \"Name\"");
            }
            for s in all {
                println!("{}  {:<28} {:<24} devices: {}", &s.id[..8], s.name, s.status(), s.devices);
            }
        }
        "add" => {
            let (s, code) = staff::add_staff(dir, &need()?, hours(rest, 72)?.saturating_mul(3600))?;
            println!("Added {} (id {}). One-time code (shown only now):\n\n{code}\n", s.name, &s.id[..8]);
        }
        "code" => {
            let s = staff::find_staff(dir, &need()?)?;
            println!("{}", staff::issue_code(dir, &s.id, hours(rest, 72)?.saturating_mul(3600))?);
        }
        "disable" | "enable" => {
            let s = staff::find_staff(dir, &need()?)?;
            staff::set_disabled(dir, &s.id, sub == "disable")?;
            println!("{} is now {}.", s.name, if sub == "disable" { "disabled" } else { "enabled" });
        }
        "remove" => {
            let s = staff::find_staff(dir, &need()?)?;
            staff::remove_staff(dir, &s.id)?;
            println!("Removed {} and their mailboxes.", s.name);
        }
        _ => println!("Usage: staff list | add NAME | code NAME | disable NAME | enable NAME | remove NAME"),
    }
    Ok(())
}
