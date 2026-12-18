//! 2BSecret postaláda-szerver (2. fázis). A szerver csak titkosított, átlátszatlan
//! bájtokat tárol; fiókok nincsenek, a naplózás alapból kikapcsolt.

use std::path::PathBuf;
use twobsecret::server;

const USAGE: &str = "\
2BSecret mailbox server

USAGE:
  twobsecret-server [--dir DIR] <command> [options]

COMMANDS:
  setup Guided first-time setup (interactive, needs a terminal): data directory,
        public address, port, certificate, personal or business mode (business:
        organisation key + the first admin), the first enrolment code. Never
        overwrites an existing data directory. The organisation password is
        asked hidden, twice, and never shown. Scripts use `init` instead.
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
  staff import FILE.csv [--yes --codes-out FILE] [--skip-existing] [--hours N]
        Add many employees from a CSV file (UTF-8, one column: name). Without --yes
        it only checks the file and shows what would happen. Everyone is a member.
        At most 256 open codes exist; the rest get a code later with `staff code`.
        The codes go to a new file (mode 0600, never overwritten): keep it secret.
        --skip-existing: names that already exist are skipped (and listed), e.g. to
        finish an import that stopped half-way. Never the default.
  staff totp require on|off [--yes]
        Require two-factor login (authenticator app code) for employees (business
        mode, 3a). The session lasts 12 hours and ends when the app is closed.
        Turning it on warns that older apps (0.8.x) lose their mailbox and asks
        for confirmation (--yes to confirm non-interactively).
  staff totp reset NAME|ID
        Reset an employee's two-factor login (lost phone): they set it up again at
        the next login. Confirm the person's identity first.
  staff disable NAME|ID  |  staff enable NAME|ID
        Block / unblock all of the employee's devices.
  staff remove NAME|ID
        Delete the employee and their mailboxes.
  staff role NAME|ID admin|member
        Make an employee an admin of the company (3d, local only), or a member again.
        Demotion takes effect at once; promotion after the next directory signature
        (the device certificate must say admin too).

  org init
        Create the organisation key (business mode, phase 2). Asks for a new admin
        password (see PASSWORD RULE below); the key is stored encrypted in the data
        directory.
  org key export --out FILE
        Copy the (password-encrypted) organisation key to FILE, for the admin's own
        computer (remote admin, 3d). Needs a strong admin password.
  org key remove-from-server --exported FILE
        Delete the organisation key from this server; only if FILE is the same key and
        opens with the password. The public half stays (org.pub.json).
  org key passwd [--org-key FILE] [--new-password-file FILE]
        Change the admin password of the key (on the server, or of the exported FILE).
  org status
        Organisation key fingerprint and the state of the signed directory.
  org devices
        Employees' devices with the fingerprint of the identity they submitted.
  org approve NAME|ID --fingerprint FP
        Approve the device of NAME whose identity fingerprint is FP (the employee
        reads it from their app), then re-sign the directory.
  org certs
        Issued certificates (serial, device, expiry) and the revocation list.
  org revoke DEVICE
        Revoke one device (lost/replaced; first 8+ characters of the device id from
        `org devices`); the employee's other devices stay. Re-signs the directory.
  org publish
        Re-sign the directory: after disable/enable/remove, to renew certificates in
        their last 30 days, and at least weekly (clients warn about an older one).
        Also re-signs the organisation policy, if there is one.
  org policy [show]
        The signed organisation policy (phase 3c) and which side enforces each field.
  org policy set KEY=VALUE... [--yes [--delete-expired]] [--org-key FILE]
        Change the policy (the first `set` starts from the current behaviour), show
        the changes and sign a new version after confirmation. A shorter retention
        deletes stored messages older than that: the count is shown, and with --yes
        it also needs --delete-expired. Keys: min_client_version,
        unknown_sender (refuse|warn), fs_policy (required|preferred), unlock_min
        (pin|keystore_only|master_password), autolock_minutes (1-240), totp_every_hours
        (1-72), max_file_mb (1-16384), retention_days (1-365), allow_guests (on|off),
        max_directory_age_days (1-30), secure_delete_original (on|off).
        The policy binds honest clients; it is not DLP.

  The org commands that need the admin password read it from --password-file FILE
  (first line) or $TWOBSECRET_ORG_PASSWORD_FILE, otherwise they ask for it. When the
  key is no longer on the server, the signing commands (publish, approve, revoke,
  policy set) take it from --org-key FILE.

  admin remote status
        Remote admin (3d): switch, key location, number of admins, operation counters
        (counts only; no names, ids or times are recorded).
  admin remote on|off
        Allow / stop remote admin operations. `on` is refused while the organisation
        key is on this server.

The data directory defaults to ./2bsecret-server-data (or $TWOBSECRET_SERVER_DIR).
";

/// A súgó a közös jelszószabállyal (a szöveg egy helyen él: `twobsecret::ADMIN_PASSWORD_RULE`).
fn print_usage() {
    let rule = twobsecret::wrap_rule(twobsecret::ADMIN_PASSWORD_RULE, "  ", 84);
    print!("{USAGE}\nPASSWORD RULE (organisation/admin password: org init, org key passwd, setup):\n{rule}");
}

fn main() {
    if let Err(e) = real_main() {
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
}

fn real_main() -> anyhow::Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut dir_given = std::env::var_os("TWOBSECRET_SERVER_DIR").is_some();
    let mut dir = std::env::var_os("TWOBSECRET_SERVER_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("2bsecret-server-data"));
    if let Some(i) = args.iter().position(|a| a == "--dir") {
        if i + 1 >= args.len() {
            anyhow::bail!("--dir needs a value");
        }
        dir = PathBuf::from(args.remove(i + 1));
        args.remove(i);
        dir_given = true;
    }
    let Some(cmd) = args.first().cloned() else {
        print_usage();
        // Csak terminálon, és az stderr-re: a súgó stdout-ja és a kilépési kód (0) nem változik.
        use std::io::IsTerminal;
        if std::io::stderr().is_terminal() && !dir.exists() {
            eprintln!(
                "\nNo server data directory at {} yet: run `twobsecret-server setup` for a guided setup.",
                dir.display()
            );
        }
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
        "setup" => setup_cmd(&dir, dir_given)?,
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
        "org" => org_cmd(&dir, rest)?,
        "admin" => admin_cmd(&dir, rest)?,
        _ => print_usage(),
    }
    Ok(())
}

/// Vezetett beállítás. Nem-terminálon nem kérdez: 2-es kóddal kilép, semmit nem ír.
fn setup_cmd(dir: &std::path::Path, dir_given: bool) -> anyhow::Result<()> {
    use twobsecret::server::setup;
    let mut prompter = match setup::TermPrompter::new() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Error: {e:#}");
            std::process::exit(2);
        }
    };
    let opts = setup::SetupOptions { dir: dir.to_path_buf(), dir_given, candidates: None };
    let out = setup::run(&mut prompter, &opts)?;
    if out.start_now {
        use anyhow::Context;
        let srv = server::start(&out.dir, None).context("The setup is complete, but the server did not start")?;
        eprintln!("2BSecret server listening on {}", srv.addr);
        srv.wait();
    }
    Ok(())
}

fn staff_cmd(dir: &std::path::Path, rest: &[String]) -> anyhow::Result<()> {
    use twobsecret::server::{staff, twofa};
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
            if twofa::is_required(dir) {
                println!("Two-factor login: REQUIRED");
            }
            for s in all {
                println!(
                    "{}  {:<28} {:<24} devices: {}  {}{}",
                    &s.id[..8],
                    s.name,
                    s.status(),
                    s.devices,
                    twofa::state_of(dir, &s.id).label(),
                    if s.admin { "  ADMIN" } else { "" }
                );
            }
        }
        "totp" => match (rest.get(1).map(String::as_str), rest.get(2).map(String::as_str)) {
            (Some("require"), Some(v @ ("on" | "off"))) => {
                // A bekapcsolás előtt figyelmeztetés a régi (0.8.x) kliensekről, és megerősítés: `--yes`, vagy
                // interaktívan. Nem interaktív bemenetnél `--yes` nélkül hiba (egy szkript ne higgye csendben,
                // hogy bekapcsolta). A működés egyébként változatlan.
                let yes = rest.iter().any(|a| a == "--yes");
                let r = twofa::set_required_confirmed(dir, v == "on", |warning| confirm_change(warning, yes, "Require two-factor login?"))?;
                match r {
                    twofa::RequireChange::Cancelled => println!("Cancelled; nothing changed."),
                    _ => println!(
                        "Two-factor login is {} for employees.",
                        if v == "on" { "now required" } else { "no longer required" }
                    ),
                }
            }
            (Some("reset"), Some(k)) => {
                let s = staff::find_staff(dir, k)?;
                if twofa::reset(dir, &s.id)? {
                    println!("Two-factor login of {} was reset: they set it up again at the next login.", s.name);
                } else {
                    println!("{} had no two-factor login set up.", s.name);
                }
            }
            _ => println!("Usage: staff totp require on|off [--yes] | staff totp reset NAME"),
        },
        "add" => {
            let (s, code) = staff::add_staff(dir, &need()?, hours(rest, 72)?.saturating_mul(3600))?;
            println!("Added {} (id {}). One-time code (shown only now):\n\n{code}\n", s.name, &s.id[..8]);
        }
        "code" => {
            let s = staff::find_staff(dir, &need()?)?;
            println!("{}", staff::issue_code(dir, &s.id, hours(rest, 72)?.saturating_mul(3600))?);
        }
        "import" => staff_import(dir, rest, hours(rest, 72)?)?,
        "disable" | "enable" => {
            let s = staff::find_staff(dir, &need()?)?;
            staff::set_disabled(dir, &s.id, sub == "disable")?;
            println!("{} is now {}.", s.name, if sub == "disable" { "disabled" } else { "enabled" });
            directory_hint(dir);
        }
        "remove" => {
            let s = staff::find_staff(dir, &need()?)?;
            staff::remove_staff(dir, &s.id)?;
            println!("Removed {} and their mailboxes.", s.name);
            directory_hint(dir);
        }
        "role" => {
            let s = staff::find_staff(dir, &need()?)?;
            let admin = match rest.get(2).map(String::as_str) {
                Some("admin") => true,
                Some("member") => false,
                _ => anyhow::bail!("Usage: staff role NAME admin|member"),
            };
            staff::set_role(dir, &s.id, admin)?;
            if admin {
                println!(
                    "{} is an admin in staff.json. Remote admin needs the device certificate to say admin too: \
                     run `org publish` (it re-issues their certificates), and they need two-factor login.",
                    s.name
                );
            } else {
                println!("{} is a member again; remote admin access ended at once.", s.name);
                directory_hint(dir);
            }
        }
        _ => println!("Usage: staff list | add NAME | code NAME | import FILE.csv | disable NAME | enable NAME | remove NAME | role NAME admin|member | totp require on|off [--yes] | totp reset NAME"),
    }
    Ok(())
}

/// 3f-1: `staff import FILE.csv [--yes --codes-out FILE] [--hours N]`. Alapból száraz futás.
fn staff_import(dir: &std::path::Path, rest: &[String], hours: u64) -> anyhow::Result<()> {
    use std::io::Read;
    use twobsecret::server::staff::csv_import as imp;
    let arg = |flag: &str| rest.iter().position(|a| a == flag).and_then(|i| rest.get(i + 1)).cloned();
    let usage = "Usage: staff import FILE.csv [--yes --codes-out FILE] [--skip-existing] [--hours N]";
    let file = rest
        .get(1)
        .filter(|k| !k.starts_with("--"))
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("{usage}"))?;
    let yes = rest.iter().any(|a| a == "--yes");
    let skip_existing = rest.iter().any(|a| a == "--skip-existing");
    let out = arg("--codes-out").map(PathBuf::from);
    if rest.iter().any(|a| a == "--codes-out") && out.is_none() {
        anyhow::bail!("--codes-out needs a file name");
    }
    // Méretkorlát olvasás előtt is (egy óriásfájl ne kerüljön a memóriába).
    let mut data = Vec::new();
    std::fs::File::open(&file)
        .map_err(|e| anyhow::anyhow!("Cannot open {}: {e}", file.display()))?
        .take(imp::MAX_CSV_BYTES as u64 + 1)
        .read_to_end(&mut data)?;
    let plan = imp::plan_import(dir, &data, skip_existing)?;
    let mut problems: Vec<String> = plan.errors.iter().map(|e| e.to_string()).collect();
    if problems.iter().any(|p| p.contains("already exists")) {
        problems.push(
            "If an earlier import of this file stopped half-way, import the rest with --skip-existing \
             (the employees that already exist are then skipped and listed)."
                .into(),
        );
    }
    if let Some(o) = &out {
        if std::fs::symlink_metadata(o).is_ok() {
            problems.push(format!("{} already exists; it is not overwritten (choose another name)", o.display()));
        }
        match imp::interrupted_import(o) {
            Some(Ok(names)) => problems.push(imp::interrupted_import_message(o, &names)),
            Some(Err(e)) => problems.push(format!("{e:#}; it is not overwritten (choose another name)")),
            None => {}
        }
    }
    if !problems.is_empty() {
        eprintln!("{} problem(s) in {}; nothing was imported:", problems.len(), file.display());
        for p in &problems {
            eprintln!("  {p}");
        }
        std::process::exit(1);
    }
    if !plan.skipped.is_empty() {
        println!("Skipped, because they already exist (--skip-existing), {} row(s):", plan.skipped.len());
        for s in &plan.skipped {
            println!("  {s}");
        }
    }
    println!(
        "{}: {} employee(s) to add as members (existing: {}).",
        file.display(),
        plan.rows.len(),
        plan.existing
    );
    if plan.rows.is_empty() {
        println!("Nothing to import.");
        return Ok(());
    }
    println!(
        "Codes: {} now (valid {hours} h){}.",
        plan.with_code,
        if plan.without_code() > 0 {
            format!(
                "; {} without a code, because at most 256 codes can be open at once: \
                 give them one later with `staff code NAME`",
                plan.without_code()
            )
        } else {
            String::new()
        }
    );
    if !yes {
        println!("Dry run: nothing was written. To import: add --yes --codes-out FILE");
        return Ok(());
    }
    let out = out.ok_or_else(|| anyhow::anyhow!("--yes needs --codes-out FILE (the new file for the codes)"))?;
    let r = imp::apply_import(dir, &data, hours.saturating_mul(3600), &out, skip_existing)?;
    println!("Imported {} employee(s); {} code(s) written to {} (mode 0600).", r.added, r.with_code, r.codes_file.display());
    if !r.skipped.is_empty() {
        println!("{} row(s) were skipped because they already existed (listed above).", r.skipped.len());
    }
    println!(
        "The file holds one-time enrolment codes: treat it like a list of passwords. Give each code only to its \
         owner, then delete the file. New devices still need your approval for the company directory."
    );
    Ok(())
}

/// Az admin (cég) jelszó: fájlból vagy visszhang nélküli bekérés, soha nem parancssorból.
/// Megerősítés egy kockázatos kapcsoláshoz: kiírja a figyelmeztetést; `--yes`-szel igen, terminálon
/// rákérdez, nem interaktív bemenetnél `--yes` nélkül megállítja a parancsot (hibával, semmi nem változik).
fn confirm_change(warning: &str, yes: bool, question: &str) -> bool {
    use std::io::{IsTerminal, Write};
    println!("WARNING: {warning}");
    if yes {
        return true;
    }
    if !std::io::stdin().is_terminal() {
        eprintln!("Not confirmed: add --yes to confirm non-interactively. Nothing changed.");
        std::process::exit(2);
    }
    print!("{question} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim(), "y" | "Y" | "yes")
}

fn org_password(rest: &[String], prompt: &str) -> anyhow::Result<zeroize::Zeroizing<String>> {
    use anyhow::Context;
    let file = rest
        .iter()
        .position(|a| a == "--password-file")
        .and_then(|i| rest.get(i + 1))
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("TWOBSECRET_ORG_PASSWORD_FILE").map(PathBuf::from));
    if let Some(f) = file {
        let text = zeroize::Zeroizing::new(
            std::fs::read_to_string(&f).with_context(|| format!("Cannot read the password file {}", f.display()))?,
        );
        let line = text.lines().next().unwrap_or("").to_string();
        if line.is_empty() {
            anyhow::bail!("The first line of the password file is empty");
        }
        return Ok(zeroize::Zeroizing::new(line));
    }
    let p = zeroize::Zeroizing::new(rpassword::prompt_password(prompt).context("Cannot read the password")?);
    if p.is_empty() {
        anyhow::bail!("Empty password");
    }
    Ok(p)
}

fn fmt_time(unix: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if unix > now {
        format!("in {} day(s)", (unix - now) / 86_400)
    } else {
        format!("{} day(s) ago", (now - unix) / 86_400)
    }
}

fn org_cmd(dir: &std::path::Path, rest: &[String]) -> anyhow::Result<()> {
    use twobsecret::server::{org, staff};
    let sub = rest.first().map(String::as_str).unwrap_or("status");
    match sub {
        "init" => {
            let pw = org_password(rest, "New organisation (admin) password: ")?;
            let from_file = rest.iter().any(|a| a == "--password-file")
                || std::env::var_os("TWOBSECRET_ORG_PASSWORD_FILE").is_some();
            if !from_file {
                let again = zeroize::Zeroizing::new(rpassword::prompt_password("Repeat the password: ")?);
                if *again != *pw {
                    anyhow::bail!("The passwords do not match");
                }
            }
            twobsecret::check_admin_password_strength(pw.as_bytes())?;
            let fp = org::init_org(dir, pw.as_bytes())?;
            println!("Organisation key created.\nFingerprint: {}", twobsecret::format_fingerprint(&fp));
            println!("New employee codes now carry this fingerprint. Devices enrolled earlier must be");
            println!("re-enrolled with a new code (staff code NAME) to use the organisation directory.");
            println!("Keep the admin password safe: without it no device can be approved.");
        }
        "status" => {
            match org::org_fingerprint(dir)? {
                None => println!("No organisation key. Create one: twobsecret-server org init"),
                Some(fp) => println!("Organisation key: {}", twobsecret::format_fingerprint(&fp)),
            }
            match org::directory_info(dir)? {
                None => println!("Directory: not published yet (approve a device or run `org publish`)."),
                Some(i) => {
                    println!(
                        "Directory: version {}, {} device(s), {} revoked certificate(s), signed {}{}",
                        i.version,
                        i.entries,
                        i.revocations,
                        fmt_time(i.issued_unix),
                        if i.stale() { "  [STALE: clients warn; run `org publish`]" } else { "" },
                    );
                    if let Some(e) = i.earliest_cert_expiry {
                        println!("Earliest certificate expiry: {} (re-signing renews certificates in their last 30 days)", fmt_time(e));
                    }
                    if !i.up_to_date() {
                        println!("Awaiting signature (run `org publish`):");
                        for c in &i.pending {
                            println!("  {} · device {}: {}", c.name, c.device, c.kind);
                        }
                    }
                }
            }
            match org::policy_info(dir) {
                Ok(None) => println!("Policy: none (clients use their built-in behaviour)."),
                Ok(Some(p)) => println!(
                    "Policy: version {}, signed {}{}  (details: `org policy`)",
                    p.version,
                    fmt_time(p.issued_unix),
                    if p.stale { "  [STALE: run `org publish`]" } else { "" }
                ),
                Err(e) => println!("Policy: INVALID ({e:#}). The server keeps the last valid one; sign it again."),
            }
        }
        "devices" => {
            let all = org::list_devices(dir)?;
            if all.is_empty() {
                println!("No enrolled devices yet.");
            }
            for d in all {
                println!(
                    "{:<28} device {}  {:<40}  {}",
                    d.name,
                    &d.mailbox_id[..8],
                    d.state.label(),
                    d.fingerprint.as_deref().map(twobsecret::format_fingerprint).unwrap_or_default()
                );
            }
        }
        "certs" => {
            let certs = org::list_certs(dir)?;
            if certs.is_empty() {
                println!("No valid certificates (directory not published yet?).");
            }
            for c in certs {
                println!(
                    "#{:<16} {:<28} device {}  {}  valid until {}",
                    c.serial,
                    c.display_name,
                    &c.device_id[..8],
                    c.role,
                    fmt_time(c.not_after)
                );
            }
            for r in org::list_revocations(dir)? {
                println!(
                    "#{:<16} REVOKED ({}) device {} at {}",
                    r.serial,
                    r.reason,
                    &r.device_id[..8],
                    fmt_time(r.revoked_unix)
                );
            }
        }
        "revoke" => {
            let dev_arg = rest
                .get(1)
                .filter(|k| !k.starts_with("--"))
                .ok_or_else(|| anyhow::anyhow!("device id (first 8+ characters, see `org devices`) required"))?;
            let matches: Vec<_> = org::list_devices(dir)?
                .into_iter()
                .filter(|d| dev_arg.len() >= 8 && d.mailbox_id.starts_with(dev_arg.as_str()))
                .collect();
            let dev = match matches.as_slice() {
                [d] => d.clone(),
                [] => anyhow::bail!("No such device (give at least 8 characters of the id from `org devices`)"),
                _ => anyhow::bail!("Ambiguous device id; give more characters"),
            };
            print_signing_scope(dir);
            let key_file = org_key_file(rest);
            let pw = org_password(rest, "Organisation (admin) password: ")?;
            let info = org::revoke_device_with(dir, key_source(&key_file), pw.as_bytes(), &dev.mailbox_id)?;
            println!(
                "Revoked device {} of {}. Directory version {} with {} device(s).",
                &dev.mailbox_id[..8],
                dev.name,
                info.version,
                info.entries
            );
        }
        "approve" => {
            let key = rest
                .get(1)
                .filter(|k| !k.starts_with("--"))
                .ok_or_else(|| anyhow::anyhow!("employee name or id required"))?;
            let fp_arg = rest
                .iter()
                .position(|a| a == "--fingerprint")
                .and_then(|i| rest.get(i + 1))
                .ok_or_else(|| {
                    anyhow::anyhow!("--fingerprint FP is required: ask the employee to read it from their app")
                })?;
            let want: String = fp_arg.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_lowercase();
            let s = staff::find_staff(dir, key)?;
            let dev = org::list_devices(dir)?
                .into_iter()
                .find(|d| d.staff_id == s.id && d.fingerprint.as_deref() == Some(want.as_str()))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "No device of {} has submitted an identity with this fingerprint. Do NOT approve; \
                         check `org devices` and compare again.",
                        s.name
                    )
                })?;
            print_signing_scope(dir);
            let key_file = org_key_file(rest);
            let pw = org_password(rest, "Organisation (admin) password: ")?;
            let info = org::approve_device_with(dir, key_source(&key_file), pw.as_bytes(), &dev.mailbox_id, &want)?;
            println!(
                "Approved {} (device {}). Directory version {} with {} device(s).",
                s.name,
                &dev.mailbox_id[..8],
                info.version,
                info.entries
            );
        }
        "policy" => policy_cmd(dir, &rest[1..])?,
        "groups" => groups_cmd(dir, &rest[1..])?,
        "publish" => {
            print_signing_scope(dir);
            let key_file = org_key_file(rest);
            let pw = org_password(rest, "Organisation (admin) password: ")?;
            let info = org::publish_directory_with(dir, key_source(&key_file), pw.as_bytes())?;
            println!("Directory re-signed: version {}, {} device(s), {} revoked certificate(s).", info.version, info.entries, info.revocations);
        }
        "key" => key_cmd(dir, &rest[1..])?,
        _ => println!("Usage: org init | status | devices | certs | approve NAME --fingerprint FP | revoke DEVICE | publish | policy [show|set KEY=VALUE...] | groups [list|add|rename|remove|add-member|remove-member] | key export|remove-from-server|passwd  [--password-file FILE] [--org-key FILE]"),
    }
    Ok(())
}

/// `--org-key FILE`: a kiexportált kulcsfájl (ha a kulcs már nincs a szerveren).
fn org_key_file(rest: &[String]) -> Option<PathBuf> {
    rest.iter()
        .position(|a| a == "--org-key")
        .and_then(|i| rest.get(i + 1))
        .map(PathBuf::from)
}

fn key_source(f: &Option<PathBuf>) -> twobsecret::server::org::OrgKeySource<'_> {
    match f {
        Some(p) => twobsecret::server::org::OrgKeySource::File(p),
        None => twobsecret::server::org::OrgKeySource::Server,
    }
}

fn path_opt(rest: &[String], name: &str) -> anyhow::Result<PathBuf> {
    rest.iter()
        .position(|a| a == name)
        .and_then(|i| rest.get(i + 1))
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("{name} FILE is required"))
}

/// 3d: a cégkulcs helye (export, eltávolítás a szerverről, jelszócsere). Csak helyben.
fn key_cmd(dir: &std::path::Path, rest: &[String]) -> anyhow::Result<()> {
    use twobsecret::server::org;
    match rest.first().map(String::as_str) {
        Some("export") => {
            let out = path_opt(rest, "--out")?;
            let pw = org_password(rest, "Organisation (admin) password: ")?;
            twobsecret::check_admin_password_strength(pw.as_bytes()).map_err(|e| {
                anyhow::anyhow!(
                    "{e:#}. The exported key file can be attacked offline on the admin's computer: set a \
                     stronger password first (`org key passwd`)"
                )
            })?;
            let fp = org::export_key(dir, pw.as_bytes(), &out)?;
            println!("Organisation key exported to {} (encrypted with the admin password).", out.display());
            println!("Fingerprint: {}", twobsecret::format_fingerprint(&fp));
            println!("Keep it on the admin's computer only. For remote admin remove it from this server next:");
            println!("  twobsecret-server org key remove-from-server --exported {}", out.display());
        }
        Some("remove-from-server") => {
            let exported = path_opt(rest, "--exported")?;
            let pw = org_password(rest, "Organisation (admin) password: ")?;
            let fp = org::remove_key_from_server(dir, &exported, pw.as_bytes())?;
            println!("The organisation key ({}) was removed from this server.", twobsecret::format_fingerprint(&fp));
            println!("Signing now needs the exported file: --org-key {}", exported.display());
            println!("Note: on SSDs and copy-on-write file systems the old bytes may survive on disk; the key");
            println!("stays protected by the admin password. Switch remote admin on with `admin remote on`.");
        }
        Some("passwd") => {
            let key_file = org_key_file(rest);
            let old = org_password(rest, "Current organisation (admin) password: ")?;
            let new = match rest.iter().position(|a| a == "--new-password-file").and_then(|i| rest.get(i + 1)) {
                Some(f) => org_password(&["--password-file".to_string(), f.clone()], "")?,
                None => {
                    let a = zeroize::Zeroizing::new(rpassword::prompt_password("New organisation (admin) password: ")?);
                    let b = zeroize::Zeroizing::new(rpassword::prompt_password("Repeat the new password: ")?);
                    if *a != *b {
                        anyhow::bail!("The passwords do not match");
                    }
                    a
                }
            };
            twobsecret::check_admin_password_strength(new.as_bytes())?;
            org::change_key_password(dir, key_source(&key_file), old.as_bytes(), new.as_bytes())?;
            println!(
                "Admin password changed{}.",
                key_file.as_ref().map(|p| format!(" for {}", p.display())).unwrap_or_default()
            );
            println!("Other copies of the key file still open with the old password; delete them.");
        }
        _ => println!("Usage: org key export --out FILE | remove-from-server --exported FILE | passwd [--org-key FILE] [--new-password-file FILE]"),
    }
    Ok(())
}

/// 3d: a távoli mód kapcsolója és a névtelen számláló. Csak helyben.
fn admin_cmd(dir: &std::path::Path, rest: &[String]) -> anyhow::Result<()> {
    use twobsecret::server::admin;
    match (rest.first().map(String::as_str), rest.get(1).map(String::as_str)) {
        (Some("remote"), Some(v @ ("on" | "off"))) => {
            admin::set_remote(dir, v == "on")?;
            let st = admin::remote_status(dir)?;
            if v == "on" {
                println!("Remote admin is ON. Admins: {}.", st.admins);
                if st.admins == 0 {
                    println!("No admin yet: `staff role NAME admin`, then `org publish --org-key FILE`.");
                }
            } else {
                println!("Remote admin is OFF; only this local tool and the local panel can manage the server.");
            }
        }
        (Some("remote"), None | Some("status")) => {
            let st = admin::remote_status(dir)?;
            println!(
                "Remote admin: {}",
                if st.effective() {
                    "ON"
                } else if st.switched_on {
                    "switched on, but NOT serving (the organisation key is on this server, or there is none)"
                } else {
                    "off"
                }
            );
            println!(
                "Organisation key: {}",
                if !st.org_initialised {
                    "none"
                } else if st.key_on_server {
                    "on this server"
                } else {
                    "not on this server (admin's computer)"
                }
            );
            println!("Admins: {}", st.admins);
            let c = admin::admin_counters(dir);
            if c.ops.is_empty() {
                println!("No remote admin operations counted yet.");
            } else {
                println!("Operations since Unix day {} (counts only):", c.since_unix_day);
                for (op, n) in c.ops {
                    println!("  {op:<20} ok {:<6} denied {:<6} rate-limited {}", n.ok, n.denied, n.rate_limited);
                }
            }
        }
        _ => println!("Usage: admin remote status | admin remote on | admin remote off"),
    }
    Ok(())
}

/// Letiltás/törlés után: a cégkönyvtárat az adminnak újra alá kell írnia.
fn directory_hint(dir: &std::path::Path) {
    if let Ok(Some(i)) = twobsecret::server::org::directory_info(dir) {
        if !i.up_to_date() {
            println!("The organisation directory is now out of date: run `twobsecret-server org publish`.");
        }
    }
}

/// Mit ír alá a cégkulcs egy könyvtár-újraaláírásnál (3c: a házirendet is, ha van érvényes).
fn print_signing_scope(dir: &std::path::Path) {
    use twobsecret::server::org;
    let mut also: Vec<&str> = Vec::new();
    let mut invalid: Vec<&str> = Vec::new();
    match org::policy_info(dir) {
        Ok(Some(_)) => also.push("the company policy"),
        Ok(None) => {}
        Err(_) => invalid.push("The company policy is INVALID and is not re-signed; sign a new one with `org policy set`."),
    }
    match org::groups_info(dir) {
        Ok(Some(_)) => also.push("the group list"),
        Ok(None) => {}
        Err(_) => invalid.push("The group list is INVALID and is not re-signed; change a group to sign a new one."),
    }
    if also.is_empty() {
        println!("This signs with the organisation key: the directory.");
    } else {
        println!(
            "This signs with the organisation key: the directory AND {} (re-signed unchanged, so that clients \
             do not see it as out of date{}).",
            also.join(" and "),
            if also.contains(&"the group list") { "; removed employees leave their groups" } else { "" }
        );
    }
    for line in invalid {
        println!("{line}");
    }
}

/// A pozicionális argumentumok (a `--kapcsolók` és értékeik nélkül).
fn positional(rest: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip_next = false;
    for a in rest {
        if skip_next {
            skip_next = false;
            continue;
        }
        if a == "--password-file" || a == "--org-key" {
            skip_next = true;
            continue;
        }
        if a.starts_with("--") {
            continue;
        }
        out.push(a.clone());
    }
    out
}

/// 3e-2: a cég csoportjai (aláírt csoportlista). Minden módosítás azonnal aláír és közzétesz.
fn groups_cmd(dir: &std::path::Path, rest: &[String]) -> anyhow::Result<()> {
    use twobsecret::org::groups::{self as gr, GroupEdit, OrgGroup};
    use twobsecret::server::{org, staff};
    let args = positional(rest);
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let staff_list = staff::list_staff(dir)?;
    let name_of = |id: &str| {
        staff_list
            .iter()
            .find(|s| s.id == id)
            .map(|s| if s.disabled { format!("{} (disabled)", s.name) } else { s.name.clone() })
            .unwrap_or_else(|| format!("removed employee {}", &id[..8.min(id.len())]))
    };
    let current = match org::groups_info(dir) {
        Ok(c) => c,
        Err(e) if sub == "list" => return Err(e),
        // Érvénytelen kiadott lista: új lista az üresből (a régit nem lehet ellenőrizni).
        Err(e) => {
            println!("WARNING: {e:#}. Starting from an empty group list.");
            None
        }
    };
    let inputs = org::publish_inputs(dir)?;
    let print_groups = |groups: &[OrgGroup]| {
        for g in groups {
            let devices = org::group_device_count(&inputs, g);
            println!("  {}  {}: {} member(s), {} device(s)", g.id, g.name, g.members.len(), devices);
            for m in &g.members {
                println!("      {}", name_of(m));
            }
            if devices > gr::GROUP_DEVICE_WARN {
                println!(
                    "    WARNING: {devices} devices. One file can go to at most 256 devices including the sender's                      other devices (up to 4); a send to this group may be refused. Split the group."
                );
            }
        }
    };
    if sub == "list" {
        match &current {
            None => println!("No group list yet. Create a group with `org groups add NAME`."),
            Some(c) => {
                println!(
                    "Group list version {}, signed {}{}",
                    c.version,
                    fmt_time(c.issued_unix),
                    if c.stale { "  [STALE: clients warn; run `org publish`]" } else { "" }
                );
                print_groups(&c.groups);
            }
        }
        return Ok(());
    }
    if org::org_fingerprint(dir)?.is_none() {
        anyhow::bail!("This server has no organisation key yet (run `org init` first)");
    }
    // Dolgozó név (kis- és nagybetű nem számít) vagy azonosító szerint.
    let member = |key: &str| -> anyhow::Result<String> {
        let hits: Vec<_> = staff_list
            .iter()
            .filter(|s| s.id == key || s.name.to_lowercase() == key.to_lowercase())
            .collect();
        match hits.as_slice() {
            [one] => Ok(one.id.clone()),
            [] => anyhow::bail!("No employee \"{key}\""),
            _ => anyhow::bail!("More than one employee matches \"{key}\"; use the id"),
        }
    };
    let need = |n: usize| -> anyhow::Result<()> {
        if args.len() < n {
            anyhow::bail!("Missing argument. Usage: org groups add NAME | rename GROUP NEW_NAME | remove GROUP | add-member GROUP EMPLOYEE... | remove-member GROUP EMPLOYEE...");
        }
        Ok(())
    };
    let edit = match sub {
        "add" => {
            need(2)?;
            GroupEdit::Add { name: args[1..].join(" ") }
        }
        "rename" => {
            need(3)?;
            GroupEdit::Rename { group: args[1].clone(), name: args[2..].join(" ") }
        }
        "remove" => {
            need(2)?;
            GroupEdit::Remove { group: args[1].clone() }
        }
        "add-member" | "remove-member" => {
            need(3)?;
            let members = args[2..].iter().map(|k| member(k)).collect::<anyhow::Result<Vec<_>>>()?;
            if sub == "add-member" {
                GroupEdit::AddMembers { group: args[1].clone(), members }
            } else {
                GroupEdit::RemoveMembers { group: args[1].clone(), members }
            }
        }
        _ => {
            println!("Usage: org groups [list] | add NAME | rename GROUP NEW_NAME | remove GROUP | add-member GROUP EMPLOYEE... | remove-member GROUP EMPLOYEE...  [--yes] [--password-file FILE] [--org-key FILE]");
            return Ok(());
        }
    };
    let old = current.as_ref().map(|c| c.groups.clone()).unwrap_or_default();
    let mut next = old.clone();
    gr::apply_group_edit(&mut next, &edit)?;
    let changes = gr::describe_changes(&old, &next, &|m: &str| name_of(m));
    if changes.is_empty() {
        println!("No change; nothing was signed.");
        return Ok(());
    }
    println!("Group list changes (this changes who receives files sent to these groups):");
    for c in &changes {
        println!("  {c}");
    }
    let touched: Vec<OrgGroup> = next.iter().filter(|g| !old.contains(g)).cloned().collect();
    print_groups(&touched);
    println!("This signs with the organisation key: the group list only.");
    if !rest.iter().any(|a| a == "--yes") {
        use std::io::Write;
        print!("Sign this group list? [y/N] ");
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        if !matches!(line.trim(), "y" | "Y" | "yes") {
            println!("Cancelled; nothing was signed.");
            return Ok(());
        }
    }
    let key_file = org_key_file(rest);
    let pw = org_password(rest, "Organisation (admin) password: ")?;
    let info = org::publish_groups_with(dir, key_source(&key_file), pw.as_bytes(), next)?;
    println!("Group list signed: version {}. Clients pick it up at their next sync (every 15 minutes).", info.version);
    Ok(())
}

/// Melyik oldal kényszeríti a házirend mezőjét (a dokumentációval egyezően).
fn policy_enforced_by(key: &str) -> &'static str {
    match key {
        "allow_guests" | "max_file_mb" | "retention_days" | "totp_every_hours" => "server",
        _ => "client (honest clients only)",
    }
}

fn policy_cmd(dir: &std::path::Path, rest: &[String]) -> anyhow::Result<()> {
    use twobsecret::org::policy::PolicySettings;
    use twobsecret::server::org;
    let sub = rest.first().map(String::as_str).unwrap_or("show");
    match sub {
        "show" => match org::policy_info(dir)? {
            None => println!("No organisation policy yet: clients use their built-in behaviour. Create one with `org policy set KEY=VALUE`."),
            Some(p) => {
                println!(
                    "Policy version {}, signed {}{}",
                    p.version,
                    fmt_time(p.issued_unix),
                    if p.stale { "  [STALE: clients warn; run `org publish`]" } else { "" }
                );
                for (k, v) in p.settings.describe() {
                    println!("  {k:<24} {v:<16} enforced by the {}", policy_enforced_by(k));
                }
            }
        },
        "set" => {
            if org::org_fingerprint(dir)?.is_none() {
                anyhow::bail!("This server has no organisation key yet (run `org init` first)");
            }
            let current = org::policy_info(dir)?;
            let mut next = current.as_ref().map(|p| p.settings.clone()).unwrap_or_else(PolicySettings::initial);
            let mut any = false;
            let mut skip_next = false;
            for a in &rest[1..] {
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if a == "--password-file" || a == "--org-key" {
                    skip_next = true;
                    continue;
                }
                if a == "--yes" || a == "--delete-expired" {
                    continue;
                }
                let (k, v) = a
                    .split_once('=')
                    .ok_or_else(|| anyhow::anyhow!("Expected KEY=VALUE, got {a}"))?;
                next.set_field(k.trim(), v.trim())?;
                any = true;
            }
            if !any {
                anyhow::bail!("Nothing to set: give at least one KEY=VALUE");
            }
            next.validate()?;
            let changes = next.changes_from(current.as_ref().map(|p| &p.settings));
            if changes.is_empty() {
                println!("No change; nothing was signed.");
                return Ok(());
            }
            println!(
                "{} (this affects every employee of the company):",
                if current.is_none() { "New organisation policy" } else { "Policy changes" }
            );
            for c in &changes {
                println!("  {c}");
            }
            if next.fs_policy == twobsecret::org::policy::FsPolicy::Required {
                println!("Note: fs_policy=required: a colleague without published one-time keys cannot receive files.");
            }
            if next.min_client_version != "0.0.0" {
                println!("Note: older apps than {} warn and can only receive files.", next.min_client_version);
            }
            if twobsecret::org::policy::turns_guests_off(current.as_ref().map(|p| &p.settings), &next) {
                println!("WARNING: allow_guests=off. {}", twobsecret::org::policy::OLD_CLIENTS_GUESTS_WARNING);
            }
            // A rövidebb megőrzés a már kézbesített, régebbi üzeneteket is törli (a következő
            // takarításnál, legfeljebb 5 percen belül): ez nem történhet csendben.
            let (expiring, expiring_bytes) = twobsecret::server::files_expiring_with_retention(dir, next.retention_days)?;
            if expiring > 0 {
                println!(
                    "WARNING: retention_days={} DELETES {expiring} stored message(s) ({expiring_bytes} bytes) that are \
                     older than that, within 5 minutes of signing. This cannot be undone.",
                    next.retention_days
                );
                if rest.iter().any(|a| a == "--yes") && !rest.iter().any(|a| a == "--delete-expired") {
                    anyhow::bail!(
                        "Refusing to delete {expiring} stored message(s) non-interactively: add --delete-expired \
                         (or run without --yes and confirm)"
                    );
                }
            }
            let directory_too = org::directory_info(dir).ok().flatten().is_some();
            println!(
                "This signs with the organisation key: the company policy{}.",
                if directory_too { " and the directory (so that its maximum age follows the policy)" } else { "" }
            );
            if !rest.iter().any(|a| a == "--yes") {
                use std::io::Write;
                print!("Sign this policy? [y/N] ");
                std::io::stdout().flush()?;
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                if !matches!(line.trim(), "y" | "Y" | "yes") {
                    println!("Cancelled; nothing was signed.");
                    return Ok(());
                }
            }
            let key_file = org_key_file(rest);
            let pw = org_password(rest, "Organisation (admin) password: ")?;
            let info = org::publish_policy_with(dir, key_source(&key_file), pw.as_bytes(), next)?;
            println!("Policy signed: version {}. Clients pick it up at their next sync (every 15 minutes).", info.version);
        }
        _ => println!("Usage: org policy [show] | org policy set KEY=VALUE... [--yes] [--password-file FILE]"),
    }
    Ok(())
}
