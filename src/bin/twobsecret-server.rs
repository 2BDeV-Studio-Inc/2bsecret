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
  staff totp require on|off
        Require two-factor login (authenticator app code) for employees (business
        mode, 3a). The session lasts 12 hours and ends when the app is closed.
  staff totp reset NAME|ID
        Reset an employee's two-factor login (lost phone): they set it up again at
        the next login. Confirm the person's identity first.
  staff disable NAME|ID  |  staff enable NAME|ID
        Block / unblock all of the employee's devices.
  staff remove NAME|ID
        Delete the employee and their mailboxes.

  org init
        Create the organisation key (business mode, phase 2). Asks for a new admin
        password (at least 16 characters, hard to guess); the key is stored encrypted
        in the data directory.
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
  org policy set KEY=VALUE... [--yes [--delete-expired]]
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
  (first line) or $TWOBSECRET_ORG_PASSWORD_FILE, otherwise they ask for it.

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
        "org" => org_cmd(&dir, rest)?,
        _ => print!("{USAGE}"),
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
                    "{}  {:<28} {:<24} devices: {}  {}",
                    &s.id[..8],
                    s.name,
                    s.status(),
                    s.devices,
                    twofa::state_of(dir, &s.id).label()
                );
            }
        }
        "totp" => match (rest.get(1).map(String::as_str), rest.get(2).map(String::as_str)) {
            (Some("require"), Some(v @ ("on" | "off"))) => {
                twofa::set_required(dir, v == "on")?;
                println!("Two-factor login is {} for employees.", if v == "on" { "now required" } else { "no longer required" });
            }
            (Some("reset"), Some(k)) => {
                let s = staff::find_staff(dir, k)?;
                if twofa::reset(dir, &s.id)? {
                    println!("Two-factor login of {} was reset: they set it up again at the next login.", s.name);
                } else {
                    println!("{} had no two-factor login set up.", s.name);
                }
            }
            _ => println!("Usage: staff totp require on|off | staff totp reset NAME"),
        },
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
            directory_hint(dir);
        }
        "remove" => {
            let s = staff::find_staff(dir, &need()?)?;
            staff::remove_staff(dir, &s.id)?;
            println!("Removed {} and their mailboxes.", s.name);
            directory_hint(dir);
        }
        _ => println!("Usage: staff list | add NAME | code NAME | disable NAME | enable NAME | remove NAME | totp require on|off | totp reset NAME"),
    }
    Ok(())
}

/// Az admin (cég) jelszó: fájlból vagy visszhang nélküli bekérés, soha nem parancssorból.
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
            let pw = org_password(rest, "Organisation (admin) password: ")?;
            let info = org::revoke_device(dir, pw.as_bytes(), &dev.mailbox_id)?;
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
            let pw = org_password(rest, "Organisation (admin) password: ")?;
            let info = org::approve_device(dir, pw.as_bytes(), &dev.mailbox_id, &want)?;
            println!(
                "Approved {} (device {}). Directory version {} with {} device(s).",
                s.name,
                &dev.mailbox_id[..8],
                info.version,
                info.entries
            );
        }
        "policy" => policy_cmd(dir, &rest[1..])?,
        "publish" => {
            print_signing_scope(dir);
            let pw = org_password(rest, "Organisation (admin) password: ")?;
            let info = org::publish_directory(dir, pw.as_bytes())?;
            println!("Directory re-signed: version {}, {} device(s), {} revoked certificate(s).", info.version, info.entries, info.revocations);
        }
        _ => println!("Usage: org init | status | devices | certs | approve NAME --fingerprint FP | revoke DEVICE | publish | policy [show|set KEY=VALUE...]  [--password-file FILE]"),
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
    match org::policy_info(dir) {
        Ok(Some(_)) => println!(
            "This signs with the organisation key: the directory AND the company policy (re-signed unchanged, \
             so that clients do not see it as out of date)."
        ),
        Ok(None) => println!("This signs with the organisation key: the directory."),
        Err(_) => println!(
            "This signs with the organisation key: the directory. The company policy is INVALID and is not \
             re-signed; sign a new one with `org policy set`."
        ),
    }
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
                if a == "--password-file" {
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
            if !next.allow_guests && current.as_ref().map(|p| p.settings.allow_guests).unwrap_or(true) {
                println!(
                    "Note: allow_guests=off stops every token upload at once, also from older apps (0.8.x): \
                     guests, invites and contacts who send with an upload token can no longer deliver files."
                );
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
            let pw = org_password(rest, "Organisation (admin) password: ")?;
            let info = org::publish_policy(dir, pw.as_bytes(), next)?;
            println!("Policy signed: version {}. Clients pick it up at their next sync (every 15 minutes).", info.version);
        }
        _ => println!("Usage: org policy [show] | org policy set KEY=VALUE... [--yes] [--password-file FILE]"),
    }
    Ok(())
}
