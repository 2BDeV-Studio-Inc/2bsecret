//! Vezetett szerverbeállítás (`twobsecret-server setup`).
//!
//! A kérdező réteg cserélhető ([`Prompter`]): terminálon [`TermPrompter`], tesztben
//! [`ScriptedPrompter`], így a varázsló bemenet nélkül, automatikus tesztben is végigfut.
//! Nem-terminálon a `TermPrompter` létre sem jön (nem blokkol).
//!
//! Csak meglévő függvényeket hív (`server::init`, `create_enroll_code`, `server_pins`; cégmódban
//! `org::init_org`, `staff::add_staff`, `staff::set_role`), azokat nem módosítja; új szerveroldali
//! állapotot nem hoz (`docs/SCALING.md` nem változik).
//!
//! Cégmódban a cégkulcs (admin) jelszavát rejtetten, kétszer kéri, a `check_admin_password_strength`
//! szabálya szerint, mielőtt bármi íródna. A jelszó csak `Zeroizing`-ben él, az összefoglaló után
//! az `init_org` hívásig, utána azonnal törlődik; kiírásba, hibaüzenetbe nem kerül.
//! Ideiglenes testvérmappába épít, és a végén átnevezi: félkész adatmappa nem marad. Meglévő,
//! nem üres mappát soha nem ír felül.

use anyhow::{anyhow, Context, Result};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Az alapértelmezett port (ugyanaz, mint az `init` alapértelmezett figyelő címében).
pub const DEFAULT_PORT: u16 = 7443;
/// Ennyiszer kérdez újra hibás válasz után, aztán megáll.
const MAX_TRIES: usize = 3;
/// Személyes módban az első beléptető kód érvényessége (ugyanannyi, mint az `enroll` alapja).
const PERSONAL_CODE_HOURS: u64 = 24;
/// Cégmódban az első admin kódjának érvényessége (ugyanannyi, mint a `staff add` alapja).
const ADMIN_CODE_HOURS: u64 = 72;

/// Nem-terminálon ezzel áll meg a varázsló (a bináris 2-es kóddal lép ki).
pub const NOT_A_TERMINAL: &str = "setup is interactive and needs a terminal (standard input is not one); \
nothing was written. For scripts use `twobsecret-server init --public HOST:PORT [--listen ADDR:PORT] \
[--cert FILE --key FILE]` (and `org init --password-file FILE` for business mode).";

/// A varázsló kérdező rétege.
pub trait Prompter {
    /// Egy sor kiírása.
    fn say(&mut self, text: &str);
    /// Kérdés; a válasz szélein lévő szóközök nélkül. Ha nincs több bemenet: hiba.
    fn ask(&mut self, question: &str) -> Result<String>;
    /// Rejtett bemenet (jelszó). Ha nincs több bemenet: hiba.
    fn ask_secret(&mut self, question: &str) -> Result<Zeroizing<String>>;
    /// Igen/nem kérdés; üres válasz = `default`.
    fn confirm(&mut self, question: &str, default: bool) -> Result<bool> {
        let hint = if default { "[Y/n]" } else { "[y/N]" };
        for _ in 0..MAX_TRIES {
            match self.ask(&format!("{question} {hint} "))?.to_ascii_lowercase().as_str() {
                "" => return Ok(default),
                "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                _ => self.say("Please answer y or n."),
            }
        }
        Err(anyhow!("No valid answer to \"{question}\"; nothing was written"))
    }
}

/// Terminálos kérdező: stdin/stdout, a jelszó `rpassword`-del (nem látszik).
pub struct TermPrompter {
    _private: (),
}

impl TermPrompter {
    /// Csak akkor jön létre, ha a szabványos bemenet terminál; különben [`NOT_A_TERMINAL`].
    pub fn new() -> Result<Self> {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            return Err(anyhow!(NOT_A_TERMINAL));
        }
        Ok(Self { _private: () })
    }
}

impl Prompter for TermPrompter {
    fn say(&mut self, text: &str) {
        println!("{text}");
    }

    fn ask(&mut self, question: &str) -> Result<String> {
        use std::io::Write;
        print!("{question}");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        let n = std::io::stdin().read_line(&mut line).context("Cannot read the answer")?;
        if n == 0 {
            return Err(anyhow!("Input ended; nothing was written"));
        }
        Ok(line.trim().to_string())
    }

    fn ask_secret(&mut self, question: &str) -> Result<Zeroizing<String>> {
        Ok(Zeroizing::new(
            rpassword::prompt_password(question).context("Cannot read the password")?,
        ))
    }
}

/// Előre megadott válaszokból dolgozó kérdező (tesztekhez). Minden kiírás és kérdés a
/// `transcript`-be kerül; a rejtett válaszok nem.
#[derive(Default)]
pub struct ScriptedPrompter {
    answers: VecDeque<Zeroizing<String>>,
    /// A kiírt sorok és a feltett kérdések, sorrendben.
    pub transcript: Vec<String>,
}

impl ScriptedPrompter {
    pub fn new<I, S>(answers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            answers: answers.into_iter().map(|a| Zeroizing::new(a.into())).collect(),
            transcript: Vec::new(),
        }
    }

    /// A teljes kimenet egy szövegben.
    pub fn output(&self) -> String {
        self.transcript.join("\n")
    }

    /// Hány válasz maradt felhasználatlanul.
    pub fn remaining(&self) -> usize {
        self.answers.len()
    }

    fn next(&mut self, question: &str) -> Result<Zeroizing<String>> {
        self.transcript.push(question.to_string());
        self.answers
            .pop_front()
            .ok_or_else(|| anyhow!("No more scripted answers (question: {}); nothing was written", question.trim()))
    }
}

impl Prompter for ScriptedPrompter {
    fn say(&mut self, text: &str) {
        self.transcript.push(text.to_string());
    }

    fn ask(&mut self, question: &str) -> Result<String> {
        Ok(self.next(question)?.trim().to_string())
    }

    fn ask_secret(&mut self, question: &str) -> Result<Zeroizing<String>> {
        self.next(question)
    }
}

/// A varázsló bemenetei a kérdéseken kívül.
#[derive(Clone, Debug)]
pub struct SetupOptions {
    /// Az adatmappa (a `--dir`, a `TWOBSECRET_SERVER_DIR` vagy az alapértelmezett).
    pub dir: PathBuf,
    /// Igaz, ha a mappát a felhasználó már megadta (`--dir` vagy környezeti változó): ekkor nem
    /// kérdezünk rá.
    pub dir_given: bool,
    /// A felajánlott nyilvános címek; `None` = a gép címeinek felderítése ([`local_addresses`]).
    pub candidates: Option<Vec<String>>,
}

/// A kész beállítás.
pub struct SetupOutcome {
    /// Az elkészült adatmappa (abszolút útvonal).
    pub dir: PathBuf,
    /// A kliensekhez szükséges nyilvános cím (`host:port`).
    pub public_addr: String,
    /// A szerver kulcs-pinje(i).
    pub pins: Vec<String>,
    /// Az első beléptető kód (egyszer használatos).
    pub enroll_code: Zeroizing<String>,
    /// Cégmódban a szervezet (gyökérkulcs) ujjlenyomata; személyes módban `None`.
    pub org_fp: Option<String>,
    /// Cégmódban az első admin neve; személyes módban `None`.
    pub admin_name: Option<String>,
    /// A felhasználó most indítaná a szervert.
    pub start_now: bool,
}

/// A beállítás a válaszok után, még írás előtt.
struct Plan {
    dir: PathBuf,
    public_addr: String,
    listen: String,
    port: u16,
    own_cert: Option<(PathBuf, PathBuf)>,
    /// Cégmódban az első admin (tisztított) neve. A jelszó NEM itt van: külön, érték szerint
    /// adjuk át az építésnek, hogy az `init_org` után azonnal törlődjön.
    admin_name: Option<String>,
}

/// Az építés eredménye.
struct Built {
    pins: Vec<String>,
    code: Zeroizing<String>,
    org_fp: Option<String>,
}

/// A vezetett beállítás. Hibánál nem marad szerverféle a lemezen (az ideiglenes mappát törli; ha ez
/// sem sikerül, a hibaüzenet megmondja, mit kell törölni). A célmappához vezető, általa létrehozott
/// szülőmappák üresen megmaradnak; a célmappában és azon kívül semmit nem töröl.
pub fn run(p: &mut dyn Prompter, opts: &SetupOptions) -> Result<SetupOutcome> {
    p.say("2BSecret server setup. Nothing is written until you confirm the summary.");
    p.say("");

    // 1. Adatmappa: már itt megállunk, ha foglalt.
    let dir = if opts.dir_given {
        p.say(&format!("Data directory: {}", opts.dir.display()));
        opts.dir.clone()
    } else {
        let a = ask_default(p, "Data directory", &opts.dir.to_string_lossy())?;
        PathBuf::from(a)
    };
    let dir = std::path::absolute(&dir).with_context(|| format!("Invalid data directory {}", dir.display()))?;
    check_target(&dir)?;

    // 2. Nyilvános cím.
    let candidates = opts.candidates.clone().unwrap_or_else(local_addresses);
    p.say("");
    p.say("How do clients reach this server? Enter a host name or IP address (it goes into every code).");
    if candidates.is_empty() {
        p.say("  (No local address was found; type one.)");
    } else {
        p.say("  Addresses of this machine:");
        for (i, c) in candidates.iter().enumerate() {
            p.say(&format!("  {}) {c}", i + 1));
        }
    }
    let host = ask_until(p, "Public host (number or name): ", |a| parse_host(a, &candidates))?;
    if is_local_only(&host) {
        p.say("WARNING: this address works only on this machine; other devices cannot connect to it.");
    }

    // 3. Port és figyelő cím.
    p.say("");
    let port = ask_until(p, &format!("Port [{DEFAULT_PORT}]: "), parse_port)?;
    if port < 1024 {
        p.say("WARNING: ports below 1024 need administrator rights (on Android/Termux they are not allowed).");
    }
    let listen_ip = ask_until(
        p,
        "Listen address [0.0.0.0] (0.0.0.0 = all IPv4 networks, :: = all IPv6): ",
        parse_listen_ip,
    )?;
    let listen = SocketAddr::new(listen_ip, port).to_string();
    if let Err(e) = TcpListener::bind(&listen) {
        p.say(&format!(
            "WARNING: {listen} cannot be opened now ({e}). You can continue; `run` fails until it is free."
        ));
    }
    let public_addr = format!("{}:{port}", bracket(&host));
    crate::proto::validate_addr(&public_addr)?;

    // 4. Tanúsítvány.
    p.say("");
    p.say("Certificate:");
    p.say("  1) self-signed, created now (default; clients pin its key, no CA needed)");
    p.say("  2) your own certificate and private key files (PEM)");
    let own = ask_until(p, "Choice [1]: ", |a| match a {
        "" | "1" => Ok(false),
        "2" => Ok(true),
        _ => Err(anyhow!("Answer 1 or 2")),
    })?;
    let own_cert = if own {
        let cert = ask_until(p, "Certificate file: ", existing_file)?;
        let key = ask_until(p, "Private key file: ", existing_file)?;
        Some((cert, key))
    } else {
        None
    };

    // 5. Mód. Cégmódban a név, aztán utolsóként a jelszó: így él a legrövidebb ideig.
    p.say("");
    p.say("Mode:");
    p.say("  1) personal: one-time codes for users (default)");
    p.say("  2) business: organisation key, named employees, the first admin is created now");
    let business = ask_until(p, "Choice [1]: ", |a| match a {
        "" | "1" => Ok(false),
        "2" => Ok(true),
        _ => Err(anyhow!("Answer 1 or 2")),
    })?;
    let (admin_name, password) = if business {
        p.say("");
        let name = ask_until(p, "Name of the first admin (an employee, e.g. your own name): ", admin_name_rule)?;
        p.say("");
        p.say("The organisation (admin) password protects the organisation key (org.key.json). It is needed to");
        p.say("approve devices and publish the directory. It is not shown while you type, and there is no way");
        p.say("to recover it.");
        p.say("Password rule:");
        p.say(crate::wrap_rule(crate::ADMIN_PASSWORD_RULE, "  ", 100).trim_end());
        let pw = ask_admin_password(p)?;
        (Some(name), Some(pw))
    } else {
        (None, None)
    };

    let plan = Plan { dir, public_addr, listen, port, own_cert, admin_name };

    // 5. Összefoglaló, megerősítés.
    p.say("");
    p.say("Summary:");
    p.say(&format!("  data directory   {}", plan.dir.display()));
    p.say(&format!("  public address   {}", plan.public_addr));
    p.say(&format!("  listen address   {}", plan.listen));
    match &plan.own_cert {
        None => p.say("  certificate      self-signed (created now)"),
        Some((c, k)) => p.say(&format!("  certificate      {} (key {})", c.display(), k.display())),
    }
    match &plan.admin_name {
        None => p.say("  mode             personal (one-time codes for users)"),
        Some(n) => {
            p.say("  mode             business (organisation key kept in the data directory)");
            p.say(&format!("  first admin      {n}"));
            p.say("  admin password   set (not shown)");
        }
    }
    // A „nem” ág, a hibás válasz és a bemenet vége is itt dobja el a jelszót (Zeroizing).
    if !p.confirm("Create the server now?", true)? {
        return Err(anyhow!("Cancelled; nothing was written"));
    }

    // 6. Építés ideiglenes mappában, a végén átnevezés. A jelszó érték szerint megy tovább.
    let built = build(&plan, password)?;
    let dir_arg = shell_word(&plan.dir.to_string_lossy());

    // 7. Kiírások.
    p.say("");
    p.say(&format!("Server created in {}", plan.dir.display()));
    p.say(&format!("Key pin(s): {}", built.pins.join(", ")));
    if let Some(fp) = &built.org_fp {
        p.say(&format!("Organisation fingerprint: {}", crate::format_fingerprint(fp)));
    }
    p.say("");
    match &plan.admin_name {
        None => p.say(&format!("One-time enrolment code for the first user (valid {PERSONAL_CODE_HOURS} hours):")),
        Some(n) => p.say(&format!("One-time enrolment code for the admin {n} (valid {ADMIN_CODE_HOURS} hours):")),
    }
    p.say("");
    p.say(&built.code);
    p.say("");
    p.say("WARNING: the code works only once, but it stays in this terminal's scrollback (and in any log");
    p.say("of this session). Clear the screen once it has been entered.");
    p.say("Hand the code over privately AND unaltered: it carries this server's address and key pin, so a");
    p.say("changed code would enrol the user on an attacker's server.");
    if plan.admin_name.is_some() {
        p.say("(In business mode the fingerprint check before `org approve` catches such a device.)");
    }
    p.say("");
    match &plan.admin_name {
        None => {
            p.say("More codes:");
            p.say(&format!("  twobsecret-server --dir {dir_arg} enroll"));
        }
        Some(n) => {
            p.say("Next steps:");
            p.say("  1. Enter the code in 2BSecret on the admin's device; the app then shows the device fingerprint.");
            p.say("  2. Start the server (below) so the device can connect, then list waiting devices:");
            p.say(&format!("       twobsecret-server --dir {dir_arg} org devices"));
            p.say("  3. Compare the fingerprint with the one on the device (read it out, not by e-mail), then approve");
            p.say("     (asks for the organisation password):");
            p.say(&format!(
                "       twobsecret-server --dir {dir_arg} org approve {} --fingerprint FINGERPRINT",
                shell_word(n)
            ));
            p.say(&format!("  More employees: twobsecret-server --dir {dir_arg} staff add NAME"));
        }
    }
    p.say("");
    for line in firewall_advice(plan.port, is_termux(), &tool_in_path) {
        p.say(&line);
    }
    p.say("");
    p.say(&format!("Start later with: twobsecret-server --dir {dir_arg} run"));
    if is_termux() {
        p.say("On Termux, run `termux-wake-lock` first so Android does not stop the server.");
    }
    if plan.admin_name.is_some() {
        p.say("");
        p.say("IMPORTANT: back up the organisation key and its password OFFLINE, now, and keep them apart:");
        p.say(&format!("  {}", plan.dir.join("org.key.json").display()));
        p.say("  (e.g. the file on a USB stick in a safe, the password written down elsewhere).");
        p.say("  If the file or the password is lost there is NO recovery: no device can be approved and");
        p.say("  the organisation has to be set up again from scratch.");
    }
    let start_now = p.confirm("Start the server now? (it runs until you press Ctrl+C)", false)?;
    Ok(SetupOutcome {
        dir: plan.dir,
        public_addr: plan.public_addr,
        pins: built.pins,
        enroll_code: built.code,
        org_fp: built.org_fp,
        admin_name: plan.admin_name,
        start_now,
    })
}

/// Az első admin neve: ugyanaz a szabály, mint a CSV-importnál (a `staff add` `clean_name`-je, plusz
/// nincs láthatatlan formázó karakter, ami egy admin nevében hamisításra adna módot).
fn admin_name_rule(answer: &str) -> Result<String> {
    let (ok, errs) = crate::server::staff::csv_import::check_names([(0, answer)]);
    if let Some(e) = errs.first() {
        return Err(anyhow!("Invalid name: {e}"));
    }
    ok.into_iter().next().map(|(_, n)| n).ok_or_else(|| anyhow!("Invalid name"))
}

/// A cégkulcs jelszava: rejtetten, a `check_admin_password_strength` szerint, aztán még egyszer.
/// Hibánál a szabály szövegét írja ki (a jelszót soha), és elölről kéri; [`MAX_TRIES`] után megáll.
/// A visszautasított és az ismétlő példány a ciklus végén törlődik (Zeroizing).
fn ask_admin_password(p: &mut dyn Prompter) -> Result<Zeroizing<String>> {
    for _ in 0..MAX_TRIES {
        let pw = p.ask_secret("Organisation (admin) password: ")?;
        if let Err(e) = crate::check_admin_password_strength(pw.as_bytes()) {
            p.say(&format!("  {e:#}"));
            continue;
        }
        let again = p.ask_secret("Repeat the password: ")?;
        if *again != *pw {
            p.say("  The passwords do not match; type both again.");
            continue;
        }
        return Ok(pw);
    }
    Err(anyhow!("No acceptable organisation password; nothing was written"))
}

/// Kérdés alapértékkel: üres válasz = `default`.
fn ask_default(p: &mut dyn Prompter, question: &str, default: &str) -> Result<String> {
    let a = p.ask(&format!("{question} [{default}]: "))?;
    Ok(if a.is_empty() { default.to_string() } else { a })
}

/// Legfeljebb [`MAX_TRIES`]-szor kérdez; a hibát kiírja, utána megáll (fail closed).
fn ask_until<T>(p: &mut dyn Prompter, question: &str, parse: impl Fn(&str) -> Result<T>) -> Result<T> {
    let mut last = String::new();
    for _ in 0..MAX_TRIES {
        let a = p.ask(question)?;
        match parse(&a) {
            Ok(v) => return Ok(v),
            Err(e) => {
                last = format!("{e:#}");
                p.say(&format!("  {last}"));
            }
        }
    }
    Err(anyhow!("No valid answer to \"{}\" ({last}); nothing was written", question.trim()))
}

/// A célmappa szabad-e: nem létezik, vagy üres valódi mappa. Különben megmondja, miért nem.
fn check_target(dir: &Path) -> Result<()> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(anyhow!("Cannot check {}: {e}", dir.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(anyhow!(
            "{} is a symbolic link; setup only creates a new directory or fills an empty one. Nothing was changed.",
            dir.display()
        ));
    }
    if !meta.is_dir() {
        return Err(anyhow!("{} exists and is not a directory. Nothing was changed.", dir.display()));
    }
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .with_context(|| format!("Cannot read {}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect();
    if names.is_empty() {
        return Ok(());
    }
    if names.iter().any(|n| n == "config.json") {
        return Err(anyhow!(
            "{} already contains a server (config.json). Setup never overwrites: manage it with the existing \
             commands (status, enroll, staff, org …), or choose a new directory with --dir. Nothing was changed.",
            dir.display()
        ));
    }
    names.sort();
    let shown: Vec<&str> = names.iter().take(5).map(String::as_str).collect();
    Err(anyhow!(
        "{} is not empty (found: {}{}). Setup only creates a new directory or fills an empty one. Nothing was changed.",
        dir.display(),
        shown.join(", "),
        if names.len() > 5 { ", …" } else { "" }
    ))
}

/// Nyilvános host: a felajánlott lista sorszáma, vagy név / IP-cím. Szögletes zárójel nélkül adja vissza.
fn parse_host(answer: &str, candidates: &[String]) -> Result<String> {
    if let Ok(n) = answer.parse::<usize>() {
        if (1..=candidates.len()).contains(&n) {
            return Ok(candidates[n - 1].clone());
        }
        if !candidates.is_empty() && n <= 99 {
            return Err(anyhow!("Choose 1-{} or type an address", candidates.len()));
        }
    }
    let host = answer.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err(anyhow!("Type a host name or IP address"));
    }
    if host.contains(':') && host.parse::<Ipv6Addr>().is_err() {
        return Err(anyhow!("Give the host without a port (the port is asked next)"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_unspecified() {
            return Err(anyhow!("{ip} is a listen address, clients cannot connect to it"));
        }
    }
    crate::proto::validate_addr(&format!("{}:{DEFAULT_PORT}", bracket(host)))
        .map_err(|_| anyhow!("Invalid host name (letters, digits, '.', '-' only)"))?;
    Ok(host.to_string())
}

fn parse_port(answer: &str) -> Result<u16> {
    if answer.is_empty() {
        return Ok(DEFAULT_PORT);
    }
    match answer.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err(anyhow!("The port is a number from 1 to 65535")),
    }
}

fn parse_listen_ip(answer: &str) -> Result<IpAddr> {
    if answer.is_empty() {
        return Ok(IpAddr::from([0, 0, 0, 0]));
    }
    answer
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .map_err(|_| anyhow!("Give an IP address of this machine (or 0.0.0.0 / ::), without a port"))
}

fn existing_file(answer: &str) -> Result<PathBuf> {
    if answer.is_empty() {
        return Err(anyhow!("Give a file path"));
    }
    let path = std::path::absolute(answer).map_err(|e| anyhow!("Invalid path: {e}"))?;
    if !path.is_file() {
        return Err(anyhow!("{} is not a file", path.display()));
    }
    Ok(path)
}

/// IPv6-címet szögletes zárójelbe tesz (`host:port` alakhoz).
fn bracket(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn is_local_only(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
}

/// Egy szó (útvonal, név) a kiírt parancsokba: ha kell, idézve. Unixon egyszeres idézőjel (benne
/// nincs `$`- vagy `` ` ``-kifejtés), Windowson kettős.
fn shell_word(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "/._-:\\".contains(c)) {
        s.to_string()
    } else if cfg!(windows) {
        format!("\"{}\"", s.replace('"', "\\\""))
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// Ideiglenes testvérmappában felépíti a szervert, és átnevezi a célra. A jelszót érték szerint
/// kapja: a [`populate`] az `init_org` után eldobja, hiba esetén a visszatéréskor törlődik.
fn build(plan: &Plan, password: Option<Zeroizing<String>>) -> Result<Built> {
    let parent = plan
        .dir
        .parent()
        .ok_or_else(|| anyhow!("Invalid data directory {}", plan.dir.display()))?;
    let name = plan
        .dir
        .file_name()
        .ok_or_else(|| anyhow!("Invalid data directory {}", plan.dir.display()))?
        .to_string_lossy()
        .into_owned();
    std::fs::create_dir_all(parent).with_context(|| format!("Cannot create {}", parent.display()))?;
    let tmp = parent.join(format!(".{name}.setup-{:016x}", rand::random::<u64>()));
    std::fs::create_dir(&tmp).with_context(|| format!("Cannot create {}", tmp.display()))?;

    let out = match populate(&tmp, plan, password) {
        Ok(v) => v,
        Err(e) => return Err(discard(&tmp, e)),
    };

    // A kérdések alatt a cél megváltozhatott (symlink, fájl, tartalom): újra ellenőrizzük.
    if let Err(e) = check_target(&plan.dir) {
        return Err(discard(&tmp, e));
    }
    if let Err(e) = replace_target(&tmp, &plan.dir) {
        let e = anyhow!("The server could not be moved to {} ({e}). Nothing was changed there.", plan.dir.display());
        return Err(discard(&tmp, e));
    }
    Ok(out)
}

/// A szerver felépítése a (még ideiglenes) mappában, csak meglévő függvényekkel. Cégmódban a
/// sorrend számít: előbb a cégkulcs, hogy az admin kódja már a szervezet ujjlenyomatát hordozza (2-es kód).
fn populate(tmp: &Path, plan: &Plan, password: Option<Zeroizing<String>>) -> Result<Built> {
    crate::server::init(
        tmp,
        &plan.listen,
        &plan.public_addr,
        plan.own_cert.as_ref().map(|(c, k)| (c.as_path(), k.as_path())),
    )?;
    let (code, org_fp) = match (&plan.admin_name, password) {
        (None, None) => (Zeroizing::new(crate::server::create_enroll_code(tmp, PERSONAL_CODE_HOURS * 3600)?), None),
        (Some(name), Some(pw)) => {
            let fp = crate::server::org::init_org(tmp, pw.as_bytes())?;
            drop(pw); // innentől nincs rá szükség
            let (staff, code) = crate::server::staff::add_staff(tmp, name, ADMIN_CODE_HOURS * 3600)?;
            let code = Zeroizing::new(code);
            crate::server::staff::set_role(tmp, &staff.id, true)?;
            (code, Some(fp))
        }
        _ => return Err(anyhow!("Internal error: business mode needs both a name and a password")),
    };
    let pins = crate::server::server_pins(tmp)?;
    Ok(Built { pins, code, org_fp })
}

/// Unixon a `rename(2)` atomikusan cseréli az üres célmappát; nem üreset, fájlt vagy symlinket nem
/// ír felül (hibával tér vissza), és a célmappát magát sem törli előre.
#[cfg(unix)]
fn replace_target(tmp: &Path, dir: &Path) -> std::io::Result<()> {
    std::fs::rename(tmp, dir)
}

/// Windowson a rename mappát nem cserél: az üres valódi mappát előbb törölni kell (a `remove_dir`
/// nem üreset nem töröl; symlinket a `check_target` közvetlenül előtte elutasított).
#[cfg(not(unix))]
fn replace_target(tmp: &Path, dir: &Path) -> std::io::Result<()> {
    if std::fs::symlink_metadata(dir).is_ok() {
        std::fs::remove_dir(dir)?;
    }
    std::fs::rename(tmp, dir)
}

/// Hiba után törli a saját ideiglenes mappáját (csak azt: a `build` hozta létre `create_dir`-rel, ami
/// létező útvonalon, symlinken is, hibát ad). A `remove_dir_all` symlinket nem követ, a mappán belül sem.
/// Ha a törlés nem sikerül, a hiba megmondja, mit kell törölni.
fn discard(tmp: &Path, e: anyhow::Error) -> anyhow::Error {
    match std::fs::remove_dir_all(tmp) {
        Ok(()) => e.context("Setup stopped; nothing was left behind"),
        Err(rm) => e.context(format!(
            "Setup stopped. Delete the unfinished directory {} by hand (it could not be removed: {rm})",
            tmp.display()
        )),
    }
}

/// A gép címei a nyilvános cím felajánlásához, új függőség nélkül: egy UDP-socket „connect”-je
/// (csomagot nem küld) megmutatja, melyik helyi címről menne ki a forgalom; plusz a gépnév.
/// Termuxon a `/proc/net` nem olvasható, ez ott is működik.
pub fn local_addresses() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // Dokumentációs címek (RFC 5737 / RFC 3849): csak az útválasztást kérdezzük meg.
    for (bind, target) in [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")] {
        let Ok(sock) = UdpSocket::bind(bind) else { continue };
        if sock.connect(target).is_err() {
            continue;
        }
        if let Ok(a) = sock.local_addr() {
            let ip = a.ip();
            if !ip.is_unspecified() && !ip.is_loopback() {
                out.push(ip.to_string());
            }
        }
    }
    if let Some(h) = hostname() {
        if !h.eq_ignore_ascii_case("localhost") && parse_host(&h, &[]).is_ok() {
            out.push(h);
        }
    }
    out.dedup();
    out
}

fn hostname() -> Option<String> {
    let h = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .or_else(|| std::env::var("HOSTNAME").ok())?;
    let h = h.trim().to_string();
    (!h.is_empty()).then_some(h)
}

fn is_termux() -> bool {
    std::env::var_os("TERMUX_VERSION").is_some()
        || std::env::var("PREFIX").map(|p| p.contains("com.termux")).unwrap_or(false)
}

/// Megvan-e a program a PATH-ban (vagy a szokásos sbin mappákban). Nem futtat semmit.
fn tool_in_path(name: &str) -> bool {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    dirs.extend(["/usr/sbin", "/sbin", "/usr/local/sbin"].iter().map(PathBuf::from));
    dirs.iter().any(|d| d.join(name).is_file())
}

/// A tűzfalhoz szükséges parancsok szövegként (a varázsló nem futtatja őket). Nem feltételez
/// systemd-t, ufw-t vagy sudo-t: csak a megtalált eszközökhöz ír parancsot.
pub fn firewall_advice(port: u16, termux: bool, has_tool: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut v = Vec::new();
    if termux {
        v.push("Firewall: Android has no firewall rule to add. Clients must be on the same Wi-Fi (or reach".into());
        v.push(format!("the phone through a router that forwards TCP port {port})."));
        return v;
    }
    if cfg!(windows) {
        v.push(format!("Firewall: allow incoming TCP port {port} (as administrator; nothing was run):"));
        v.push(format!(
            "  netsh advfirewall firewall add rule name=\"2BSecret server\" dir=in action=allow protocol=TCP localport={port}"
        ));
    } else {
        let mut cmds = Vec::new();
        if has_tool("ufw") {
            cmds.push(format!("  ufw allow {port}/tcp"));
        }
        if has_tool("firewall-cmd") {
            cmds.push(format!(
                "  firewall-cmd --permanent --add-port={port}/tcp && firewall-cmd --reload"
            ));
        }
        if has_tool("nft") {
            cmds.push(format!(
                "  nft add rule inet filter input tcp dport {port} accept   (if your table/chain is inet filter input)"
            ));
        }
        if cmds.is_empty() && has_tool("iptables") {
            cmds.push(format!("  iptables -A INPUT -p tcp --dport {port} -j ACCEPT"));
        }
        if cmds.is_empty() {
            v.push(format!(
                "Firewall: no firewall tool was found. If this machine has one, allow incoming TCP port {port}."
            ));
        } else {
            v.push(format!(
                "Firewall: if it is active, allow incoming TCP port {port} (as root; nothing was run), e.g.:"
            ));
            v.extend(cmds);
        }
    }
    v.push(format!("Behind a router (NAT), forward TCP port {port} to this machine."));
    v
}

#[cfg(test)]
#[path = "server_setup_tests.rs"]
mod tests;
