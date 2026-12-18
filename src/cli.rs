//! Parancssori mód: `twobsecret encrypt|decrypt|inspect|contacts|invite|import-invite`.
//! A GUI és a CLI ugyanazt a könyvtárat használja, a jelszót soha nem argumentumban
//! kéri (az látszana a folyamatlistában): `--password-file`, a
//! `TWOBSECRET_PASSWORD_FILE` környezeti változó, vagy interaktív (visszhang nélküli) bekérés.

use super::*;

const HELP: &str = "\
2BSecret parancssor

Használat:
  twobsecret                                   grafikus felület
  twobsecret init                              új eszközkulcs-pár létrehozása (egyszer)
  twobsecret encrypt <fájl|mappa> --to <név|ujjlenyomat>... [--self] [--delete-original]
  twobsecret decrypt <fájl.2brecip> [--allow-unknown] [--extract]
  twobsecret inspect <fájl.2brecip>
  twobsecret contacts
  twobsecret invite --name <név> --out <fájl.2binvite>
  twobsecret import-invite <fájl.2binvite> [--label <név>]
  twobsecret --version | --help

Közös kapcsolók:
  --password-file <fájl>   a mesterjelszó az első sorból (alternatíva: TWOBSECRET_PASSWORD_FILE)
  --device-dir <könyvtár>  másik eszközkönyvtár (alapértelmezés: a program saját mappája)
  --only-verified          csak megerősített (biztonsági számmal ellenőrzött) címzettnek titkosít

Megjegyzések:
  Mappa titkosításakor a program előbb tar-archívumot készít (szimbolikus linkek kimaradnak),
  azt titkosítja. A visszafejtés `--extract` kapcsolóval ki is csomagolja.
  Visszatérési kód: 0 siker, 1 hiba, 2 hibás használat.
";

struct Args {
    positional: Vec<String>,
    to: Vec<String>,
    flags: Vec<String>,
    password_file: Option<PathBuf>,
    device_dir: Option<PathBuf>,
    name: Option<String>,
    out: Option<PathBuf>,
    label: Option<String>,
}

fn parse(args: &[String]) -> std::result::Result<Args, String> {
    let mut a = Args {
        positional: vec![],
        to: vec![],
        flags: vec![],
        password_file: None,
        device_dir: None,
        name: None,
        out: None,
        label: None,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut val = |n: &str| it.next().cloned().ok_or_else(|| format!("{n}: hiányzik az érték"));
        match arg.as_str() {
            "--to" => a.to.push(val("--to")?),
            "--password-file" => a.password_file = Some(val("--password-file")?.into()),
            "--device-dir" => a.device_dir = Some(val("--device-dir")?.into()),
            "--name" => a.name = Some(val("--name")?),
            "--out" => a.out = Some(val("--out")?.into()),
            "--label" => a.label = Some(val("--label")?),
            "--self" | "--delete-original" | "--allow-unknown" | "--extract" | "--only-verified" => {
                a.flags.push(arg.clone())
            }
            s if s.starts_with("--") => return Err(format!("ismeretlen kapcsoló: {s}")),
            _ => a.positional.push(arg.clone()),
        }
    }
    Ok(a)
}

impl Args {
    fn flag(&self, f: &str) -> bool {
        self.flags.iter().any(|x| x == f)
    }
}

fn read_password(a: &Args) -> Result<Zeroizing<String>> {
    let file = a
        .password_file
        .clone()
        .or_else(|| std::env::var_os("TWOBSECRET_PASSWORD_FILE").map(PathBuf::from));
    if let Some(f) = file {
        let text = Zeroizing::new(
            fs::read_to_string(&f).with_context(|| format!("Nem olvasható a jelszófájl: {}", f.display()))?,
        );
        let line = text.lines().next().unwrap_or("").to_string();
        if line.is_empty() {
            return Err(anyhow!("A jelszófájl első sora üres"));
        }
        return Ok(Zeroizing::new(line));
    }
    let p = rpassword::prompt_password("Mesterjelszó: ").context("Nem sikerült a jelszót beolvasni")?;
    if p.is_empty() {
        return Err(anyhow!("Üres jelszó"));
    }
    Ok(Zeroizing::new(p))
}

fn device_dir(a: &Args) -> PathBuf {
    a.device_dir.clone().unwrap_or_else(default_device_dir)
}

/// Egy névjegy kiválasztása címke (kis-nagybetű nem számít) vagy ujjlenyomat-előtag (≥ 8 hex) alapján.
fn pick_contact<'a>(contacts: &'a [Contact], query: &str) -> Result<&'a Contact> {
    let q = query.trim().to_lowercase();
    let by_label: Vec<&Contact> = contacts.iter().filter(|c| c.label.to_lowercase() == q).collect();
    if by_label.len() == 1 {
        return Ok(by_label[0]);
    }
    if by_label.len() > 1 {
        return Err(anyhow!("A(z) '{query}' név több névjegyre illik, használd az ujjlenyomatot"));
    }
    let hex: String = q.chars().filter(|c| !c.is_whitespace()).collect();
    if hex.len() >= 8 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        let m: Vec<&Contact> = contacts.iter().filter(|c| c.fingerprint.starts_with(&hex)).collect();
        if m.len() == 1 {
            return Ok(m[0]);
        }
        if m.len() > 1 {
            return Err(anyhow!("Az ujjlenyomat-előtag nem egyértelmű: {query}"));
        }
    }
    Err(anyhow!("Nincs ilyen névjegy: {query} (lista: twobsecret contacts)"))
}

/// Mappa → tar-fájl. A szimbolikus linkeket kihagyja; a kihagyottak számát adja vissza.
fn pack_dir(dir: &Path, tar_path: &Path) -> Result<usize> {
    let top = dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("A mappa neve nem használható"))?
        .to_string();
    let file = private_new_file_options()
        .open(tar_path)
        .with_context(|| format!("Nem hozható létre: {}", tar_path.display()))?;
    let mut builder = tar::Builder::new(file);
    builder.follow_symlinks(false);
    let mut skipped = 0usize;
    fn walk(b: &mut tar::Builder<File>, fs_path: &Path, tar_name: &Path, skipped: &mut usize) -> Result<()> {
        let meta = fs::symlink_metadata(fs_path)?;
        if meta.file_type().is_symlink() {
            *skipped += 1;
            return Ok(());
        }
        if meta.is_dir() {
            b.append_dir(tar_name, fs_path)?;
            let mut entries: Vec<_> = fs::read_dir(fs_path)?.collect::<std::io::Result<_>>()?;
            entries.sort_by_key(|e| e.file_name());
            for e in entries {
                walk(b, &e.path(), &tar_name.join(e.file_name()), skipped)?;
            }
        } else if meta.is_file() {
            b.append_path_with_name(fs_path, tar_name)?;
        } else {
            *skipped += 1;
        }
        Ok(())
    }
    walk(&mut builder, dir, Path::new(&top), &mut skipped)?;
    builder.into_inner()?.sync_all()?;
    Ok(skipped)
}

/// Biztonságos kicsomagolás egy új, még nem létező célkönyvtárba (a linkeket és
/// a kilépő útvonalakat elutasítja).
fn unpack_tar(tar_path: &Path, dest: &Path) -> Result<usize> {
    if dest.exists() {
        return Err(anyhow!("A célmappa már létezik: {}", dest.display()));
    }
    fs::create_dir_all(dest)?;
    let mut archive = tar::Archive::new(File::open(tar_path)?);
    let mut count = 0usize;
    for entry in archive.entries()? {
        let mut entry = entry?;
        count += 1;
        if count > 1_000_000 {
            return Err(anyhow!("Túl sok bejegyzés az archívumban"));
        }
        let t = entry.header().entry_type();
        if !(t.is_file() || t.is_dir()) {
            return Err(anyhow!("Az archívum nem támogatott bejegyzést tartalmaz (link vagy különleges fájl)"));
        }
        if !entry.unpack_in(dest)? {
            return Err(anyhow!("Az archívum a célmappán kívüli útvonalat tartalmaz"));
        }
    }
    Ok(count)
}

fn cmd_init(a: &Args) -> Result<()> {
    let dd = device_dir(a);
    let pw = read_password(a)?;
    if a.password_file.is_none() && std::env::var_os("TWOBSECRET_PASSWORD_FILE").is_none() {
        let again = rpassword::prompt_password("Mesterjelszó mégegyszer: ")?;
        if again != *pw {
            return Err(anyhow!("A két jelszó nem egyezik"));
        }
    }
    check_password_strength(pw.as_bytes()).map_err(|e| anyhow!("Gyenge jelszó: {e:#}"))?;
    generate_device_identity(&dd, pw.as_bytes())?;
    println!("Kész. Saját ujjlenyomat: {}", format_fingerprint(&own_identity_fingerprint(&dd)?));
    Ok(())
}

fn cmd_encrypt(a: &Args) -> Result<()> {
    let [input] = a.positional.as_slice() else {
        return Err(anyhow!("encrypt: pontosan egy fájl vagy mappa kell"));
    };
    let input = PathBuf::from(input);
    if a.to.is_empty() && !a.flag("--self") {
        return Err(anyhow!("Adj meg legalább egy címzettet (--to) vagy használd a --self kapcsolót"));
    }
    let dd = device_dir(a);
    let contacts = load_contacts(&dd)?;
    let mut chosen = Vec::new();
    for q in &a.to {
        let c = pick_contact(&contacts, q)?.clone();
        if !c.verified {
            if a.flag("--only-verified") {
                return Err(anyhow!("'{}' nincs megerősítve (biztonsági szám), a --only-verified miatt megállok", c.label));
            }
            eprintln!("Figyelem: '{}' nincs megerősítve — vesd össze a biztonsági számot másik csatornán.", c.label);
        }
        chosen.push(c);
    }
    let pw = read_password(a)?;
    let name = load_display_name(&dd);
    let is_dir = fs::symlink_metadata(&input)?.is_dir();
    let (out, skipped) = encrypt_path(&input, &dd, pw.as_bytes(), &chosen, a.flag("--self"), &name, a.flag("--delete-original"))?;
    if skipped > 0 {
        eprintln!("Figyelem: {skipped} szimbolikus link/különleges fájl kimaradt.");
    }
    if is_dir && a.flag("--delete-original") {
        eprintln!("A mappa törlését a program nem végzi; ellenőrizd a titkosított fájlt, majd töröld kézzel.");
    }
    println!("{}", out.display());
    Ok(())
}

/// Fájl VAGY mappa titkosítása. Mappánál előbb tar-archívum készül (a köztes fájl
/// mindig törlődik, a mappát a program soha nem törli). Visszaadja a kimenetet és
/// a kihagyott (link/különleges) elemek számát. A GUI is ezt használja.
///
/// Mesterjelszóval; üres vagy rossz jelszóval hibát ad. PIN-nel feloldott identitással: [`encrypt_path_with`].
pub(crate) fn encrypt_path(
    input: &Path,
    device_dir: &Path,
    password: &[u8],
    recipients: &[Contact],
    include_self: bool,
    sender_name: &str,
    delete_original: bool,
) -> Result<(PathBuf, usize)> {
    encrypt_path_with(input, device_dir, Credential::Password(password), recipients, include_self, sender_name, delete_original)
}

/// Mint a [`encrypt_path`], de [`Credential`]-lel: mesterjelszó vagy feloldott identitás ([`UnlockedIdentity`]).
pub(crate) fn encrypt_path_with(
    input: &Path,
    device_dir: &Path,
    cred: Credential<'_>,
    recipients: &[Contact],
    include_self: bool,
    sender_name: &str,
    delete_original: bool,
) -> Result<(PathBuf, usize)> {
    let is_dir = fs::symlink_metadata(input)?.is_dir();
    if !is_dir {
        let out = encrypt_for_contacts_with(input, device_dir, cred, recipients, include_self, sender_name, delete_original)?;
        return Ok((out, 0));
    }
    let base = input.canonicalize()?;
    let fname = base
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("Érvénytelen mappanév"))?;
    let tar_path = base.with_file_name(format!("{fname}.tar"));
    if tar_path.exists() {
        return Err(anyhow!("{} már létezik, nem írom felül", tar_path.display()));
    }
    let skipped = match pack_dir(&base, &tar_path) {
        Ok(n) => n,
        Err(e) => {
            let _ = secure_delete_file(&tar_path);
            return Err(e);
        }
    };
    let res = encrypt_for_contacts_with(&tar_path, device_dir, cred, recipients, include_self, sender_name, false);
    let _ = secure_delete_file(&tar_path);
    Ok((res?, skipped))
}

/// A parancssor első, létező fájl- vagy mappaargumentuma (jobb klikk → megnyitás).
pub fn startup_path(argv: &[String]) -> Option<PathBuf> {
    argv.iter().map(PathBuf::from).find(|p| p.exists())
}

#[cfg(feature = "gui")]
impl App {
    /// Előre kijelölt fájllal indított alkalmazás (fájlhozzárendelés, jobb klikk).
    pub fn with_selected_file(mut self, path: PathBuf) -> Self {
        self.selected_file = Some(path);
        self.ui_state.tab = crate::ui::Tab::Files;
        self
    }
}

/// A feladó-szabály a `decrypt` parancshoz. Vállalati módban (van `org.json`) az ismeretlen feladó
/// fájlja a parancssorból sem nyitható meg, ahogy a felületen sem: a `--allow-unknown` ilyenkor hiba,
/// még a visszafejtés (és egy v7 előkulcs felhasználása) előtt.
fn sender_policy(device_dir: &Path, allow_unknown: bool) -> Result<SenderPolicy> {
    if !allow_unknown {
        return Ok(SenderPolicy::ContactsOnly);
    }
    // 3c: a cég házirendje (`unknown_sender = warn`) megengedheti; házirend nélkül vállalati módban tiltva.
    let enterprise = crate::mailbox::is_enterprise(device_dir);
    if crate::mailbox::effective_policy(device_dir).refuses_unknown_sender(enterprise) {
        return Err(anyhow!(
            "Ez az eszköz vállalati módban van: ismeretlen feladó fájlja nem nyitható meg, a --allow-unknown \
             itt nem használható. Frissítsd a cégkönyvtárat (Server fül), vagy kérdezd az adminisztrátort."
        ));
    }
    Ok(SenderPolicy::AcceptUnknown)
}

fn cmd_decrypt(a: &Args) -> Result<()> {
    let [input] = a.positional.as_slice() else {
        return Err(anyhow!("decrypt: pontosan egy fájl kell"));
    };
    let input = Path::new(input);
    let dd = device_dir(a);
    let pw = read_password(a)?;
    let version = peek_file_version(input)?;
    let out = if (6..=8).contains(&version) {
        let policy = sender_policy(&dd, a.flag("--allow-unknown"))?;
        match decrypt_v6(input, &dd, pw.as_bytes(), policy) {
            Ok(o) => {
                match (&o.sender.contact_label, o.sender.verified) {
                    (Some(l), true) => eprintln!("Feladó: {l} (megerősített)"),
                    (Some(l), false) => eprintln!("Feladó: {l} (az aláírás érvényes, de a biztonsági szám nincs megerősítve)"),
                    (None, _) => eprintln!(
                        "Feladó: ISMERETLEN \"{}\" [{}] (az aláírás érvényes, de a személy nem megerősített)",
                        o.sender.claimed_name,
                        &o.sender.fingerprint[..16.min(o.sender.fingerprint.len())]
                    ),
                }
                if is_revoked(&dd, &o.sender.fingerprint).unwrap_or(false) {
                    eprintln!("FIGYELEM: a feladó kulcsát a tulajdonosa visszavonta — a fájl elveszett/feltört eszközről jöhet.");
                }
                if o.forward_secret && !o.key_erased {
                    eprintln!("FIGYELEM: az egyszer használatos kulcs törlése nem sikerült; őrizd meg ezt a példányt.");
                }
                o.path
            }
            Err(e) => {
                if let Some(u) = e.downcast_ref::<UnknownSenderError>() {
                    if crate::mailbox::effective_policy(&dd).refuses_unknown_sender(crate::mailbox::is_enterprise(&dd)) {
                        return Err(anyhow!(
                            "Ismeretlen feladó: \"{}\" [{}]. Vállalati módban csak a cégkönyvtár kollégáitól és a saját névjegyeidtől nyitható meg fájl; frissítsd a cégkönyvtárat, vagy kérdezd az adminisztrátort.",
                            u.claimed_name,
                            &u.fingerprint[..16.min(u.fingerprint.len())]
                        ));
                    }
                    return Err(anyhow!(
                        "Ismeretlen feladó: \"{}\" [{}]. Importáld a meghívóját (import-invite), vagy használd a --allow-unknown kapcsolót.",
                        u.claimed_name,
                        &u.fingerprint[..16.min(u.fingerprint.len())]
                    ));
                }
                return Err(e);
            }
        }
    } else {
        decrypt_on_this_device(input, &dd, pw.as_bytes())?
    };
    println!("{}", out.display());
    if a.flag("--extract") {
        let is_tar = out.extension().and_then(|e| e.to_str()) == Some("tar");
        if !is_tar {
            return Err(anyhow!("--extract csak .tar archívumhoz használható; a visszafejtett fájl: {}", out.display()));
        }
        let dest = out.with_extension("");
        let n = unpack_tar(&out, &dest)?;
        let _ = secure_delete_file(&out);
        println!("{} ({n} bejegyzés)", dest.display());
    }
    Ok(())
}

fn cmd_inspect(a: &Args) -> Result<()> {
    let [input] = a.positional.as_slice() else {
        return Err(anyhow!("inspect: pontosan egy fájl kell"));
    };
    println!("{}", inspect_file(Path::new(input))?);
    Ok(())
}

fn cmd_contacts(a: &Args) -> Result<()> {
    let dd = device_dir(a);
    let contacts = load_contacts(&dd)?;
    if contacts.is_empty() {
        println!("Nincs névjegy.");
    }
    let revoked = list_revocations(&dd)?;
    for c in &contacts {
        let state = if revoked.iter().any(|r| r.fingerprint == c.fingerprint) {
            "VISSZAVONT"
        } else if c.verified {
            "megerősített"
        } else {
            "nincs megerősítve"
        };
        println!("{}\t{}\t{}", c.label, format_fingerprint(&c.fingerprint[..16]), state);
    }
    Ok(())
}

fn cmd_invite(a: &Args) -> Result<()> {
    let name = a.name.clone().ok_or_else(|| anyhow!("invite: --name kell"))?;
    let out = a.out.clone().ok_or_else(|| anyhow!("invite: --out kell"))?;
    let dd = device_dir(a);
    let pw = read_password(a)?;
    save_display_name(&dd, &name)?;
    export_invite(&dd, pw.as_bytes(), &name, &out)?;
    println!("{}", out.display());
    eprintln!("Saját ujjlenyomat: {}", format_fingerprint(&own_identity_fingerprint(&dd)?));
    Ok(())
}

fn cmd_import_invite(a: &Args) -> Result<()> {
    let [file] = a.positional.as_slice() else {
        return Err(anyhow!("import-invite: pontosan egy fájl kell"));
    };
    let dd = device_dir(a);
    let inv = read_invite(Path::new(file))?;
    let (c, added) = import_invite(&dd, Path::new(file), a.label.as_deref())?;
    println!(
        "{} {} — {}",
        if added { "Hozzáadva:" } else { "Már megvolt:" },
        c.label,
        format_fingerprint(&inv.fingerprint[..16])
    );
    eprintln!("Ellenőrizd a biztonsági számot a GUI-ban (Contacts fül), mielőtt megbízol benne.");
    Ok(())
}

/// A CLI belépési pontja. `None` = nincs parancs, a GUI indulhat; `Some(kód)` = a
/// folyamat ezzel a kóddal lép ki.
pub fn run_cli(raw: &[String]) -> Option<i32> {
    let first = raw.first()?.as_str();
    let known = ["init", "encrypt", "decrypt", "inspect", "contacts", "invite", "import-invite", "--help", "-h", "help", "--version", "-V"];
    if !known.contains(&first) {
        // Pl. fájl-hozzárendelésből induló `twobsecret fájl.2brecip`: GUI-ban nyílik meg.
        return None;
    }
    if matches!(first, "--help" | "-h" | "help") {
        let rule = wrap_rule(PASSWORD_RULE, "  ", 84);
        print!("{HELP}\nA mesterjelszó szabálya (init):\n{rule}");
        return Some(0);
    }
    if matches!(first, "--version" | "-V") {
        println!("twobsecret {}", env!("CARGO_PKG_VERSION"));
        return Some(0);
    }
    let args = match parse(&raw[1..]) {
        Ok(a) => a,
        Err(m) => {
            eprintln!("Hiba: {m}\n\n{HELP}");
            return Some(2);
        }
    };
    let r = match first {
        "init" => cmd_init(&args),
        "encrypt" => cmd_encrypt(&args),
        "decrypt" => cmd_decrypt(&args),
        "inspect" => cmd_inspect(&args),
        "contacts" => cmd_contacts(&args),
        "invite" => cmd_invite(&args),
        _ => cmd_import_invite(&args),
    };
    let _ = std::io::stdout().flush();
    match r {
        Ok(()) => Some(0),
        Err(e) => {
            eprintln!("Hiba: {e:#}");
            Some(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phase0_tests::{keystore_available, KEYSTORE_LOCK};

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn argument_parsing() {
        let a = parse(&s(&["f.txt", "--to", "Ann", "--to", "Bob", "--self", "--password-file", "pw"])).unwrap();
        assert_eq!(a.positional, ["f.txt"]);
        assert_eq!(a.to, ["Ann", "Bob"]);
        assert!(a.flag("--self") && !a.flag("--extract"));
        assert!(parse(&s(&["--bogus"])).is_err());
        assert!(parse(&s(&["--to"])).is_err());
        // A GUI-s fájlmegnyitás (nem parancs) nem a CLI-hez tartozik.
        assert_eq!(run_cli(&s(&["valami.2brecip"])), None);
        assert_eq!(run_cli(&[]), None);
        assert_eq!(run_cli(&s(&["--version"])), Some(0));
        assert_eq!(run_cli(&s(&["encrypt", "--bogus"])), Some(2));
    }

    #[test]
    fn folder_pack_unpack_roundtrip_skips_links() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("proj");
        fs::create_dir_all(src.join("sub/deep")).unwrap();
        fs::write(src.join("a.txt"), b"alpha").unwrap();
        fs::write(src.join("sub/deep/b.bin"), vec![7u8; 5000]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", src.join("link")).unwrap();
        let tar_path = root.path().join("proj.tar");
        let skipped = pack_dir(&src, &tar_path).unwrap();
        #[cfg(unix)]
        assert_eq!(skipped, 1);
        #[cfg(not(unix))]
        assert_eq!(skipped, 0);
        let dest = root.path().join("out");
        unpack_tar(&tar_path, &dest).unwrap();
        assert_eq!(fs::read(dest.join("proj/a.txt")).unwrap(), b"alpha");
        assert_eq!(fs::read(dest.join("proj/sub/deep/b.bin")).unwrap().len(), 5000);
        assert!(!dest.join("proj/link").exists());
        // Létező célt nem írunk felül.
        assert!(unpack_tar(&tar_path, &dest).is_err());
    }

    #[test]
    fn unpack_rejects_traversal_and_links() {
        let root = tempfile::tempdir().unwrap();
        // Kézzel épített, rosszindulatú archívum: `../evil` útvonal.
        let mut raw = vec![0u8; 512];
        let name = b"../evil.txt";
        raw[..name.len()].copy_from_slice(name);
        raw[100..107].copy_from_slice(b"0000644");
        raw[124..135].copy_from_slice(b"00000000005");
        raw[156] = b'0';
        raw[257..262].copy_from_slice(b"ustar");
        raw[148..156].copy_from_slice(b"        ");
        let sum: u32 = raw.iter().map(|b| *b as u32).sum();
        raw[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        raw.extend_from_slice(b"hello\0\0\0");
        raw.extend_from_slice(&[0u8; 504 + 1024]);
        let evil = root.path().join("evil.tar");
        fs::write(&evil, &raw).unwrap();
        let dest = root.path().join("dest");
        assert!(unpack_tar(&evil, &dest).is_err());
        assert!(!root.path().join("evil.txt").exists());

        // Szimbolikus link bejegyzés elutasítva.
        let linkt = root.path().join("link.tar");
        let mut b = tar::Builder::new(File::create(&linkt).unwrap());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        b.append_link(&mut h, "x", "/etc/passwd").unwrap();
        b.finish().unwrap();
        assert!(unpack_tar(&linkt, &root.path().join("d2")).is_err());
    }

    #[test]
    fn allow_unknown_policy_depends_on_company_mode() {
        let d = tempfile::tempdir().unwrap();
        assert!(matches!(sender_policy(d.path(), false).unwrap(), SenderPolicy::ContactsOnly));
        assert!(matches!(sender_policy(d.path(), true).unwrap(), SenderPolicy::AcceptUnknown));
        fs::write(d.path().join("org.json"), b"{}").unwrap();
        assert!(crate::mailbox::is_enterprise(d.path()));
        assert!(matches!(sender_policy(d.path(), false).unwrap(), SenderPolicy::ContactsOnly));
        assert!(sender_policy(d.path(), true).is_err());
    }

    #[test]
    fn decrypt_allow_unknown_is_refused_in_company_mode() {
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let (alice, bob) = (root.path().join("alice"), root.path().join("bob"));
        let pwfile = root.path().join("pw");
        fs::write(&pwfile, "Correct-Horse-Battery-9!x\n").unwrap();
        let (pwf, ad, bd) = (pwfile.to_str().unwrap(), alice.to_str().unwrap(), bob.to_str().unwrap());
        for d in [ad, bd] {
            assert_eq!(run_cli(&s(&["init", "--password-file", pwf, "--device-dir", d])), Some(0));
        }
        // Alice ismeri Bobot, Bob Alice-t nem: Bobnak Alice ismeretlen feladó.
        let inv_b = root.path().join("b.2binvite");
        assert_eq!(run_cli(&s(&["invite", "--name", "Bob", "--out", inv_b.to_str().unwrap(), "--password-file", pwf, "--device-dir", bd])), Some(0));
        assert_eq!(run_cli(&s(&["import-invite", inv_b.to_str().unwrap(), "--device-dir", ad])), Some(0));
        let f = root.path().join("memo.txt");
        fs::write(&f, b"from alice").unwrap();
        assert_eq!(run_cli(&s(&["encrypt", f.to_str().unwrap(), "--to", "bob", "--password-file", pwf, "--device-dir", ad])), Some(0));
        fs::remove_file(&f).unwrap();
        let enc = fs::read_dir(root.path()).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).find(|p| p.extension().and_then(|e| e.to_str()) == Some("2brecip")).expect("encrypted file");
        let e = enc.to_str().unwrap();
        let decrypted = || [f.clone(), root.path().join("decrypted_memo.txt")].into_iter().any(|p| p.exists());

        // Személyes mód: kapcsoló nélkül elutasít, --allow-unknown-nal megnyitja.
        assert_eq!(run_cli(&s(&["decrypt", e, "--password-file", pwf, "--device-dir", bd])), Some(1));
        assert!(!decrypted());
        // Vállalati mód: a --allow-unknown sem nyitja meg.
        fs::write(bob.join("org.json"), b"{}").unwrap();
        assert_eq!(run_cli(&s(&["decrypt", e, "--allow-unknown", "--password-file", pwf, "--device-dir", bd])), Some(1));
        assert_eq!(run_cli(&s(&["decrypt", e, "--password-file", pwf, "--device-dir", bd])), Some(1));
        assert!(!decrypted(), "company mode must not open a file from an unknown sender");
        fs::remove_file(bob.join("org.json")).unwrap();
        assert_eq!(run_cli(&s(&["decrypt", e, "--allow-unknown", "--password-file", pwf, "--device-dir", bd])), Some(0));
        assert!(decrypted());
    }

    #[test]
    fn full_cli_roundtrip_for_file_and_folder() {
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let alice = root.path().join("alice");
        let bob = root.path().join("bob");
        let pw = "Correct-Horse-Battery-9!x";
        let pwfile = root.path().join("pw");
        fs::write(&pwfile, format!("{pw}\n")).unwrap();
        let weak = root.path().join("weak");
        fs::write(&weak, "abc\n").unwrap();
        assert_eq!(run_cli(&s(&["init", "--password-file", weak.to_str().unwrap(), "--device-dir", alice.to_str().unwrap()])), Some(1));
        for d in [&alice, &bob] {
            assert_eq!(run_cli(&s(&["init", "--password-file", pwfile.to_str().unwrap(), "--device-dir", d.to_str().unwrap()])), Some(0));
        }
        // Meglévő identitást nem ír felül.
        assert_eq!(run_cli(&s(&["init", "--password-file", pwfile.to_str().unwrap(), "--device-dir", alice.to_str().unwrap()])), Some(1));
        let (pwf, ad, bd) = (pwfile.to_str().unwrap(), alice.to_str().unwrap(), bob.to_str().unwrap());

        // Meghívó csere a CLI-n át.
        let inv_a = root.path().join("a.2binvite");
        let inv_b = root.path().join("b.2binvite");
        assert_eq!(run_cli(&s(&["invite", "--name", "Alice", "--out", inv_a.to_str().unwrap(), "--password-file", pwf, "--device-dir", ad])), Some(0));
        assert_eq!(run_cli(&s(&["invite", "--name", "Bob", "--out", inv_b.to_str().unwrap(), "--password-file", pwf, "--device-dir", bd])), Some(0));
        assert_eq!(run_cli(&s(&["import-invite", inv_b.to_str().unwrap(), "--device-dir", ad])), Some(0));
        assert_eq!(run_cli(&s(&["import-invite", inv_a.to_str().unwrap(), "--device-dir", bd])), Some(0));
        assert_eq!(run_cli(&s(&["contacts", "--device-dir", ad])), Some(0));

        // Fájl: Alice → Bob.
        let f = root.path().join("secret.txt");
        fs::write(&f, b"top secret").unwrap();
        assert_eq!(run_cli(&s(&["encrypt", f.to_str().unwrap(), "--to", "bob", "--password-file", pwf, "--device-dir", ad])), Some(0));
        // Ismeretlen/hiányzó címzett, jelszó nélküli címzett-lista: hiba.
        assert_eq!(run_cli(&s(&["encrypt", f.to_str().unwrap(), "--to", "nobody", "--password-file", pwf, "--device-dir", ad])), Some(1));
        assert_eq!(run_cli(&s(&["encrypt", f.to_str().unwrap(), "--password-file", pwf, "--device-dir", ad])), Some(1));
        let enc = fs::read_dir(root.path()).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).find(|p| p.extension().and_then(|e| e.to_str()) == Some("2brecip")).expect("encrypted file");
        fs::remove_file(&f).unwrap();
        assert_eq!(run_cli(&s(&["decrypt", enc.to_str().unwrap(), "--password-file", pwf, "--device-dir", bd])), Some(0));
        // A visszafejtett fájl neve verziófüggő (eredeti név vagy `decrypted_` előtag).
        let got = [f.clone(), root.path().join("decrypted_secret.txt")]
            .into_iter()
            .find(|p| p.exists())
            .expect("decrypted file");
        assert_eq!(fs::read(&got).unwrap(), b"top secret");

        // Mappa: titkosítás, majd kicsomagolás.
        let dir = root.path().join("docs");
        fs::create_dir_all(dir.join("x")).unwrap();
        fs::write(dir.join("x/n.txt"), b"note").unwrap();
        fs::remove_file(&enc).unwrap();
        assert_eq!(run_cli(&s(&["encrypt", dir.to_str().unwrap(), "--to", "Bob", "--password-file", pwf, "--device-dir", ad])), Some(0));
        assert!(!root.path().join("docs.tar").exists(), "köztes tar törölve");
        let enc2 = fs::read_dir(root.path()).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).find(|p| p.to_string_lossy().contains("docs") && p.extension().and_then(|e| e.to_str()) == Some("2brecip")).expect("encrypted folder");
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(run_cli(&s(&["decrypt", enc2.to_str().unwrap(), "--extract", "--password-file", pwf, "--device-dir", bd])), Some(0));
        let base = [dir.clone(), root.path().join("decrypted_docs")]
            .into_iter()
            .find(|p| p.join("docs/x/n.txt").exists())
            .expect("extracted folder");
        assert_eq!(fs::read(base.join("docs/x/n.txt")).unwrap(), b"note");
    }
}
