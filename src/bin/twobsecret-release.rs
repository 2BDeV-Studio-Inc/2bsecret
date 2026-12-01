//! 2BSecret kiadó-eszköz: kiadási kulcs készítése és az aláírt `latest.json` előállítása.
//! Ezt TE futtatod, a kiadó gépen; a titkos kulcs soha nem kerül a programba vagy a CDN-re.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use twobsecret::update::{
    self, UpdateArtifact, UpdatePayload, APP_READS_FORMAT_MAX, APP_READS_FORMAT_MIN, APP_WRITES_FORMAT,
};

const USAGE: &str = "\
2BSecret release tool

USAGE:
  twobsecret-release keygen --out release.key
        Create the release signing key (hybrid Ed25519 + ML-DSA-65). Prints the two public
        keys to paste into src/update_keys.rs. KEEP release.key OFFLINE AND SECRET.

  twobsecret-release sign --key release.key --version X.Y.Z --base-url https://HOST/PATH \\
        --artifact linux-x86_64:binary=PATH [--artifact linux-x86_64:deb=PATH ...] \\
        [--notes notes.txt] [--warnings warnings.txt] [--expires-days 365] \\
        [--writes-format N] [--reads-min N] [--reads-max N] [--out latest.json]
        Hash the files and write the signed manifest. Upload latest.json and the artifact
        files into the same folder (base-url); the app only follows links to that host.
        notes.txt / warnings.txt: one bullet per line.

  twobsecret-release pubkeys --key release.key
        Print the public keys of an existing key file (same block as keygen) for src/update_keys.rs.

  twobsecret-release verify --file latest.json --key release.key
        Check a manifest against the public half of a key file and print what it says.
";

fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
}

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn opts(args: &[String], name: &str) -> Vec<String> {
    args.iter()
        .enumerate()
        .filter(|(_, a)| *a == name)
        .filter_map(|(i, _)| args.get(i + 1).cloned())
        .collect()
}

fn read_lines(path: &str) -> anyhow::Result<Vec<String>> {
    Ok(std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("Cannot read {path}: {e}"))?
        .lines()
        .map(|l| l.trim().trim_start_matches(['-', '*', '•']).trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

fn write_private_new(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o
        .open(path)
        .map_err(|e| anyhow::anyhow!("Cannot create {}: {e} (it must not exist yet)", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

fn read_key(path: &str) -> anyhow::Result<String> {
    std::fs::read_to_string(path).map_err(|e| {
        anyhow::anyhow!("Cannot read the key file {path}: {e} (create it first with: twobsecret-release keygen --out {path})")
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn run() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().cloned() else {
        print!("{USAGE}");
        return Ok(());
    };
    let rest = &args[1..];
    match cmd.as_str() {
        "keygen" => {
            let out = PathBuf::from(opt(rest, "--out").ok_or_else(|| anyhow::anyhow!("--out FILE is required"))?);
            let k = update::generate_release_keys()?;
            write_private_new(&out, k.seeds_b64.as_bytes())?;
            println!("Wrote the SECRET release key to {} (mode 0600). Back it up offline; never commit or upload it.", out.display());
            println!();
            println!("Paste this into src/update_keys.rs:");
            println!();
            println!("pub const UPDATE_KEYS: &[(&str, &str)] = &[(");
            println!("    \"{}\",", k.ed25519_pk_b64);
            println!("    \"{}\",", k.ml_dsa_pk_b64);
            println!(")];");
        }
        "sign" => {
            let key = read_key(&opt(rest, "--key").ok_or_else(|| anyhow::anyhow!("--key FILE is required"))?)?;
            let version = opt(rest, "--version").ok_or_else(|| anyhow::anyhow!("--version X.Y.Z is required"))?;
            let base = opt(rest, "--base-url").ok_or_else(|| anyhow::anyhow!("--base-url is required"))?;
            let base = base.trim_end_matches('/').to_string();
            let specs = opts(rest, "--artifact");
            if specs.is_empty() {
                anyhow::bail!("at least one --artifact TARGET:KIND=PATH is required");
            }
            let mut artifacts = Vec::new();
            for s in specs {
                let (left, path) = s
                    .split_once('=')
                    .ok_or_else(|| anyhow::anyhow!("--artifact must look like linux-x86_64:binary=PATH"))?;
                let (target, kind) = left
                    .split_once(':')
                    .ok_or_else(|| anyhow::anyhow!("--artifact must look like linux-x86_64:binary=PATH"))?;
                let data = std::fs::read(path).map_err(|e| anyhow::anyhow!("Cannot read {path}: {e}"))?;
                let name = Path::new(path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| anyhow::anyhow!("bad file name {path}"))?;
                artifacts.push(UpdateArtifact {
                    target: target.to_string(),
                    kind: kind.to_string(),
                    url: format!("{base}/{name}"),
                    sha256_hex: hex(&Sha256::digest(&data)),
                    size: data.len() as u64,
                });
            }
            let days: u64 = opt(rest, "--expires-days").map(|d| d.parse()).transpose()?.unwrap_or(365);
            let now = update::now_secs();
            let num = |name: &str, default: u8| -> anyhow::Result<u8> {
                Ok(opt(rest, name).map(|v| v.parse()).transpose()?.unwrap_or(default))
            };
            let payload = UpdatePayload {
                format: update::MANIFEST_FORMAT,
                product: update::PRODUCT.to_string(),
                version,
                released_unix: now,
                expires_unix: now + days * 86_400,
                notes: opt(rest, "--notes").map(|p| read_lines(&p)).transpose()?.unwrap_or_default(),
                warnings: opt(rest, "--warnings").map(|p| read_lines(&p)).transpose()?.unwrap_or_default(),
                writes_format: num("--writes-format", APP_WRITES_FORMAT)?,
                reads_format_min: num("--reads-min", APP_READS_FORMAT_MIN)?,
                reads_format_max: num("--reads-max", APP_READS_FORMAT_MAX)?,
                artifacts,
            };
            let json = update::sign_payload(&key, &payload)?;
            // Önellenőrzés: a most előállított jegyzéknek érvényesnek kell lennie.
            let keys = update::release_keys_from_seeds(&key)?;
            let tk = update::trusted_key_from_b64(&keys.ed25519_pk_b64, &keys.ml_dsa_pk_b64)?;
            update::verify_manifest(json.as_bytes(), &[tk], now)?;
            let out = opt(rest, "--out").unwrap_or_else(|| "latest.json".into());
            std::fs::write(&out, json).map_err(|e| anyhow::anyhow!("Cannot write {out}: {e}"))?;
            println!("Wrote {out}: version {} with {} file(s), valid {days} days.", payload.version, payload.artifacts.len());
            for a in &payload.artifacts {
                println!("  {}:{}  {}  {} bytes  sha256 {}", a.target, a.kind, a.url, a.size, a.sha256_hex);
            }
            println!("Upload latest.json and the artifact files to {base}/");
        }
        "pubkeys" => {
            let key = read_key(&opt(rest, "--key").ok_or_else(|| anyhow::anyhow!("--key FILE is required"))?)?;
            let k = update::release_keys_from_seeds(&key)?;
            println!("pub const UPDATE_KEYS: &[(&str, &str)] = &[(");
            println!("    \"{}\",", k.ed25519_pk_b64);
            println!("    \"{}\",", k.ml_dsa_pk_b64);
            println!(")];");
        }
        "verify" => {
            let key = read_key(&opt(rest, "--key").ok_or_else(|| anyhow::anyhow!("--key FILE is required"))?)?;
            let file = opt(rest, "--file").ok_or_else(|| anyhow::anyhow!("--file latest.json is required"))?;
            let keys = update::release_keys_from_seeds(&key)?;
            let tk = update::trusted_key_from_b64(&keys.ed25519_pk_b64, &keys.ml_dsa_pk_b64)?;
            let p = update::verify_manifest(&std::fs::read(&file).map_err(|e| anyhow::anyhow!("Cannot read {file}: {e}"))?, &[tk], update::now_secs())?;
            println!("Signature OK. Version {} (released {}), {} file(s).", p.version, p.released_unix, p.artifacts.len());
        }
        _ => print!("{USAGE}"),
    }
    Ok(())
}
