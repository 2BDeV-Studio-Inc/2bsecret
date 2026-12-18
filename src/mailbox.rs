//! 2. fázis: a postaláda-kliens.
//!
//! Két szerep van:
//! * tulajdonos (a saját postaládánk): belépés a MAK-kulccsal, lista, letöltés,
//!   törlés, feltöltő-tokenek kiadása és visszavonása;
//! * feltöltő (a névjegyünk postaládájába küldünk): csak a meghívóban kapott
//!   token kell, a feltöltés megszakadás után folytatható.
//!
//! A kapcsolat TLS 1.3, a szerver kulcsa rögzített (pin), így sem hamis
//! tanúsítvány, sem CA nem fér közé. A tartalom ettől függetlenül E2E titkosított.

use super::*;
use crate::proto::*;

use crate::sharing::clean_label;
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
use rustls::{ClientConnection, StreamOwned};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::collections::HashMap;
use std::time::Duration;

const SERVER_PROFILE_VERSION: u32 = 1;
const MAX_ERRORS_RETRY: usize = 4;

// ───────────────────────── Szerver-profil (server.json) ─────────────────────────

/// A saját postaláda adatai ezen az eszközön. A MAK (postaláda-kulcs) csak az
/// OS-rétegen (DPAPI/keyring) keresztül védett, jelszó nélkül, hogy a háttérben
/// futó lekérdezés ne kérjen jelszót. A MAK-kal csak a titkosított
/// postaládát lehet listázni/letölteni/törölni, tartalmat olvasni nem.
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ServerProfile {
    pub version: u32,
    pub addr: String,
    pub pins: Vec<String>,
    pub mailbox_id: String,
    pub protection_mode: String,
    pub mak_protected_b64: String,
    pub enrolled_unix: u64,
    /// Vállalati szerveren: a csatlakozási kódból rögzített cégkulcs-ujjlenyomat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_fp: Option<String>,
}

fn server_profile_path(device_dir: &Path) -> PathBuf {
    device_dir.join("server.json")
}

pub fn load_server_profile(device_dir: &Path) -> Result<Option<ServerProfile>> {
    let path = server_profile_path(device_dir);
    if !path.exists() {
        return Ok(None);
    }
    let data = fs::read(&path).with_context(|| format!("Cannot read {}", path.display()))?;
    if data.len() > 64 * 1024 {
        return Err(anyhow!("server.json is too large"));
    }
    let p: ServerProfile =
        serde_json::from_slice(&data).map_err(|e| anyhow!("server.json is invalid: {e}"))?;
    if p.version != SERVER_PROFILE_VERSION {
        return Err(anyhow!("Unsupported server.json version"));
    }
    validate_addr(&p.addr)?;
    validate_pins(&p.pins)?;
    if !is_hex_id(&p.mailbox_id) {
        return Err(anyhow!("server.json has an invalid mailbox id"));
    }
    if let Some(fp) = &p.org_fp {
        crate::org::validate_org_fp(fp)?;
    }
    Ok(Some(p))
}

/// A kapcsolat a szerverrel megszüntetése (csak a helyi profilt törli; a
/// postaláda a szerveren marad, amíg az üzemeltető törli).
pub fn forget_server_profile(device_dir: &Path) -> Result<()> {
    totp_forget_session(device_dir);
    let path = server_profile_path(device_dir);
    if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn mak_from_profile(p: &ServerProfile) -> Result<EdSigningKey> {
    let seed = unprotect_blob(&p.protection_mode, &p.mak_protected_b64)?;
    let arr: [u8; 32] = seed
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("The mailbox key is damaged"))?;
    Ok(EdSigningKey::from_bytes(&arr))
}

// ───────────────────────── Kapcsolat ─────────────────────────

pub struct Conn {
    tls: StreamOwned<ClientConnection, TcpStream>,
    exporter: [u8; 32],
}

fn io_timeout() -> Duration {
    Duration::from_secs(30)
}

impl Conn {
    /// Kapcsolódás a szerverhez a rögzített kulcsokkal. Hibás kulcs (pin eltérés)
    /// esetén a kapcsolat azonnal megszakad, mielőtt bármi elmenne.
    pub fn open(addr: &str, pins: &[String]) -> Result<Conn> {
        let (host, port) = validate_addr(addr)?;
        let pin_bytes = validate_pins(pins)?;
        let cfg = client_tls_config(&pin_bytes)?;
        let sock_addrs: Vec<_> = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|_| anyhow!("Cannot resolve the server address {addr}"))?
            .collect();
        let mut last = None;
        let mut tcp = None;
        for a in sock_addrs {
            match TcpStream::connect_timeout(&a, Duration::from_secs(10)) {
                Ok(s) => {
                    tcp = Some(s);
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let tcp = tcp.ok_or_else(|| {
            anyhow!(
                "Cannot connect to the server {addr}: {}",
                last.map(|e| e.to_string()).unwrap_or_default()
            )
        })?;
        let _ = tcp.set_nodelay(true);
        tcp.set_read_timeout(Some(io_timeout()))?;
        tcp.set_write_timeout(Some(io_timeout()))?;
        let conn = ClientConnection::new(cfg, server_name_for(&host)?)
            .map_err(|e| anyhow!("TLS setup failed: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock).map_err(|e| {
                anyhow!(
                    "The secure connection could not be established \
                     (the server key may have changed, or this is not your server): {e}"
                )
            })?;
        }
        let exporter = tls
            .conn
            .export_keying_material([0u8; 32], EXPORTER_LABEL, None)
            .map_err(|e| anyhow!("TLS key export failed: {e}"))?;
        Ok(Conn { tls, exporter })
    }

    fn call_raw(&mut self, req: &Request, body: &[u8]) -> Result<(Response, u64)> {
        write_msg(&mut self.tls, req, body)?;
        let resp: Response = read_json(&mut self.tls)?;
        let len = read_body_len(&mut self.tls)?;
        Ok((resp, len))
    }

    /// Kérés, törzs nélküli válasszal.
    fn call(&mut self, req: &Request) -> Result<Response> {
        self.call_with_body(req, &[])
    }

    fn call_with_body(&mut self, req: &Request, body: &[u8]) -> Result<Response> {
        let (resp, len) = self.call_raw(req, body)?;
        if len != 0 {
            return Err(anyhow!("Unexpected data from the server"));
        }
        check_ok(resp)
    }

    pub fn ping(&mut self) -> Result<()> {
        self.call(&Request::Ping {}).map(|_| ())
    }

    /// A szerver képességei (`Ping`). A régebbi szerver nem küld ilyet: üres lista.
    pub fn server_caps(&mut self) -> Result<Vec<String>> {
        Ok(self.call(&Request::Ping {})?.caps.unwrap_or_default())
    }

    /// Van-e cégkönyvtár-támogatás a szerveren (régebbi szervernek nem küldünk ismeretlen műveletet).
    fn has_org_cap(&mut self) -> Result<bool> {
        Ok(self.server_caps()?.iter().any(|c| c == CAP_ORG))
    }

    fn require_org_cap(&mut self) -> Result<()> {
        if self.has_org_cap()? {
            return Ok(());
        }
        Err(anyhow!(
            "This server does not support the company directory (it runs an older version). Ask the \
             administrator to update twobsecret-server."
        ))
    }

    /// Tulajdonosi belépés.
    fn authenticate(&mut self, mailbox_id: &str, mak: &EdSigningKey) -> Result<()> {
        let r = self.call(&Request::AuthBegin {
            mailbox_id: mailbox_id.to_string(),
        })?;
        let nonce: [u8; 32] = r
            .nonce_b64
            .as_deref()
            .and_then(|n| B64.decode(n).ok())
            .and_then(|v| v.as_slice().try_into().ok())
            .ok_or_else(|| anyhow!("Invalid server challenge"))?;
        let sig = mak.sign(&auth_message(mailbox_id, &nonce, &self.exporter));
        self.call(&Request::AuthFinish {
            sig_b64: B64.encode(sig.to_bytes()),
        })?;
        Ok(())
    }
}

/// A szerver hibakódjai közérthető üzenetté.
fn check_ok(r: Response) -> Result<Response> {
    if r.ok {
        return Ok(r);
    }
    let msg = match r.error.as_deref() {
        Some(E_UNAUTHORIZED) => "The server refused the request (wrong or revoked key).",
        Some(E_NOT_FOUND) => "The item was not found on the server.",
        Some(E_QUOTA) => "The server limit has been reached (quota); try again later.",
        Some(E_TOO_LARGE) => "The file is too large for this server.",
        Some(E_BUSY) => "Too many unfinished uploads; try again later.",
        Some(E_BAD_REQUEST) => "The server rejected the request.",
        Some(E_RATE) => "Too many attempts; wait a few minutes and try again.",
        Some(E_TOTP_REQUIRED) => "This server requires your two-factor code (Server tab → Two-factor login).",
        Some(E_TOTP_ENROLLED) => "Two-factor login is already set up for you; ask the administrator to reset it if you lost it.",
        Some(E_TOTP_USED) => "This code was already used; wait for the next code in your authenticator app.",
        Some(E_TOTP_RESET) => "Your two-factor login cannot be used any more; ask the administrator to reset it (Reset 2FA).",
        // 3d: távoli admin (a `twobsecret-admin --server` panel ezeket mutatja).
        Some(E_ADMIN_DISABLED) => "Remote administration is off on this server, or the organisation key is still stored \
            on the server (it must be only on the admin's machine). Use the local panel on the server (twobsecret-admin --dir) \
            or its command line (twobsecret-server admin remote status).",
        Some(E_ADMIN_RATE) => "Too many disable/remove actions in a short time: remotely at most 5 per hour per admin and \
            10 per 24 hours on the server. For a mass exit (many people leaving at once) use the local panel on the server \
            (twobsecret-admin --dir) or its command line (twobsecret-server staff disable NAME); they have no such limit.",
        Some(E_ADMIN_SELF) => "You cannot do this to your own account remotely (disable, remove, demote or reset your own \
            two-factor login). Ask another administrator, or use the local panel on the server.",
        Some(E_ADMIN_LAST) => "This is the last active administrator: it cannot be disabled, removed or demoted remotely, \
            or nobody could administer the company any more. Make someone else an administrator first (and publish the \
            directory), or use the local panel on the server.",
        Some(E_ADMIN_NOT_DISABLED) => "Only a disabled employee can be removed: disable them first.",
        Some(E_ADMIN_CONFIRM) => "The new retention time would delete stored messages: confirm the deletion and try again.",
        Some(E_ADMIN_DOC) => "The server did not accept the signed document (signature, version or content does not match \
            its state). Nothing was changed. Refresh and try again.",
        Some(E_ADMIN_REUSED) => "This request was already sent with other content. Refresh and try again.",
        Some(E_ADMIN_TARGET_DISABLED) => "This employee is disabled: enable them first.",
        Some(E_ADMIN_EXISTS) => "An employee with this name already exists.",
        Some(E_ADMIN_IMPORT_LIMIT) => "The remote import limit is reached: at most 500 employees per 24 hours can be \
            added remotely. Continue later, or use the command line on the server (twobsecret-server staff import), \
            which has no such limit.",
        Some(E_ADMIN_STALE) => "The server's state changed since your last refresh (for example a device sent a new key). \
            Refresh, check again, and repeat.",
        Some(E_POLICY) => "The company policy does not allow this.",
        _ => "The server reported an error.",
    };
    Err(anyhow::Error::new(ServerRefused(format!(
        "{msg} [{}]",
        r.error.unwrap_or_else(|| "unknown".into())
    ))))
}

/// A szerver kifejezett elutasítása (nem hálózati hiba, újrapróbálás nem segít).
#[derive(Debug)]
pub struct ServerRefused(pub String);

impl std::fmt::Display for ServerRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ServerRefused {}

fn is_server_refusal(e: &anyhow::Error) -> bool {
    e.downcast_ref::<ServerRefused>().is_some()
}

/// 3d-3: távoli admin, kliensoldal (`twobsecret-admin --server`).
#[path = "mailbox_remote_admin.rs"]
pub mod remote_admin;

// ───────────────────────── Csatlakozás (beléptetés) ─────────────────────────

/// A szerver nem fogadta el a (helyben még érvényes) kódot: az egyszer használatos kódot már
/// felhasználták, vagy az üzemeltető visszavonta.
pub const ENROLL_CODE_REFUSED: &str = "The server did not accept this code: it has already been used (or the \
    operator withdrew it). If you did not use it yourself, someone else may have: ask the operator for a new code \
    and tell them, so they can remove the mailbox that was created with it.";

/// A szerver által kiadott kóddal új postaládát hoz létre, és elmenti a profilt.
/// A MAK itt keletkezik és ezen az eszközön marad.
pub fn connect_with_server_code(device_dir: &Path, code: &str) -> Result<ServerProfile> {
    let code = ServerCode::decode(code)?;
    if code.expires_unix < now_secs() {
        return Err(anyhow!("This server code has expired; ask for a new one."));
    }
    if server_profile_path(device_dir).exists() {
        return Err(anyhow!(
            "This device is already connected to a server. Disconnect first to use another one."
        ));
    }
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let mak = EdSigningKey::from_bytes(&seed);
    let protected = protect_private_key(&seed)?;
    seed.zeroize();

    let mut conn = Conn::open(&code.addr, &code.pins)?;
    let (r, len) = conn.call_raw(
        &Request::Enroll {
            token_b64: code.enroll_token_b64.clone(),
            mak_pub_b64: B64.encode(mak.verifying_key().to_bytes()),
        },
        &[],
    )?;
    // A lejáratot fent már helyben néztük, így itt az `unauthorized` jellemzően egy már
    // felhasznált (vagy visszavont) kód. A protokoll nem változik: csak a szöveg pontosabb.
    if !r.ok && r.error.as_deref() == Some(E_UNAUTHORIZED) {
        return Err(anyhow!(ENROLL_CODE_REFUSED));
    }
    if len != 0 {
        return Err(anyhow!("Unexpected data from the server"));
    }
    let r = check_ok(r)?;
    let mailbox_id = r
        .mailbox_id
        .filter(|m| is_hex_id(m))
        .ok_or_else(|| anyhow!("Invalid answer from the server"))?;
    let profile = ServerProfile {
        version: SERVER_PROFILE_VERSION,
        addr: code.addr,
        pins: code.pins,
        mailbox_id,
        protection_mode: default_protection_mode(),
        mak_protected_b64: B64.encode(protected),
        enrolled_unix: now_secs(),
        org_fp: code.org_fp,
    };
    fs::create_dir_all(device_dir)?;
    write_file_atomic_new(
        &server_profile_path(device_dir),
        &serde_json::to_vec_pretty(&profile)?,
    )?;
    Ok(profile)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ───────────────────────── Tulajdonosi műveletek ─────────────────────────

/// Hitelesített munkamenet a saját postaládához.
/// A fájlleírás szerkezeti ellenőrzése (a szerver adata nem megbízható).
fn file_info_is_sane(f: &FileInfo) -> bool {
    f.size >= 1
        && f.parts >= 1
        && f.parts <= MAX_PARTS
        && f.size <= MAX_PARTS * PART_SIZE
        && f.parts == f.size.div_ceil(PART_SIZE)
        && is_hex_id(&f.fid)
}

pub struct Inbox {
    conn: Conn,
    pub profile: ServerProfile,
}

impl Inbox {
    pub fn open(device_dir: &Path) -> Result<Inbox> {
        let profile = load_server_profile(device_dir)?
            .ok_or_else(|| anyhow!("This device is not connected to a server yet."))?;
        let mak = mak_from_profile(&profile)?;
        Self::open_with(profile, &mak)
    }

    fn open_with(profile: ServerProfile, mak: &EdSigningKey) -> Result<Inbox> {
        let mut conn = Conn::open(&profile.addr, &profile.pins)?;
        conn.authenticate(&profile.mailbox_id, mak)?;
        // 3a: a memóriában tartott TOTP-munkamenet beváltása (ha van). Csak akkor van jegy, ha ez
        // a szerver korábban adott, így régi szervernek ismeretlen műveletet nem küldünk.
        let key = ticket_key(&profile);
        if let Some(ticket) = cached_ticket(&key) {
            if conn.call(&Request::AuthTicket { ticket_b64: ticket }).is_err() {
                forget_ticket(&key);
            }
        }
        Ok(Inbox { conn, profile })
    }

    /// A postaláda fájljai. A szerver adatait nem tekintjük megbízhatónak: a
    /// szerkezetileg hibás bejegyzéseket (nem hex azonosító, következetlen méret/darabszám)
    /// eldobjuk, nehogy később egy rosszindulatú szerver összeomlást vagy nagy
    /// letöltést okozhasson.
    pub fn list(&mut self) -> Result<Vec<FileInfo>> {
        let files = self.conn.call(&Request::List {})?.files.unwrap_or_default();
        Ok(files.into_iter().filter(file_info_is_sane).collect())
    }

    pub fn delete(&mut self, fid: &str) -> Result<()> {
        self.conn
            .call(&Request::Delete { fid: fid.to_string() })
            .map(|_| ())
    }

    /// Egy fájl letöltése a megadott helyre. Nem ír felül meglévő fájlt; a
    /// végleges név csak a teljes letöltés után jön létre.
    pub fn download(
        &mut self,
        info: &FileInfo,
        dest: &Path,
        progress: &mut dyn FnMut(u64, u64),
        cancel: &AtomicBool,
    ) -> Result<()> {
        if !file_info_is_sane(info) {
            return Err(anyhow!("Invalid file description from the server"));
        }
        if dest.exists() {
            return Err(anyhow!("{} already exists; refusing to overwrite it", dest.display()));
        }
        let tmp = temp_sibling_path(dest);
        let result = (|| -> Result<()> {
            let mut f = private_new_file_options().open(&tmp)?;
            let mut got = 0u64;
            for part in 0..info.parts {
                if cancel.load(Ordering::SeqCst) {
                    return Err(anyhow!("Cancelled"));
                }
                let (resp, len) = self.conn.call_raw(
                    &Request::Download {
                        fid: info.fid.clone(),
                        part,
                    },
                    &[],
                )?;
                let resp = check_ok(resp)?;
                let _ = resp;
                let expected = if part + 1 < info.parts {
                    PART_SIZE
                } else {
                    info.size
                        .checked_sub(PART_SIZE * (info.parts - 1))
                        .ok_or_else(|| anyhow!("Inconsistent file size"))?
                };
                if len != expected {
                    return Err(anyhow!("The server sent a part of the wrong size"));
                }
                let body = read_body(&mut self.conn.tls, len, PART_SIZE)?;
                f.write_all(&body)?;
                got += len;
                progress(got, info.size);
            }
            f.sync_all()?;
            if got != info.size {
                return Err(anyhow!("Incomplete download"));
            }
            // Nem írunk felül semmit: hard link, tartalékkal.
            match fs::hard_link(&tmp, dest) {
                Ok(()) => {
                    let _ = fs::remove_file(&tmp);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(anyhow!("{} already exists", dest.display()));
                }
                Err(_) => {
                    if dest.exists() {
                        return Err(anyhow!("{} already exists", dest.display()));
                    }
                    fs::rename(&tmp, dest)?;
                }
            }
            sync_parent_dir(dest);
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    /// Új feltöltő-token kiadása egy névjegynek. A szerver csak a hash-t kapja.
    pub fn issue_upload_token(&mut self) -> Result<String> {
        let token = new_token();
        self.conn.call(&Request::AddToken {
            token_hash_b64: B64.encode(token_hash(&token)),
        })?;
        Ok(encode_b64url(&token))
    }

    pub fn revoke_upload_token(&mut self, token_b64: &str) -> Result<()> {
        let token = decode_token_b64url(token_b64)?;
        self.revoke_token_hash(&B64.encode(token_hash(&token)))
    }

    pub fn revoke_token_hash(&mut self, token_hash_b64: &str) -> Result<()> {
        self.conn
            .call(&Request::RevokeToken {
                token_hash_b64: token_hash_b64.to_string(),
            })
            .map(|_| ())
    }

    pub fn list_tokens(&mut self) -> Result<Vec<TokenInfo>> {
        Ok(self.conn.call(&Request::ListTokens {})?.tokens.unwrap_or_default())
    }

    /// A szerveren lévő (még ki nem adott) prekey-ek száma.
    pub fn prekey_count(&mut self) -> Result<usize> {
        let r = self.conn.call(&Request::PrekeyCount {})?;
        Ok(r.prekey_count.unwrap_or(0) as usize)
    }

    /// Aláírt publikus prekey-ek feltöltése. Vissza: a szerveren lévők új száma.
    pub fn put_prekeys(&mut self, list: &[PrekeyPublic]) -> Result<usize> {
        if list.is_empty() || list.len() > MAX_PREKEYS_PER_PUT {
            return Err(anyhow!("Invalid number of prekeys"));
        }
        let body = serde_json::to_vec(list)?;
        let r = self.conn.call_with_body(&Request::PutPrekeys {}, &body)?;
        Ok(r.prekey_count.unwrap_or(0) as usize)
    }

    /// A szerveren lévő összes prekey törlése.
    pub fn clear_prekeys(&mut self) -> Result<()> {
        self.conn.call(&Request::ClearPrekeys {}).map(|_| ())
    }
}

// ───────────────────────── Prekey-k (előre titkosság) ─────────────────────────

/// Az előre titkosság szabálya küldéskor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardSecrecy {
    /// Mindig tartós kulcsra titkosít (v6; nincs előre titkosság).
    Off,
    /// Csak egyszer használatos prekey-re titkosít (v7); ha egy címzetthez nincs
    /// prekey, annak a küldés NEM megy ki. (Alapértelmezett.)
    Required,
    /// Prekey-re titkosít, ha van; ha nincs, tartós kulcsra esik vissza (v6).
    /// Figyelem: a szerver a prekey-ek visszatartásával ezt a visszaesést ki tudja
    /// kényszeríteni.
    Preferred,
}

/// Egy címzett prekey-ének kikérése a postaládájából (a feltöltő-tokennel). A szerver
/// a prekey-t kiadás után törli. `Ok(None)`: nincs több prekey.
pub fn fetch_prekey(mailbox: &MailboxRef) -> Result<Option<PrekeyPublic>> {
    fetch_prekey_as(mailbox, None)
}

fn fetch_prekey_as(mailbox: &MailboxRef, member: Option<&MemberAuth>) -> Result<Option<PrekeyPublic>> {
    mailbox.validate()?;
    let mut conn = open_uploader(mailbox, member)?;
    let (resp, len) = conn.call_raw(
        &Request::FetchPrekey {
            mailbox_id: mailbox.mailbox_id.clone(),
            token_b64: mailbox.upload_token_b64.clone(),
        },
        &[],
    )?;
    if !resp.ok {
        if resp.error.as_deref() == Some(E_NOT_FOUND) {
            return Ok(None);
        }
        return check_ok(resp).map(|_| None);
    }
    let body = read_body(&mut conn.tls, len, 16 * 1024)?;
    let p: PrekeyPublic =
        serde_json::from_slice(&body).map_err(|_| anyhow!("Invalid prekey from the server"))?;
    p.check_shape()?;
    Ok(Some(p))
}

/// 3e-2: kötegelt előkulcs-kérés (`FetchPrekeys`) kollégák postaládáiból egy már belépett
/// kapcsolaton (a hívó nézi meg a `groups-v1` képességet). A válasz minden eleme a kért postaládák
/// egyike, legfeljebb egyszer; az előkulcs alakja ellenőrzött, az aláírását a hívó a címzett
/// identitásával ellenőrzi (`verify_prekey`). Hibás válasz: hiba (a hívó egyenként kér, vagy nem küld).
pub(crate) fn fetch_prekeys_on(conn: &mut Conn, ids: &[String]) -> Result<FetchPrekeysBody> {
    if ids.is_empty() || ids.len() > MAX_FETCH_PREKEYS {
        return Err(anyhow!("Invalid number of mailboxes for one prekey request"));
    }
    let (resp, len) = conn.call_raw(&Request::FetchPrekeys { mailbox_ids: ids.to_vec() }, &[])?;
    check_ok(resp)?;
    let body = read_body(&mut conn.tls, len, MAX_FETCH_PREKEYS_BODY)?;
    let out: FetchPrekeysBody =
        serde_json::from_slice(&body).map_err(|_| anyhow!("Invalid prekey list from the server"))?;
    let wanted: std::collections::HashSet<&str> = ids.iter().map(String::as_str).collect();
    let mut seen = std::collections::HashSet::new();
    for id in out.prekeys.iter().map(|p| p.mailbox_id.as_str()).chain(out.missing.iter().map(|m| m.mailbox_id.as_str())) {
        if !wanted.contains(id) || !seen.insert(id.to_string()) {
            return Err(anyhow!("Invalid prekey list from the server"));
        }
    }
    for p in &out.prekeys {
        p.prekey.check_shape()?;
    }
    Ok(out)
}

/// Ha a szerveren kevés a prekey, új köteget generál és feltölt. A mesterjelszó
/// kell (a prekey-ek aláírásához és a helyi tárhoz). Vissza: a feltöltött darabszám.
/// A helyi titkos felek csak a szerver egyértelmű elutasításakor törlődnek (a szerver a
/// köteget mindent-vagy-semmit alapon fogadja). Bizonytalan hibánál (megszakadt kapcsolat,
/// elveszett válasz) megtartjuk őket: a szerveren már ott lehetnek a publikus felek, és a
/// titok nélkül az arra küldött fájlok elvesznének; a nem használtak a lejáratkor
/// amúgy is törlődnek.
///
/// Mesterjelszóval; üres vagy rossz jelszóval hibát ad. PIN-nel feloldott identitással: [`replenish_prekeys_with`].
pub fn replenish_prekeys(device_dir: &Path, password: &[u8]) -> Result<usize> {
    replenish_prekeys_with(device_dir, Credential::Password(password))
}

/// Mint a [`replenish_prekeys`], de [`Credential`]-lel: mesterjelszó vagy feloldott identitás ([`UnlockedIdentity`]).
pub fn replenish_prekeys_with(
    device_dir: &Path,
    cred: Credential<'_>,
) -> Result<usize> {
    let _ = sweep_local_prekeys(device_dir);
    let mut inbox = Inbox::open(device_dir)?;
    let have = inbox.prekey_count()?;
    if have >= PREKEY_LOW_WATER {
        return Ok(0);
    }
    // Egy hazudó szerver (mindig 0-t jelent) ne tudjon végtelen helyi kulcsot generáltatni.
    if local_prekey_count(device_dir) >= PREKEY_BATCH * 3 {
        return Ok(0);
    }
    let want = PREKEY_BATCH - have;
    let batch = generate_prekeys_with(device_dir, cred, want)?;
    match inbox.put_prekeys(&batch) {
        Ok(_) => Ok(batch.len()),
        Err(e) => {
            if is_server_refusal(&e) {
                for p in &batch {
                    let _ = consume_prekey(device_dir, &p.id);
                }
            }
            Err(e)
        }
    }
}

/// Egyszeri hívás: token kiadása, ha a szerver profil megvan.
pub fn issue_upload_token(device_dir: &Path) -> Result<(ServerProfile, String)> {
    let mut inbox = Inbox::open(device_dir)?;
    let t = inbox.issue_upload_token()?;
    Ok((inbox.profile.clone(), t))
}

pub fn revoke_upload_token(device_dir: &Path, token_b64: &str) -> Result<()> {
    Inbox::open(device_dir)?.revoke_upload_token(token_b64)
}

// ───────────────────────── Feltöltés ─────────────────────────

/// Fájl feltöltése egy névjegy postaládájába. Megszakadó kapcsolatnál újracsatlakozik,
/// lekérdezi, mely darabok vannak fent, és onnan folytatja. Vissza a szerver
/// oldali fájlazonosító.
pub fn upload_file(
    mailbox: &MailboxRef,
    path: &Path,
    progress: &mut dyn FnMut(u64, u64),
    cancel: &AtomicBool,
) -> Result<String> {
    upload_file_as(mailbox, None, path, progress, cancel)
}

/// Tagsági feltöltéshez (cégkönyvtárból kapott postaláda): a saját postaláda belépése.
pub(crate) struct MemberAuth {
    profile: ServerProfile,
    mak: EdSigningKey,
}

impl MemberAuth {
    pub(crate) fn load(device_dir: &Path) -> Result<MemberAuth> {
        let profile = load_server_profile(device_dir)?
            .ok_or_else(|| anyhow!("This device is not connected to the company server."))?;
        let mak = mak_from_profile(&profile)?;
        Ok(MemberAuth { profile, mak })
    }
}

/// Kapcsolat a feltöltéshez. Tagsági postaládánál előbb a saját postaládánkkal lépünk be,
/// és csak ugyanarra a szerverre (cím és kulcs-pinek egyezése) küldünk így.
fn open_uploader(mailbox: &MailboxRef, member: Option<&MemberAuth>) -> Result<Conn> {
    if !mailbox.member {
        return Conn::open(&mailbox.addr, &mailbox.pins);
    }
    let m = member.ok_or_else(|| {
        anyhow!("Sending to a colleague needs this device's connection to the company server")
    })?;
    if m.profile.addr != mailbox.addr || m.profile.pins != mailbox.pins {
        return Err(anyhow!("This colleague is on a different server than this device"));
    }
    let mut conn = Conn::open(&m.profile.addr, &m.profile.pins)?;
    conn.authenticate(&m.profile.mailbox_id, &m.mak)?;
    Ok(conn)
}

fn upload_file_as(
    mailbox: &MailboxRef,
    member: Option<&MemberAuth>,
    path: &Path,
    progress: &mut dyn FnMut(u64, u64),
    cancel: &AtomicBool,
) -> Result<String> {
    mailbox.validate()?;
    let total = fs::metadata(path)
        .with_context(|| format!("Cannot read {}", path.display()))?
        .len();
    if total == 0 {
        return Err(anyhow!("The file is empty"));
    }
    let parts = (total + PART_SIZE - 1) / PART_SIZE;
    if parts > MAX_PARTS {
        return Err(anyhow!("The file is too large to send through a server"));
    }
    let mut file = File::open(path)?;

    let mut conn = open_uploader(mailbox, member)?;
    let r = conn.call(&Request::UploadBegin {
        mailbox_id: mailbox.mailbox_id.clone(),
        token_b64: mailbox.upload_token_b64.clone(),
        total_len: total,
    })?;
    let fid = r
        .fid
        .filter(|f| is_hex_id(f))
        .ok_or_else(|| anyhow!("Invalid answer from the server"))?;

    let mut done = vec![false; parts as usize];
    let mut errors = 0usize;
    let mut buf = Vec::new();
    'outer: loop {
        for idx in 0..parts {
            if done[idx as usize] {
                continue;
            }
            if cancel.load(Ordering::SeqCst) {
                return Err(anyhow!("Cancelled"));
            }
            let len = if idx + 1 < parts {
                PART_SIZE
            } else {
                total - PART_SIZE * (parts - 1)
            };
            buf.resize(len as usize, 0);
            file.seek(SeekFrom::Start(idx * PART_SIZE))?;
            file.read_exact(&mut buf)?;
            let res = conn.call_with_body(
                &Request::UploadPart {
                    mailbox_id: mailbox.mailbox_id.clone(),
                    token_b64: mailbox.upload_token_b64.clone(),
                    fid: fid.clone(),
                    index: idx,
                },
                &buf,
            );
            match res {
                Ok(_) => {
                    done[idx as usize] = true;
                    let sent: u64 = done
                        .iter()
                        .enumerate()
                        .filter(|(_, d)| **d)
                        .map(|(i, _)| {
                            if (i as u64) + 1 < parts {
                                PART_SIZE
                            } else {
                                total - PART_SIZE * (parts - 1)
                            }
                        })
                        .sum();
                    progress(sent, total);
                }
                // A szerver kifejezett elutasítása nem javul újrapróbálással.
                Err(e) if is_server_refusal(&e) => return Err(e),
                Err(e) => {
                    errors += 1;
                    if errors > MAX_ERRORS_RETRY {
                        return Err(anyhow!("The upload keeps failing: {e}"));
                    }
                    std::thread::sleep(Duration::from_millis(500 * errors as u64));
                    conn = open_uploader(mailbox, member)?;
                    let st = conn.call(&Request::UploadStatus {
                        mailbox_id: mailbox.mailbox_id.clone(),
                        token_b64: mailbox.upload_token_b64.clone(),
                        fid: fid.clone(),
                    })?;
                    for p in st.parts_present.unwrap_or_default() {
                        if p < parts {
                            done[p as usize] = true;
                        }
                    }
                    continue 'outer;
                }
            }
        }
        break;
    }
    conn.call(&Request::UploadCommit {
        mailbox_id: mailbox.mailbox_id.clone(),
        token_b64: mailbox.upload_token_b64.clone(),
        fid: fid.clone(),
    })?;
    Ok(fid)
}

// ───────────────────────── Meghívó postaládával, kiadott tokenek ─────────────────────────

/// Egy kiadott feltöltő-token helyi leírása (a szerver csak a hash-t ismeri).
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct IssuedToken {
    pub token_hash_b64: String,
    pub label: String,
    pub created_unix: u64,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct IssuedFile {
    tokens: Vec<IssuedToken>,
}

fn issued_path(device_dir: &Path) -> PathBuf {
    device_dir.join("issued_tokens.json")
}

pub fn load_issued_tokens(device_dir: &Path) -> Vec<IssuedToken> {
    fs::read(issued_path(device_dir))
        .ok()
        .filter(|d| d.len() < 1024 * 1024)
        .and_then(|d| serde_json::from_slice::<IssuedFile>(&d).ok())
        .map(|f| f.tokens)
        .unwrap_or_default()
}

fn save_issued_tokens(device_dir: &Path, tokens: Vec<IssuedToken>) -> Result<()> {
    write_file_atomic(
        &issued_path(device_dir),
        &serde_json::to_vec_pretty(&IssuedFile { tokens })?,
    )
}

/// Meghívót készít a saját postaládával. Minden meghívóhoz KÜLÖN feltöltő-token
/// tartozik, így egy kiszivárgott meghívó (vagy egy visszaélő partner) egyetlen
/// tokent visszavonva kizárható, a többi névjegyet nem érinti.
///
/// Mesterjelszóval; üres vagy rossz jelszóval hibát ad. PIN-nel feloldott identitással: [`create_invite_with_server_with`].
pub fn create_invite_with_server(
    device_dir: &Path,
    password: &[u8],
    display_name: &str,
    out_path: &Path,
    token_label: &str,
) -> Result<()> {
    create_invite_with_server_with(device_dir, Credential::Password(password), display_name, out_path, token_label)
}

/// Mint a [`create_invite_with_server`], de [`Credential`]-lel: mesterjelszó vagy feloldott identitás ([`UnlockedIdentity`]).
pub fn create_invite_with_server_with(
    device_dir: &Path,
    cred: Credential<'_>,
    display_name: &str,
    out_path: &Path,
    token_label: &str,
) -> Result<()> {
    let mut inbox = Inbox::open(device_dir)?;
    let token = inbox.issue_upload_token()?;
    let mr = MailboxRef {
        addr: inbox.profile.addr.clone(),
        pins: inbox.profile.pins.clone(),
        mailbox_id: inbox.profile.mailbox_id.clone(),
        upload_token_b64: token.clone(),
        member: false,
    };
    let hash_b64 = B64.encode(token_hash(&decode_token_b64url(&token)?));
    match export_invite_with_mailbox_with(device_dir, cred, display_name, out_path, Some(mr)) {
        Ok(()) => {
            let mut all = load_issued_tokens(device_dir);
            all.push(IssuedToken {
                token_hash_b64: hash_b64,
                label: clean_label(token_label),
                created_unix: now_secs(),
            });
            all.truncate(256);
            // A nyilvántartás csak kényelmi funkció; hibája nem akadályozhatja a meghívót.
            let _ = save_issued_tokens(device_dir, all);
            Ok(())
        }
        Err(e) => {
            let _ = inbox.revoke_token_hash(&hash_b64);
            Err(e)
        }
    }
}

/// Kiadott token visszavonása a szerveren (a partner többé nem tölthet fel).
pub fn revoke_issued_token(device_dir: &Path, token_hash_b64: &str) -> Result<()> {
    Inbox::open(device_dir)?.revoke_token_hash(token_hash_b64)?;
    let all: Vec<_> = load_issued_tokens(device_dir)
        .into_iter()
        .filter(|t| t.token_hash_b64 != token_hash_b64)
        .collect();
    let _ = save_issued_tokens(device_dir, all);
    Ok(())
}

// ───────────────────────── Küldés szerveren át ─────────────────────────

#[derive(Debug)]
pub struct Delivery {
    pub contact_label: String,
    /// A kézbesített fájl egyszer használatos prekey-re készült-e (előre titkos).
    pub forward_secret: bool,
    /// `Ok` esetén a szerver oldali fájlazonosító; hibánál az ok.
    pub result: std::result::Result<String, String>,
}

#[derive(Debug)]
pub struct SendReport {
    pub deliveries: Vec<Delivery>,
    /// Olyan címzettek, akiknek nincs postaládájuk (kézzel küldendő a fájl).
    pub without_mailbox: Vec<String>,
    /// A helyben megőrzött titkosított fájl (ha valaki nem érhető el a szerveren át).
    pub local_copy: Option<PathBuf>,
    pub original_deleted: bool,
    /// Előre titkosság miatt kihagyott címzettek (nincs prekey, vagy nincs postaláda).
    pub skipped_no_prekey: Vec<String>,
    /// Vállalati mód: a cégkönyvtár által visszavont (letiltott, eltávolított, visszavont eszközű)
    /// címzettek, „név (ok)” alakban. Nem kaptak bejegyzést a fájlban, és nem kaptak feltöltést.
    pub skipped_withdrawn: Vec<String>,
    /// 3e-2 csoportos küldés: a kihagyott tagok „név (ok)” alakban (a feloldáskor rögzítve).
    pub skipped_members: Vec<String>,
    /// 3e-2 csoportos küldés: a csoport, a csoportlista és a könyvtár változata.
    pub group: Option<(GroupRefV8, u64)>,
}

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Mint [`send_via_server_opts`], előre titkosság nélkül (v6). A korábbi API megőrzése.
#[allow(clippy::too_many_arguments)]
///
/// Mesterjelszóval; üres vagy rossz jelszóval hibát ad. PIN-nel feloldott identitással: [`send_via_server_with`].
pub fn send_via_server(
    input: &Path,
    device_dir: &Path,
    password: &[u8],
    recipients: &[Contact],
    include_self: bool,
    sender_name: &str,
    delete_original: bool,
    progress: &mut dyn FnMut(&str, u64, u64),
    cancel: &AtomicBool,
) -> Result<SendReport> {
    send_via_server_with(input, device_dir, Credential::Password(password), recipients, include_self, sender_name, delete_original, progress, cancel)
}

/// Mint a [`send_via_server`], de [`Credential`]-lel: mesterjelszó vagy feloldott identitás ([`UnlockedIdentity`]).
#[allow(clippy::too_many_arguments)]
pub fn send_via_server_with(
    input: &Path,
    device_dir: &Path,
    cred: Credential<'_>,
    recipients: &[Contact],
    include_self: bool,
    sender_name: &str,
    delete_original: bool,
    progress: &mut dyn FnMut(&str, u64, u64),
    cancel: &AtomicBool,
) -> Result<SendReport> {
    send_via_server_opts_with(
        input,
        device_dir,
        cred,
        recipients,
        include_self,
        sender_name,
        delete_original,
        ForwardSecrecy::Off,
        progress,
        cancel,
    )
}

/// Egy fájl titkosítása a kijelölt névjegyeknek, és feltöltése mindegyik
/// postaládájába. Az eredeti csak akkor törlődik (ha kérték), ha a titkosított
/// fájl ellenőrzött és MINDEN címzetthez sikerült a kézbesítés.
///
/// `fs` szerint a címzettektől egyszer használatos prekey-t kér ki (v7). Előre
/// titkos módban a feladó saját példánya nem készül (a `include_self` nem hat),
/// mert a tartós kulcsra szóló slot az előre titkosságot lerontaná.
#[allow(clippy::too_many_arguments)]
///
/// Mesterjelszóval; üres vagy rossz jelszóval hibát ad. PIN-nel feloldott identitással: [`send_via_server_opts_with`].
pub fn send_via_server_opts(
    input: &Path,
    device_dir: &Path,
    password: &[u8],
    recipients: &[Contact],
    include_self: bool,
    sender_name: &str,
    delete_original: bool,
    fs: ForwardSecrecy,
    progress: &mut dyn FnMut(&str, u64, u64),
    cancel: &AtomicBool,
) -> Result<SendReport> {
    send_via_server_opts_with(input, device_dir, Credential::Password(password), recipients, include_self, sender_name, delete_original, fs, progress, cancel)
}

/// Mint a [`send_via_server_opts`], de [`Credential`]-lel: mesterjelszó vagy feloldott identitás ([`UnlockedIdentity`]).
#[allow(clippy::too_many_arguments)]
pub fn send_via_server_opts_with(
    input: &Path,
    device_dir: &Path,
    cred: Credential<'_>,
    recipients: &[Contact],
    include_self: bool,
    sender_name: &str,
    delete_original: bool,
    fs: ForwardSecrecy,
    progress: &mut dyn FnMut(&str, u64, u64),
    cancel: &AtomicBool,
) -> Result<SendReport> {
    let opts = SendOpts { include_self, sender_name, delete_original, fs, group: None };
    send_core(input, device_dir, cred, recipients, &opts, progress, cancel)
}

/// 3e-2: egy feloldott csoport ([`resolve_group`]) címzettjeinek küld. A címzettkör a feloldáskor
/// rögzült (6.4): a közben érkező új lista vagy könyvtár nem változtat rajta. Ha 256-nál több
/// címzett lenne, semmi nem titkosítódik és nem töltődik fel (a hiba a tényleges számokkal).
/// 64 címzett fölött a fájl v8, a csoport neve és a `g`/`d` változat a lezárt metaadatba kerül.
#[allow(clippy::too_many_arguments)]
pub fn send_to_group_with(
    input: &Path,
    device_dir: &Path,
    cred: Credential<'_>,
    group: &GroupResolution,
    include_self: bool,
    sender_name: &str,
    delete_original: bool,
    fs: ForwardSecrecy,
    progress: &mut dyn FnMut(&str, u64, u64),
    cancel: &AtomicBool,
) -> Result<SendReport> {
    if let Some(why) = group.too_many(include_self) {
        return Err(anyhow!(why));
    }
    if group.recipients.is_empty() {
        return Err(anyhow!(
            "Nothing was sent: no member of the {} group has an approved device{}.",
            group.group.name,
            if group.skipped.is_empty() { String::new() } else { format!(" (skipped: {})", group.skipped.join(", ")) }
        ));
    }
    let opts = SendOpts { include_self, sender_name, delete_original, fs, group: Some(group) };
    send_core(input, device_dir, cred, &group.recipients, &opts, progress, cancel)
}

/// A küldés beállításai (a közös maghoz).
struct SendOpts<'a> {
    include_self: bool,
    sender_name: &'a str,
    delete_original: bool,
    fs: ForwardSecrecy,
    /// 3e-2: csoportos küldésnél a feloldott csoport.
    group: Option<&'a GroupResolution>,
}

/// 3e-2: a kollégák előkulcsai egy kapcsolaton (`FetchPrekeys`). `None`: a szerver nem ismeri
/// (`groups-v1` nélkül) vagy nem érhető el: a hívó egyenként kér, mint eddig.
fn prefetch_member_prekeys(
    member: &MemberAuth,
    ids: &[String],
) -> Option<HashMap<String, std::result::Result<Option<PrekeyPublic>, String>>> {
    let mut conn = Conn::open(&member.profile.addr, &member.profile.pins).ok()?;
    if !conn.server_caps().ok()?.iter().any(|c| c == CAP_GROUPS) {
        return None;
    }
    conn.authenticate(&member.profile.mailbox_id, &member.mak).ok()?;
    let mut out = HashMap::new();
    for chunk in ids.chunks(MAX_FETCH_PREKEYS) {
        match fetch_prekeys_on(&mut conn, chunk) {
            Ok(body) => {
                for p in body.prekeys {
                    out.insert(p.mailbox_id, Ok(Some(p.prekey)));
                }
                for m in body.missing {
                    let r = match m.reason.as_str() {
                        "none" => Ok(None),
                        "quota" => Err("Too many one-time keys were requested for this colleague today".to_string()),
                        _ => Err("This colleague's mailbox is not active on the server (disabled or removed)".to_string()),
                    };
                    out.insert(m.mailbox_id, r);
                }
            }
            Err(e) => {
                let msg = format!("{e:#}");
                for id in chunk {
                    out.insert(id.clone(), Err(msg.clone()));
                }
            }
        }
    }
    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn send_core(
    input: &Path,
    device_dir: &Path,
    cred: Credential<'_>,
    recipients: &[Contact],
    opts: &SendOpts<'_>,
    progress: &mut dyn FnMut(&str, u64, u64),
    cancel: &AtomicBool,
) -> Result<SendReport> {
    let SendOpts { include_self, sender_name, delete_original, fs, group } = *opts;
    if recipients.is_empty() {
        return Err(anyhow!("Select at least one recipient"));
    }
    // 3c: a cég házirendje (becsületes kliens): régi kliens nem küld; az FS csak szigorodhat.
    let policy = effective_policy(device_dir);
    if let Some(why) = policy.send_blocked() {
        return Err(anyhow!(why));
    }
    let fs = policy.clamp_fs(fs);
    // 3e-2 (4e/4): a házirend fájlmérete a titkosítás ELŐTT (a szerver ettől függetlenül ellenőriz).
    if let Some(s) = &policy.settings {
        let limit = s.max_file_mb.saturating_mul(1024 * 1024);
        let len = fs::metadata(input).with_context(|| format!("Cannot read {}", input.display()))?.len();
        let est = encrypted_size_estimate(len, recipients.len() + usize::from(include_self));
        if est > limit {
            return Err(anyhow!(
                "The encrypted file would be about {} MB, more than your company's limit of {} MB per file. \
                 Nothing was encrypted or sent.",
                est.div_ceil(1024 * 1024),
                s.max_file_mb
            ));
        }
    }
    // A cégkönyvtár által visszavont címzett (letiltott dolgozó, visszavont eszköz) nem kap
    // bejegyzést: akkor sem, ha egy korábbi (elavult) névjegylistából került a címzettek közé.
    let withdrawn = org_withdrawn_fingerprints(device_dir);
    let mut skipped_withdrawn: Vec<String> = Vec::new();
    let kept: Vec<Contact> = recipients
        .iter()
        .filter(|c| match withdrawn.get(&c.fingerprint) {
            Some(reason) => {
                skipped_withdrawn.push(format!("{} ({reason})", c.label));
                false
            }
            None => true,
        })
        .cloned()
        .collect();
    if kept.is_empty() {
        return Err(anyhow!(
            "Nothing was sent: no selected recipient may receive files any more. Removed from the company \
             directory: {}",
            skipped_withdrawn.join(", ")
        ));
    }
    let recipients: &[Contact] = &kept;
    let stage = device_dir.join("outbox").join(random_hex_id());
    fs::create_dir_all(&stage)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&stage, fs::Permissions::from_mode(0o700));
    }
    let _guard = DirGuard(stage.clone());

    // 1. Szétválogatás: ki kap v7 (prekey-es), ki v6 (tartós kulcsos) fájlt.
    let mut deliveries: Vec<Delivery> = Vec::new();
    let mut without_mailbox: Vec<String> = Vec::new();
    let mut skipped_no_prekey: Vec<String> = Vec::new();
    let mut fs_group: Vec<(&Contact, PrekeyTarget)> = Vec::new();
    let mut static_group: Vec<&Contact> = Vec::new();
    let now = now_secs();
    // Kollégák (cégkönyvtárból, tagsági postaláda): a saját belépésünkkel küldünk nekik.
    let member_auth = recipients
        .iter()
        .any(|c| c.mailbox.as_ref().map(|m| m.member).unwrap_or(false))
        .then(|| MemberAuth::load(device_dir).ok())
        .flatten();
    // 3e-2: a kollégák előkulcsai egy kapcsolaton (ha a szerver tudja), nem kollégánként egy-egy.
    let mut prefetched = match (&member_auth, fs) {
        (Some(m), ForwardSecrecy::Required | ForwardSecrecy::Preferred) => {
            let ids: Vec<String> = recipients
                .iter()
                .filter_map(|c| c.mailbox.as_ref().filter(|mr| mr.member).map(|mr| mr.mailbox_id.clone()))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            if ids.is_empty() { None } else { prefetch_member_prekeys(m, &ids) }
        }
        _ => None,
    };
    for c in recipients {
        if fs == ForwardSecrecy::Off {
            static_group.push(c);
            continue;
        }
        let Some(mr) = &c.mailbox else {
            // Prekey nélkül nincs előre titkos küldés.
            if fs == ForwardSecrecy::Preferred {
                static_group.push(c);
            } else {
                without_mailbox.push(c.label.clone());
                skipped_no_prekey.push(c.label.clone());
            }
            continue;
        };
        if cancel.load(Ordering::SeqCst) {
            deliveries.push(Delivery {
                contact_label: c.label.clone(),
                forward_secret: false,
                result: Err("Cancelled".into()),
            });
            continue;
        }
        let fetched = match prefetched.as_mut().filter(|_| mr.member).and_then(|m| m.remove(&mr.mailbox_id)) {
            Some(r) => r.map_err(|e| anyhow!(e)),
            None => fetch_prekey_as(mr, member_auth.as_ref()),
        };
        let got = fetched.and_then(|o| match o {
            Some(p) => {
                // A szerver nem hamisíthat: az aláírás a névjegy identitásával ellenőrzött.
                verify_prekey(&c.bundle, &p, now)?;
                Ok(Some(p))
            }
            None => Ok(None),
        });
        match got {
            Ok(Some(p)) => fs_group.push((
                c,
                PrekeyTarget {
                    bundle: c.bundle.clone(),
                    prekey: p,
                },
            )),
            Ok(None) if fs == ForwardSecrecy::Preferred => static_group.push(c),
            Err(_) if fs == ForwardSecrecy::Preferred => static_group.push(c),
            Ok(None) => {
                skipped_no_prekey.push(c.label.clone());
                deliveries.push(Delivery {
                    contact_label: c.label.clone(),
                    forward_secret: false,
                    result: Err(
                        "No forward-secret key available (they must open the app and connect to refresh their keys)"
                            .into(),
                    ),
                });
            }
            Err(e) => deliveries.push(Delivery {
                contact_label: c.label.clone(),
                forward_secret: false,
                result: Err(format!("{e:#}")),
            }),
        }
    }

    // 2. Titkosítás és feltöltés csoportonként.
    let mut staged_files: Vec<(PathBuf, bool)> = Vec::new(); // (fájl, előre titkos-e)
    let mut upload_to = |group_label: &str,
                         c: &Contact,
                         staged: &Path,
                         forward_secret: bool,
                         deliveries: &mut Vec<Delivery>,
                         without_mailbox: &mut Vec<String>| {
        let _ = group_label;
        let Some(mr) = &c.mailbox else {
            without_mailbox.push(c.label.clone());
            return;
        };
        if cancel.load(Ordering::SeqCst) {
            deliveries.push(Delivery {
                contact_label: c.label.clone(),
                forward_secret,
                result: Err("Cancelled".into()),
            });
            return;
        }
        let label = c.label.clone();
        let r = upload_file_as(mr, member_auth.as_ref(), staged, &mut |a, b| progress(&label, a, b), cancel)
            .map_err(|e| format!("{e:#}"));
        deliveries.push(Delivery {
            contact_label: c.label.clone(),
            forward_secret,
            result: r,
        });
    };

    // 3e-2: csoportos küldésnél a v8 fájl (64 címzett fölött) a csoport nevét és a változatokat is viszi.
    let v8_with_group = |contacts: &[Contact], include_self: bool, prekeys: &[PrekeyTarget], out: &Path| {
        let g = group.expect("only for group sends");
        let r = V8Recipients {
            contacts,
            include_self,
            prekeys,
            group: Some(g.group.clone()),
            directory_version: g.directory_version,
        };
        encrypt_v8_with(input, device_dir, cred, &r, sender_name, false, true, Some(out))
    };
    if !fs_group.is_empty() {
        let targets: Vec<PrekeyTarget> = fs_group.iter().map(|(_, t)| t.clone()).collect();
        let staged = if group.is_some() && targets.len() > MAX_RECIPIENTS {
            v8_with_group(&[], false, &targets, &stage)?
        } else {
            encrypt_forward_secret_with(input, device_dir, cred, &targets, sender_name, true, Some(&stage))?
        };
        for (c, _) in &fs_group {
            upload_to("fs", c, &staged, true, &mut deliveries, &mut without_mailbox);
        }
        staged_files.push((staged, true));
    }
    if !static_group.is_empty() {
        let owned: Vec<Contact> = static_group.iter().map(|c| (*c).clone()).collect();
        let static_stage = stage.join("static");
        fs::create_dir_all(&static_stage)?;
        let with_self = include_self && fs == ForwardSecrecy::Off;
        let staged = if group.is_some() && crate::sharing::needs_v8(device_dir, &owned, with_self) {
            v8_with_group(&owned, with_self, &[], &static_stage)?
        } else {
            encrypt_for_contacts_to_with(
                input,
                device_dir,
                cred,
                &owned,
                with_self,
                sender_name,
                false,
                true,
                Some(&static_stage),
            )?
        };
        for c in &static_group {
            upload_to("static", c, &staged, false, &mut deliveries, &mut without_mailbox);
        }
        staged_files.push((staged, false));
    }

    let skipped_members: Vec<String> = group.map(|g| g.skipped.clone()).unwrap_or_default();
    let all_ok = without_mailbox.is_empty()
        && skipped_no_prekey.is_empty()
        && !deliveries.is_empty()
        && deliveries.iter().all(|d| d.result.is_ok());

    // 3. Ha valaki kimaradt, a titkosított fájlt megőrizzük a bemenet mellett
    // (a tartós kulcsos példányt előnyben, mert az nem függ prekey-től).
    let mut local_copy = None;
    if !all_ok {
        let keep = staged_files
            .iter()
            .find(|(_, f)| !*f)
            .or_else(|| staged_files.first());
        if let Some((staged, _)) = keep {
            let stem = input
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file");
            let mut dest = input.with_file_name(format!("{stem}.2brecip"));
            let mut i = 1;
            while dest.exists() {
                dest = input.with_file_name(format!("{stem}_{i}.2brecip"));
                i += 1;
            }
            fs::copy(staged, &dest)?;
            local_copy = Some(dest);
        }
    }
    let mut original_deleted = false;
    // Ha valaki a cégkönyvtár miatt kimaradt, az eredeti megmarad (a küldő dönt róla).
    if all_ok && delete_original && skipped_withdrawn.is_empty() && skipped_members.is_empty() {
        secure_delete_file(input)
            .with_context(|| "Delivery succeeded, but securely deleting the original file failed")?;
        original_deleted = true;
    }
    Ok(SendReport {
        deliveries,
        without_mailbox,
        local_copy,
        original_deleted,
        skipped_no_prekey,
        skipped_withdrawn,
        skipped_members,
        group: group.map(|g| (g.group.clone(), g.directory_version)),
    })
}

// ───────────────────────── Vállalati mód: cégkönyvtár ─────────────────────────
//
// Helyi állapot (az eszköz mappájában):
// * `org.json` + `org.seal`: a bizalmi horgony (szervezet, rögzített gyökerek, honnan jött a
//   rögzítés), az utoljára elfogadott pillanatkép változata és kora, a saját tanúsítvány.
//   OS-védett pecsét zárja (mint a névjegylistát); sérült vagy hiányzó pecsét: hiba.
// * `org_snapshot.json`: az utoljára elfogadott aláírt pillanatkép (gyorsítótár; minden
//   olvasáskor újra ellenőrizzük a horgonnyal, így nem kell külön pecsét).

const ORG_FILE: &str = "org.json";
const ORG_SEAL_FILE: &str = "org.seal";
const ORG_SNAPSHOT_FILE: &str = "org_snapshot.json";
const ORG_SEAL_DOMAIN: &[u8] = b"2BSecret org anchor seal v1\0";
/// 3c: `version 2` (új mezők: `policy_version`, `policy`, `policy_fault`). Az 1-es állapotot
/// betöltéskor átvesszük, a következő mentés már 2-esként írja (egyirányú: a 0.8.5 a 2-est
/// nem olvassa).
/// 3e-2: `version 3` (új mezők: `groups_version`, `groups`, `groups_fault`); az 1-es és a 2-es
/// állapot betöltéskor átjön, a következő mentés 3-asként írja (egyirányú).
const ORG_STATE_VERSION: u32 = 3;
/// Az `org.json` legnagyobb mérete (3e-2: a csoportlista miatt nagyobb; a teljes lista ≤ 1 MiB).
const MAX_ORG_STATE_BYTES: usize = 2 * 1024 * 1024;
/// A gyökér ujjlenyomata a vállalati csatlakozási kódból jön (ajánlott).
pub const PIN_FROM_CODE: &str = "code";
/// 1. fázisú eszköz: az ujjlenyomatot a szerver adta (TOFU); az adminnal egyeztetni kell.
pub const PIN_FROM_SERVER: &str = "server";

/// A kliens vállalati állapota (`org.json`).
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct OrgState {
    pub version: u32,
    pub anchor: crate::org::TrustAnchor,
    /// Az eredetileg rögzített gyökér-ujjlenyomat (a kódból vagy a szervertől).
    pub enrolled_fp: String,
    /// [`PIN_FROM_CODE`] vagy [`PIN_FROM_SERVER`].
    pub pin_source: String,
    /// Az utoljára elfogadott pillanatkép változata (0: még nincs).
    pub snapshot_version: u64,
    pub issued_unix: u64,
    pub max_age_secs: u64,
    pub synced_unix: u64,
    /// Érvényes tanúsítványok (eszközök) száma a pillanatképben.
    pub entries: usize,
    /// A beküldött saját identitás ujjlenyomata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitted_fp: Option<String>,
    /// A saját eszköz tanúsítványa (ha az admin jóváhagyta).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_cert: Option<crate::org::OrgCert>,
    /// 3c: az utoljára elfogadott házirend változata (0: még nincs).
    #[serde(default)]
    pub policy_version: u64,
    /// 3c: az utoljára elfogadott (a horgonnyal ellenőrzött) házirend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<StoredPolicy>,
    /// 3c: a szerver érvénytelen házirendet küldött (vagy visszagörgetést próbált). Amíg érvényes,
    /// újabb nem jön, ez megmarad: a meglévő házirend él, ha nincs, a szigorú alapérték.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_fault: Option<String>,
    /// 3e-2: az utoljára elfogadott csoportlista változata (0: még nincs).
    #[serde(default)]
    pub groups_version: u64,
    /// 3e-2: az utoljára elfogadott (a horgonnyal ellenőrzött) csoportlista.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<StoredGroups>,
    /// 3e-2: a szerver érvénytelen csoportlistát küldött; az utolsó érvényes marad (ha nincs,
    /// csoportnak nem lehet küldeni).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups_fault: Option<String>,
}

/// 3e-2: az elfogadott csoportlista a helyi állapotban (a pecsét alatt).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StoredGroups {
    pub issued_unix: u64,
    /// Az aláírt bájtok SHA-256-ja: ugyanaz a változat más tartalommal = hiba.
    pub digest: String,
    pub groups: Vec<crate::org::groups::OrgGroup>,
}

/// Az elfogadott házirend a helyi állapotban (a pecsét alatt).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StoredPolicy {
    pub issued_unix: u64,
    pub settings: crate::org::policy::PolicySettings,
}

/// Az eszközön érvényes házirend (3c). Becsületes klienseket köt, nem DLP.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EffectivePolicy {
    /// `None`: nincs házirend (személyes mód, vagy a cég még nem adott ki): a beépített viselkedés.
    pub settings: Option<crate::org::policy::PolicySettings>,
    /// Az elfogadott házirend változata (0: nincs, vagy szigorú alapérték).
    pub version: u64,
    pub issued_unix: u64,
    /// A házirend régebbi, mint a saját `max_directory_age_days` értéke (figyelmeztetés).
    pub stale: bool,
    /// Hiba (érvénytelen házirend, sérült helyi állapot): a szöveg a felületnek szól.
    pub fault: Option<String>,
    /// A szigorú alapérték van érvényben (hiba, és nincs korábbi érvényes házirend).
    pub strict: bool,
}

impl EffectivePolicy {
    fn strict_with(fault: String) -> Self {
        EffectivePolicy {
            settings: Some(crate::org::policy::PolicySettings::strict()),
            fault: Some(fault),
            strict: true,
            ..Default::default()
        }
    }

    /// Ismeretlen feladó fájlja nem nyílhat meg. Vállalati módban házirend nélkül is (2. fázis).
    pub fn refuses_unknown_sender(&self, enterprise: bool) -> bool {
        enterprise
            && self
                .settings
                .as_ref()
                .map(|s| s.unknown_sender == crate::org::policy::UnknownSender::Refuse)
                .unwrap_or(true)
    }

    /// A választott forward secrecy szigorítása a házirendhez (lazítani soha nem lazít).
    pub fn clamp_fs(&self, fs: ForwardSecrecy) -> ForwardSecrecy {
        use crate::org::policy::FsPolicy;
        match self.settings.as_ref().map(|s| s.fs_policy) {
            Some(FsPolicy::Required) => ForwardSecrecy::Required,
            Some(FsPolicy::Preferred) if fs == ForwardSecrecy::Off => ForwardSecrecy::Preferred,
            _ => fs,
        }
    }

    /// Megengedett-e a PIN-es feloldás (`unlock_min`).
    pub fn pin_allowed(&self) -> bool {
        self.settings
            .as_ref()
            .map(|s| s.unlock_min != crate::org::policy::UnlockMin::MasterPassword)
            .unwrap_or(true)
    }

    /// A feloldott identitás tétlenségi ideje (`autolock_minutes`), ha a házirend megadja.
    pub fn autolock_secs(&self) -> Option<u64> {
        self.settings.as_ref().map(|s| s.autolock_minutes as u64 * 60)
    }

    /// Az „eredeti biztonságos törlése” jelölő alapértéke, ha a házirend megadja.
    pub fn secure_delete_default(&self) -> Option<bool> {
        self.settings.as_ref().map(|s| s.secure_delete_original)
    }

    /// Ha ez a kliens régebbi a házirend `min_client_version` értékénél: miért nem küldhet.
    pub fn send_blocked(&self) -> Option<String> {
        let min = &self.settings.as_ref()?.min_client_version;
        crate::org::policy::client_older_than(env!("CARGO_PKG_VERSION"), min).then(|| {
            format!(
                "Your company requires app version {min} or newer for sending (this is {}). Update the \
                 app; until then you can still receive files.",
                env!("CARGO_PKG_VERSION")
            )
        })
    }
}

impl OrgState {
    /// A megjelenítendő szervezeti ujjlenyomat.
    pub fn org_fp(&self) -> &str {
        self.anchor.org_id.as_deref().unwrap_or(&self.enrolled_fp)
    }
    /// Elavult-e a helyi könyvtár (régebbi, mint a megengedett kor), vagy még nincs. A kor a
    /// házirend `max_directory_age_days` értéke, ha van; különben a pillanatkép `max_age_secs`-e.
    pub fn stale(&self, now: u64) -> bool {
        self.snapshot_version == 0 || now.saturating_sub(self.issued_unix) > self.directory_max_age_secs()
    }

    /// A könyvtár megengedett kora (3c: a házirendből; szigorú alapértéknél annak 7 napja).
    pub fn directory_max_age_secs(&self) -> u64 {
        self.effective_policy(0)
            .settings
            .map(|s| s.max_directory_age_secs())
            .unwrap_or(self.max_age_secs)
    }

    /// Az érvényes házirend: az elfogadott; ha nincs, és hiba volt, a szigorú alapérték; ha
    /// egyik sem, nincs (beépített viselkedés). `now = 0`: az elavulást nem számolja.
    pub fn effective_policy(&self, now: u64) -> EffectivePolicy {
        match (&self.policy, &self.policy_fault) {
            (Some(p), fault) => EffectivePolicy {
                stale: now != 0 && now.saturating_sub(p.issued_unix) > p.settings.max_directory_age_secs(),
                settings: Some(p.settings.clone()),
                version: self.policy_version,
                issued_unix: p.issued_unix,
                fault: fault.clone(),
                strict: false,
            },
            (None, Some(f)) => EffectivePolicy::strict_with(f.clone()),
            (None, None) => EffectivePolicy::default(),
        }
    }
}

/// Az eszközön érvényes házirend (3c). Személyes módban nincs. Vállalati módban sérült helyi
/// állapot mellett a szigorú alapérték (fail closed, de senkit nem zár ki).
pub fn effective_policy(device_dir: &Path) -> EffectivePolicy {
    if !is_enterprise(device_dir) {
        return EffectivePolicy::default();
    }
    match load_org_state(device_dir) {
        Ok(Some(s)) => s.effective_policy(now_secs()),
        Ok(None) => EffectivePolicy::default(),
        Err(e) => EffectivePolicy::strict_with(format!("{e:#}")),
    }
}

fn org_file(device_dir: &Path) -> PathBuf {
    device_dir.join(ORG_FILE)
}

fn save_org_state(device_dir: &Path, s: &OrgState) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(s)?;
    write_file_atomic(&org_file(device_dir), &bytes)?;
    crate::sharing::write_seal(&device_dir.join(ORG_SEAL_FILE), ORG_SEAL_DOMAIN, &bytes)
}

/// A helyi vállalati állapot. Nincs `org.json`: `None`. Sérült fájl vagy pecsét: hiba (fail
/// closed); ilyenkor a „Céges könyvtár elfelejtése” állítja vissza.
pub fn load_org_state(device_dir: &Path) -> Result<Option<OrgState>> {
    let path = org_file(device_dir);
    let data = match fs::read(&path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(anyhow!("Cannot read {ORG_FILE}: {e}")),
    };
    if data.len() > MAX_ORG_STATE_BYTES {
        return Err(anyhow!("{ORG_FILE} is too large"));
    }
    match crate::sharing::check_seal(&device_dir.join(ORG_SEAL_FILE), ORG_SEAL_DOMAIN, &data) {
        ContactsSeal::Valid => {}
        ContactsSeal::Unverifiable => {
            return Err(anyhow!("The company directory state cannot be verified (the OS keystore is unavailable)."))
        }
        _ => {
            return Err(anyhow!(
                "The company directory state ({ORG_FILE}) was modified outside the app or its seal is \
                 missing. Forget the company directory and sync again."
            ))
        }
    }
    let mut s: OrgState = serde_json::from_slice(&data).map_err(|_| anyhow!("{ORG_FILE} is damaged"))?;
    // 1 → 2: a 2. fázisú állapot házirend nélkül; 2 → 3: csoportlista nélkül. A következő mentés
    // már 3-asként írja.
    let no_groups = s.groups_version == 0 && s.groups.is_none() && s.groups_fault.is_none();
    if s.version == 1 && s.policy_version == 0 && s.policy.is_none() && s.policy_fault.is_none() && no_groups {
        s.version = 2;
    }
    if s.version == 2 && no_groups {
        s.version = ORG_STATE_VERSION;
    }
    if s.version != ORG_STATE_VERSION
        || (s.policy_version == 0) != s.policy.is_none()
        || (s.groups_version == 0) != s.groups.is_none()
        || s.groups.as_ref().map(|g| crate::org::groups::validate_groups(&g.groups).is_err()).unwrap_or(false)
        || s.policy.as_ref().map(|p| p.settings.validate().is_err()).unwrap_or(false)
        || s.anchor.roots.is_empty()
        || !s.anchor.roots.iter().all(|r| crate::org::is_fingerprint(r))
        || !crate::org::is_fingerprint(&s.enrolled_fp)
        || !(s.pin_source == PIN_FROM_CODE || s.pin_source == PIN_FROM_SERVER)
    {
        return Err(anyhow!("{ORG_FILE} is damaged"));
    }
    Ok(Some(s))
}

/// Vállalati módban van-e az eszköz (van szervezeti horgony). Ilyenkor az ismeretlen feladótól
/// jött fájlt a kliens nem nyitja meg (roadmap: unknown-sender policy = Refuse).
pub fn is_enterprise(device_dir: &Path) -> bool {
    org_file(device_dir).exists()
}

/// A céges könyvtár elfelejtése: a horgony, a gyorsítótár és a névjegyek céges jelölése
/// törlődik (a névjegyek maradnak). Másik céghez csatlakozás vagy sérült állapot után.
pub fn forget_org(device_dir: &Path) -> Result<()> {
    if let Ok(Some(s)) = load_org_state(device_dir) {
        apply_org_directory(device_dir, s.org_fp(), &[])?;
    }
    for f in [ORG_FILE, ORG_SEAL_FILE, ORG_SNAPSHOT_FILE] {
        match fs::remove_file(device_dir.join(f)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(anyhow!("Cannot remove {f}: {e}")),
        }
    }
    Ok(())
}

fn no_org_error() -> anyhow::Error {
    anyhow!("This server was not joined with a company code, so it has no organisation directory.")
}

/// A helyi állapot, vagy egy új a csatlakozási kódból rögzített ujjlenyomattal.
fn ensure_org_state(device_dir: &Path, profile: &ServerProfile) -> Result<OrgState> {
    if let Some(s) = load_org_state(device_dir)? {
        if let Some(fp) = &profile.org_fp {
            if *fp != s.enrolled_fp {
                return Err(anyhow!(
                    "This device was joined to a different organisation key than before. Forget the \
                     company directory first if this is intended."
                ));
            }
        }
        return Ok(s);
    }
    let fp = profile.org_fp.clone().ok_or_else(no_org_error)?;
    let s = OrgState {
        version: ORG_STATE_VERSION,
        anchor: crate::org::TrustAnchor { org_id: None, roots: vec![fp.clone()] },
        enrolled_fp: fp,
        pin_source: PIN_FROM_CODE.into(),
        snapshot_version: 0,
        issued_unix: 0,
        max_age_secs: crate::org::DEFAULT_MAX_DIRECTORY_AGE_SECS,
        synced_unix: 0,
        entries: 0,
        submitted_fp: None,
        own_cert: None,
        policy_version: 0,
        policy: None,
        policy_fault: None,
        groups_version: 0,
        groups: None,
        groups_fault: None,
    };
    save_org_state(device_dir, &s)?;
    Ok(s)
}

/// 1. fázisú (ujjlenyomat nélküli kóddal csatlakozott) eszköz átállása: a szerver megmondja a
/// gyökérkulcsot, ezt rögzítjük (TOFU, `pin_source = server`). A felület figyelmeztet, hogy az
/// ujjlenyomatot az adminnal egyeztetni kell. Vissza: az ujjlenyomat, vagy `None`, ha a szerver
/// nem vállalati (vagy ez az eszköz nem aktív dolgozóé).
pub fn adopt_server_org(device_dir: &Path) -> Result<Option<String>> {
    let profile = load_server_profile(device_dir)?
        .ok_or_else(|| anyhow!("This device is not connected to a server yet."))?;
    if profile.org_fp.is_some() || load_org_state(device_dir)?.is_some() {
        return Ok(None);
    }
    let mut inbox = Inbox::open(device_dir)?;
    if !inbox.conn.has_org_cap()? {
        // Régebbi szerver: nincs mit átvenni (nem hiba, a felület csendben marad).
        return Ok(None);
    }
    let (resp, len) = inbox.conn.call_raw(&Request::OrgInfo {}, &[])?;
    if !resp.ok && matches!(resp.error.as_deref(), Some(E_NOT_FOUND) | Some(E_UNAUTHORIZED)) {
        return Ok(None);
    }
    check_ok(resp)?;
    let bytes = read_body(&mut inbox.conn.tls, len, 64 * 1024)?;
    let public: crate::org::OrgPublicKey =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("The server sent an invalid organisation key"))?;
    let fp = public.fingerprint()?;
    let s = OrgState {
        version: ORG_STATE_VERSION,
        anchor: crate::org::TrustAnchor { org_id: None, roots: vec![fp.clone()] },
        enrolled_fp: fp.clone(),
        pin_source: PIN_FROM_SERVER.into(),
        snapshot_version: 0,
        issued_unix: 0,
        max_age_secs: crate::org::DEFAULT_MAX_DIRECTORY_AGE_SECS,
        synced_unix: 0,
        entries: 0,
        submitted_fp: None,
        own_cert: None,
        policy_version: 0,
        policy: None,
        policy_fault: None,
        groups_version: 0,
        groups: None,
        groups_fault: None,
    };
    save_org_state(device_dir, &s)?;
    Ok(Some(fp))
}

/// Az eszköz identitásának beküldése a cég admin általi jóváhagyásra. Vissza: a beküldött
/// identitás ujjlenyomata (ezt kell az adminnal összevetni).
///
/// Mesterjelszóval; üres vagy rossz jelszóval hibát ad. PIN-nel feloldott identitással: [`submit_org_identity_with`].
pub fn submit_org_identity(device_dir: &Path, password: &[u8]) -> Result<String> {
    submit_org_identity_with(device_dir, Credential::Password(password))
}

/// Mint a [`submit_org_identity`], de [`Credential`]-lel: mesterjelszó vagy feloldott identitás ([`UnlockedIdentity`]).
pub fn submit_org_identity_with(
    device_dir: &Path,
    cred: Credential<'_>,
) -> Result<String> {
    let profile = load_server_profile(device_dir)?
        .ok_or_else(|| anyhow!("This device is not connected to a server yet."))?;
    let mut state = ensure_org_state(device_dir, &profile)?;
    let claim = create_org_claim_with(device_dir, cred, &profile.mailbox_id)?;
    let fp = claim.verify()?;
    let mut inbox = Inbox::open(device_dir)?;
    inbox.conn.require_org_cap()?;
    inbox
        .conn
        .call_with_body(&Request::SubmitIdentity {}, &serde_json::to_vec(&claim)?)?;
    if state.submitted_fp.as_deref() != Some(fp.as_str()) {
        state.submitted_fp = Some(fp.clone());
        save_org_state(device_dir, &state)?;
    }
    Ok(fp)
}

/// A cégkönyvtár szinkronizálásának eredménye.
#[derive(Debug, Clone)]
pub struct OrgSyncReport {
    pub version: u64,
    pub issued_unix: u64,
    /// Érvényes eszköztanúsítványok száma.
    pub entries: usize,
    /// Volt-e új pillanatkép (különben a szerver „nincs változás”-t felelt).
    pub changed: bool,
    pub stale: bool,
    /// A saját eszköznek van érvényes tanúsítványa.
    pub own_cert: bool,
    pub merge: OrgMerge,
    /// 3c: a házirend szinkronjának eredménye (a könyvtár sikeres szinkronja után).
    pub policy: std::result::Result<PolicySyncReport, String>,
    /// 3e-2: a csoportlista szinkronjának eredménye (a házirend után).
    pub groups: std::result::Result<GroupsSyncReport, String>,
}

/// 3e-2: a csoportlista-szinkron eredménye.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupsSyncReport {
    /// A szerver ismeri-e a csoportokat (`groups-v1`).
    pub supported: bool,
    /// Volt-e új, elfogadott lista.
    pub changed: bool,
    /// Az elfogadott változat (0: nincs).
    pub version: u64,
}

/// A házirend-szinkron eredménye.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicySyncReport {
    /// A szerver ismeri-e a házirendet (`policy-v1`).
    pub supported: bool,
    /// Volt-e új, elfogadott házirend.
    pub changed: bool,
    /// Az elfogadott változat (0: nincs).
    pub version: u64,
}

fn verify_cached_snapshot(device_dir: &Path, state: &OrgState, now: u64) -> Result<Option<crate::org::VerifiedSnapshot>> {
    let path = device_dir.join(ORG_SNAPSHOT_FILE);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(anyhow!("Cannot read {ORG_SNAPSHOT_FILE}: {e}")),
    };
    let v = crate::org::verify_snapshot(&bytes, &state.anchor, now)
        .context("The cached company directory is invalid; sync again")?;
    if v.body.version != state.snapshot_version {
        return Err(anyhow!("The cached company directory does not match the accepted version; sync again"));
    }
    Ok(Some(v))
}

/// Egy a szervertől kapott pillanatkép elfogadhatósága: aláírás a horgonnyal, és szigorúan
/// újabb változat (visszajátszás ellen).
fn check_new_snapshot(
    bytes: &[u8],
    state: &OrgState,
    announced: Option<u64>,
    now: u64,
) -> Result<crate::org::VerifiedSnapshot> {
    let v = crate::org::verify_snapshot(bytes, &state.anchor, now)?;
    if v.body.version <= state.snapshot_version || announced != Some(v.body.version) {
        return Err(anyhow!(
            "The server sent an organisation directory that is not newer than the one already \
             accepted (possible rollback); nothing was changed."
        ));
    }
    Ok(v)
}

/// A cégkönyvtár letöltése, ellenőrzése (rögzített gyökér, aláírások, tanúsítványok,
/// visszavonási lista, szigorúan növekvő változat) és beolvasztása a névjegyek közé.
/// Bármilyen hibánál semmi nem változik.
pub fn sync_org_directory(device_dir: &Path) -> Result<OrgSyncReport> {
    let profile = load_server_profile(device_dir)?
        .ok_or_else(|| anyhow!("This device is not connected to a server yet."))?;
    let mut state = ensure_org_state(device_dir, &profile)?;
    let own_fp = own_identity_fingerprint(device_dir).ok();
    let mut inbox = Inbox::open(device_dir)?;
    inbox.conn.require_org_cap()?;
    let since = state.snapshot_version;
    let (resp, len) = inbox.conn.call_raw(&Request::DirSnapshot { since }, &[])?;
    if !resp.ok && resp.error.as_deref() == Some(E_NOT_FOUND) {
        return Err(anyhow!("The administrator has not published the organisation directory yet."));
    }
    let resp = check_ok(resp)?;
    let now = now_secs();
    if len == 0 {
        // Nincs újabb. (Ha a szerver régebbit állít, az sem változtat semmin.)
        return Ok(OrgSyncReport {
            version: state.snapshot_version,
            issued_unix: state.issued_unix,
            entries: state.entries,
            changed: false,
            stale: state.stale(now),
            own_cert: state.own_cert.as_ref().map(|c| c.not_after > now).unwrap_or(false),
            merge: OrgMerge::default(),
            policy: sync_org_policy(device_dir).map_err(|e| format!("{e:#}")),
            groups: sync_org_groups(device_dir).map_err(|e| format!("{e:#}")),
        });
    }
    let bytes = read_body(&mut inbox.conn.tls, len, crate::org::MAX_DIRECTORY_BYTES)?;
    drop(inbox);
    let v = check_new_snapshot(&bytes, &state, resp.dir_version, now)?;
    let org_id = v.body.org_id.clone();
    // Több eszközös dolgozó: a címkében az eszköz sorszáma is (tanúsítvány-sorszám szerint).
    let entries = org_entries(&v, &profile);
    let merge = apply_org_directory(device_dir, &org_id, &entries)?;
    write_file_atomic(&device_dir.join(ORG_SNAPSHOT_FILE), &bytes)?;
    state.anchor = v.anchor();
    state.snapshot_version = v.body.version;
    state.issued_unix = v.body.issued_unix;
    state.max_age_secs = v.body.max_age_secs;
    state.synced_unix = now;
    state.entries = v.certs.len();
    state.own_cert = v
        .certs
        .iter()
        .find(|c| c.device_id == profile.mailbox_id && Some(&c.fingerprint) == own_fp.as_ref())
        .cloned();
    save_org_state(device_dir, &state)?;
    let stale = state.stale(now);
    Ok(OrgSyncReport {
        version: v.body.version,
        issued_unix: v.body.issued_unix,
        entries: v.certs.len(),
        changed: true,
        stale,
        own_cert: state.own_cert.is_some(),
        merge,
        policy: sync_org_policy(device_dir).map_err(|e| format!("{e:#}")),
        groups: sync_org_groups(device_dir).map_err(|e| format!("{e:#}")),
    })
}

/// Egy a szervertől kapott házirend elfogadhatósága: aláírás a horgonnyal, és szigorúan újabb
/// változat, mint az elfogadott (visszajátszás ellen), egyezően a bejelentettel.
fn check_new_policy(
    bytes: &[u8],
    state: &OrgState,
    announced: Option<u64>,
    now: u64,
) -> Result<crate::org::policy::VerifiedPolicy> {
    let v = crate::org::policy::verify_policy(bytes, &state.anchor, now)?;
    if v.body.version <= state.policy_version || announced != Some(v.body.version) {
        return Err(anyhow!(
            "The server sent an organisation policy that is not newer than the one already accepted \
             (possible rollback)"
        ));
    }
    Ok(v)
}

/// A házirend letöltése és ellenőrzése (3c). A rögzített horgonnyal ellenőrzött, szigorúan
/// újabb házirendet fogadja el. Bármilyen hibánál a meglévő házirend marad; ha nincs, a hiba
/// megjegyződik, és a szigorú alapérték lép életbe (soha nem lazul a hiba miatt). Ha a szerver
/// azt mondja, nincs házirend, a meglévő akkor is marad.
pub fn sync_org_policy(device_dir: &Path) -> Result<PolicySyncReport> {
    let mut state = load_org_state(device_dir)?.ok_or_else(no_org_error)?;
    if state.anchor.org_id.is_none() {
        return Err(anyhow!("Sync the company directory before the organisation policy."));
    }
    let mut report = PolicySyncReport { supported: false, changed: false, version: state.policy_version };
    let mut inbox = Inbox::open(device_dir)?;
    if !inbox.conn.server_caps()?.iter().any(|c| c == CAP_POLICY) {
        // Régebbi szerver: nincs házirend; a meglévő (ha volt) marad.
        return Ok(report);
    }
    report.supported = true;
    let (resp, len) = inbox.conn.call_raw(&Request::PolicyGet { since: state.policy_version }, &[])?;
    if !resp.ok && resp.error.as_deref() == Some(E_NOT_FOUND) {
        return Ok(report);
    }
    let resp = check_ok(resp)?;
    if len == 0 {
        return Ok(report);
    }
    let bytes = read_body(&mut inbox.conn.tls, len, crate::org::policy::MAX_POLICY_BYTES)?;
    drop(inbox);
    accept_fetched_policy(device_dir, &mut state, &bytes, resp.policy_version, now_secs())?;
    report.changed = true;
    report.version = state.policy_version;
    Ok(report)
}

/// A szervertől kapott házirend-bájtok elfogadása vagy elutasítása (a hálózati résztől külön, hogy
/// a rosszindulatú szerver minden válasza tesztelhető legyen). Elutasításnál a meglévő házirend
/// marad, a hiba a `policy_fault`-ba kerül.
fn accept_fetched_policy(
    device_dir: &Path,
    state: &mut OrgState,
    bytes: &[u8],
    announced: Option<u64>,
    now: u64,
) -> Result<()> {
    match check_new_policy(bytes, state, announced, now) {
        Ok(v) => {
            state.policy_version = v.body.version;
            state.policy = Some(StoredPolicy { issued_unix: v.body.issued_unix, settings: v.body.settings });
            state.policy_fault = None;
            save_org_state(device_dir, state)?;
            Ok(())
        }
        Err(e) => {
            let msg = format!("{e:#}");
            if state.policy_fault.as_deref() != Some(msg.as_str()) {
                state.policy_fault = Some(msg.clone());
                save_org_state(device_dir, state)?;
            }
            Err(anyhow!(
                "{msg}. {}",
                if state.policy.is_some() {
                    "The last valid company policy stays in force."
                } else {
                    "The strict default policy is in force until a valid one arrives."
                }
            ))
        }
    }
}

// ───────────────────────── 3e-2: aláírt csoportlista ─────────────────────────

/// Egy a szervertől kapott csoportlista elfogadhatósága: aláírás a horgonnyal, a bejelentett
/// változat, és szigorúan újabb, mint az elfogadott. Ugyanaz a változat más tartalommal: hiba
/// (egy szerver nem cserélheti ki csendben). `Ok(None)`: ugyanaz, amit már elfogadtunk.
fn check_new_groups(
    bytes: &[u8],
    state: &OrgState,
    announced: Option<u64>,
    now: u64,
) -> Result<Option<crate::org::groups::VerifiedGroups>> {
    let v = crate::org::groups::verify_groups(bytes, &state.anchor, now)?;
    if announced != Some(v.body.version) {
        return Err(anyhow!("The server announced a different group list version than it sent"));
    }
    if v.body.version == state.groups_version {
        return match &state.groups {
            Some(g) if g.digest == v.digest => Ok(None),
            _ => Err(anyhow!(
                "The server sent a different company group list under the version already accepted; \
                 nothing was changed"
            )),
        };
    }
    if v.body.version < state.groups_version {
        return Err(anyhow!(
            "The server sent a company group list that is older than the one already accepted (possible \
             rollback)"
        ));
    }
    Ok(Some(v))
}

/// A csoportlista letöltése és ellenőrzése (3e-2), a házirend mintájára. Bármilyen hibánál az
/// utolsó érvényes lista marad, a hiba a `groups_fault`-ba kerül; ha még nem volt érvényes,
/// csoportnak nem lehet küldeni (egyénileg igen).
pub fn sync_org_groups(device_dir: &Path) -> Result<GroupsSyncReport> {
    let mut state = load_org_state(device_dir)?.ok_or_else(no_org_error)?;
    if state.anchor.org_id.is_none() {
        return Err(anyhow!("Sync the company directory before the group list."));
    }
    let mut report = GroupsSyncReport { supported: false, changed: false, version: state.groups_version };
    let mut inbox = Inbox::open(device_dir)?;
    if !inbox.conn.server_caps()?.iter().any(|c| c == CAP_GROUPS) {
        return Ok(report);
    }
    report.supported = true;
    let (resp, len) = inbox.conn.call_raw(&Request::GroupsGet { since: state.groups_version }, &[])?;
    if !resp.ok && resp.error.as_deref() == Some(E_NOT_FOUND) {
        return Ok(report);
    }
    let resp = check_ok(resp)?;
    if len == 0 {
        return Ok(report);
    }
    let bytes = read_body(&mut inbox.conn.tls, len, crate::org::groups::MAX_GROUPS_BYTES)?;
    drop(inbox);
    report.changed = accept_fetched_groups(device_dir, &mut state, &bytes, resp.groups_version, now_secs())?;
    report.version = state.groups_version;
    Ok(report)
}

/// A szervertől kapott csoportlista elfogadása vagy elutasítása (a hálózati résztől külön, hogy a
/// rosszindulatú szerver minden válasza tesztelhető legyen). Vissza: változott-e.
fn accept_fetched_groups(
    device_dir: &Path,
    state: &mut OrgState,
    bytes: &[u8],
    announced: Option<u64>,
    now: u64,
) -> Result<bool> {
    match check_new_groups(bytes, state, announced, now) {
        Ok(None) => Ok(false),
        Ok(Some(v)) => {
            state.groups_version = v.body.version;
            state.groups = Some(StoredGroups { issued_unix: v.body.issued_unix, digest: v.digest, groups: v.body.groups });
            state.groups_fault = None;
            save_org_state(device_dir, state)?;
            Ok(true)
        }
        Err(e) => {
            let msg = format!("{e:#}");
            if state.groups_fault.as_deref() != Some(msg.as_str()) {
                state.groups_fault = Some(msg.clone());
                save_org_state(device_dir, state)?;
            }
            Err(anyhow!(
                "{msg}. {}",
                if state.groups.is_some() {
                    "The last valid company group list stays in use."
                } else {
                    "Sending to company groups is not possible until a valid group list arrives."
                }
            ))
        }
    }
}

// ───────────────────────── 3a: TOTP a szerver felé ─────────────────────────

/// A TOTP-munkamenet-jegyek: **csak a memóriában** (postaláda → jegy, lejárat). A program
/// újraindítása után új kód kell.
static TOTP_TICKETS: std::sync::Mutex<Option<HashMap<String, (String, u64)>>> = std::sync::Mutex::new(None);

fn ticket_key(p: &ServerProfile) -> String {
    format!("{}|{}", p.addr, p.mailbox_id)
}

fn cached_ticket(key: &str) -> Option<String> {
    let now = now_secs();
    let mut g = TOTP_TICKETS.lock().unwrap_or_else(|e| e.into_inner());
    let map = g.get_or_insert_with(HashMap::new);
    map.retain(|_, (_, exp)| *exp > now);
    map.get(key).map(|(t, _)| t.clone())
}

fn store_ticket(key: String, ticket: String, expires: u64) {
    let mut g = TOTP_TICKETS.lock().unwrap_or_else(|e| e.into_inner());
    g.get_or_insert_with(HashMap::new).insert(key, (ticket, expires));
}

fn forget_ticket(key: &str) {
    let mut g = TOTP_TICKETS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(m) = g.as_mut() {
        m.remove(key);
    }
}

/// Igaz, ha a hiba(üzenet) azt jelzi, hogy a szerver TOTP-kódot kér.
pub fn is_totp_required(err: &str) -> bool {
    err.contains(&format!("[{E_TOTP_REQUIRED}]"))
}

/// A kétlépcsős belépés állapota ezen az eszközön.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TotpState {
    /// A szerver ismeri-e (`totp-v1`); régebbi szervernél minden más mező hamis.
    pub supported: bool,
    /// Kötelező-e (és dolgozói-e a postaláda).
    pub required: bool,
    /// Be van-e állítva (megerősítve).
    pub enrolled: bool,
    /// A memóriában lévő munkamenet lejárata, ha van.
    pub session_expires: Option<u64>,
}

/// A TOTP-állapot lekérdezése. Régebbi szerver: `supported = false`, hiba nélkül.
pub fn totp_status(device_dir: &Path) -> Result<TotpState> {
    let mut inbox = Inbox::open(device_dir)?;
    if !inbox.conn.server_caps()?.iter().any(|c| c == CAP_TOTP) {
        return Ok(TotpState::default());
    }
    let info = inbox.conn.call(&Request::TotpStatus {})?.totp.unwrap_or_default();
    let key = ticket_key(&inbox.profile);
    let session_expires = if info.step_up == Some(true) {
        let g = TOTP_TICKETS.lock().unwrap_or_else(|e| e.into_inner());
        g.as_ref().and_then(|m| m.get(&key)).map(|(_, e)| *e)
    } else {
        None
    };
    Ok(TotpState {
        supported: true,
        required: info.required.unwrap_or(false),
        enrolled: info.enrolled.unwrap_or(false),
        session_expires,
    })
}

fn require_totp_cap(inbox: &mut Inbox) -> Result<()> {
    if inbox.conn.server_caps()?.iter().any(|c| c == CAP_TOTP) {
        return Ok(());
    }
    Err(anyhow!(
        "This server does not support two-factor login (it runs an older version)."
    ))
}

/// A TOTP-beállítás kezdete. Vissza: a base32 titok és az `otpauth://` hivatkozás (ezt kell a
/// hitelesítő-alkalmazásba beírni). A titkot a program nem tárolja.
pub fn totp_enroll_begin(device_dir: &Path) -> Result<(Zeroizing<String>, Zeroizing<String>)> {
    let mut inbox = Inbox::open(device_dir)?;
    require_totp_cap(&mut inbox)?;
    let info = inbox.conn.call(&Request::TotpEnrollBegin {})?.totp.unwrap_or_default();
    match (info.secret_b32, info.uri) {
        (Some(s), Some(u)) if crate::totp::base32_decode(&s).map(|v| v.len()) == Some(crate::totp::SECRET_LEN) => {
            Ok((Zeroizing::new(s), Zeroizing::new(u)))
        }
        _ => Err(anyhow!("The server sent an invalid two-factor setup")),
    }
}

fn totp_code_call(device_dir: &Path, code: &str, enroll: bool) -> Result<u64> {
    let code = crate::totp::normalize_code(code)
        .ok_or_else(|| anyhow!("The code must be exactly {} digits.", crate::totp::DIGITS))?;
    let mut inbox = Inbox::open(device_dir)?;
    require_totp_cap(&mut inbox)?;
    let req = if enroll { Request::TotpEnrollFinish { code } } else { Request::TotpVerify { code } };
    let info = inbox.conn.call(&req)?.totp.unwrap_or_default();
    let (Some(ticket), Some(exp)) = (info.ticket_b64, info.expires_unix) else {
        return Err(anyhow!("The server did not start a two-factor session"));
    };
    // Legfeljebb a terv szerinti 12 óra, akkor is, ha a szerver többet állítana.
    let exp = exp.min(now_secs() + crate::totp::SESSION_SECS);
    store_ticket(ticket_key(&inbox.profile), ticket, exp);
    Ok(exp)
}

/// Az első kód a beállítás megerősítéséhez; siker esetén a munkamenet is elindul. Vissza: lejárat.
pub fn totp_enroll_finish(device_dir: &Path, code: &str) -> Result<u64> {
    totp_code_call(device_dir, code, true)
}

/// Kód a munkamenethez (12 óra, csak memóriában). Vissza: lejárat.
pub fn totp_verify(device_dir: &Path, code: &str) -> Result<u64> {
    totp_code_call(device_dir, code, false)
}

/// A memóriában lévő munkamenet eldobása (például leválasztáskor).
pub fn totp_forget_session(device_dir: &Path) {
    if let Ok(Some(p)) = load_server_profile(device_dir) {
        forget_ticket(&ticket_key(&p));
    }
}

/// Egy dolgozó a cégkönyvtárban, az összes (érvényes) eszközével.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgPerson {
    pub staff_id: String,
    pub name: String,
    /// Az eszközök identitás-ujjlenyomatai (egy fájl mindegyiknek szól).
    pub fingerprints: Vec<String>,
}

/// A névkereséshez: a cég dolgozói (saját magunk nélkül), és a saját többi eszközünk
/// (küldéskor ezek is címzettek, hogy a fájl a többi gépünkön is olvasható legyen).
#[derive(Debug, Clone, Default)]
pub struct OrgPeople {
    pub people: Vec<OrgPerson>,
    pub own_other_devices: Vec<String>,
    pub stale: bool,
    pub issued_unix: u64,
}

/// A helyben elfogadott pillanatkép dolgozói (újraellenőrizve). Vállalati mód nélkül üres.
pub fn load_org_people(device_dir: &Path) -> Result<OrgPeople> {
    let Some(state) = load_org_state(device_dir)? else { return Ok(OrgPeople::default()) };
    let now = now_secs();
    let Some(v) = verify_cached_snapshot(device_dir, &state, now)? else {
        return Ok(OrgPeople { stale: true, ..OrgPeople::default() });
    };
    let own_fp = own_identity_fingerprint(device_dir).ok();
    let own_staff = state.own_cert.as_ref().map(|c| c.staff_id.clone());
    let mut by_staff: std::collections::BTreeMap<String, OrgPerson> = Default::default();
    let mut own_other = Vec::new();
    for c in &v.certs {
        if Some(&c.fingerprint) == own_fp.as_ref() {
            continue;
        }
        if Some(&c.staff_id) == own_staff.as_ref() {
            own_other.push(c.fingerprint.clone());
            continue;
        }
        by_staff
            .entry(c.staff_id.clone())
            .or_insert_with(|| OrgPerson {
                staff_id: c.staff_id.clone(),
                name: c.display_name.clone(),
                fingerprints: Vec::new(),
            })
            .fingerprints
            .push(c.fingerprint.clone());
    }
    let mut people: Vec<OrgPerson> = by_staff.into_values().collect();
    people.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(OrgPeople { people, own_other_devices: own_other, stale: state.stale(now), issued_unix: v.body.issued_unix })
}

/// Vállalati mód: a cégkönyvtár (az utoljára elfogadott, újraellenőrzött pillanatkép) által visszavont
/// identitások ujjlenyomata → ok (`disabled`, `removed`, `revoked`, `key-changed`, `superseded`).
/// Csak az számít, akinek most nincs érvényes tanúsítványa (egy újra engedélyezett dolgozó új
/// tanúsítványt kap, a régi sorszáma a listán marad). Vállalati mód nélkül, vagy ha nincs érvényes
/// pillanatkép, üres: ilyenkor a névjegyek szabályai érvényesek.
pub fn org_withdrawn_fingerprints(device_dir: &Path) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let Ok(Some(state)) = load_org_state(device_dir) else { return out };
    let Ok(Some(v)) = verify_cached_snapshot(device_dir, &state, now_secs()) else { return out };
    let valid: std::collections::HashSet<&str> = v.certs.iter().map(|c| c.fingerprint.as_str()).collect();
    for r in &v.body.revocations {
        if !valid.contains(r.fingerprint.as_str()) {
            out.entry(r.fingerprint.clone()).or_insert_with(|| r.reason.clone());
        }
    }
    out
}

/// 3e-2: a cég csoportjai ezen az eszközön (az utoljára elfogadott, aláírt lista).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrgGroupsView {
    /// Volt-e valaha érvényes lista. Ha nem, csoportnak nem lehet küldeni.
    pub available: bool,
    pub version: u64,
    pub issued_unix: u64,
    pub groups: Vec<crate::org::groups::OrgGroup>,
    /// Régebbi, mint a megengedett kor (mint a könyvtárnál: figyelmeztetés és megerősítés).
    pub stale: bool,
    /// Az utolsó szinkron hibája (az utolsó érvényes lista ettől még él).
    pub fault: Option<String>,
}

/// 3e-2: a csoportok ezen az eszközön. Személyes módban és sérült állapotnál üres.
pub fn load_org_groups(device_dir: &Path) -> OrgGroupsView {
    let Ok(Some(state)) = load_org_state(device_dir) else { return OrgGroupsView::default() };
    let now = now_secs();
    match &state.groups {
        Some(g) => OrgGroupsView {
            available: true,
            version: state.groups_version,
            issued_unix: g.issued_unix,
            groups: g.groups.clone(),
            stale: now.saturating_sub(g.issued_unix) > state.directory_max_age_secs(),
            fault: state.groups_fault.clone(),
        },
        None => OrgGroupsView { fault: state.groups_fault.clone(), ..OrgGroupsView::default() },
    }
}

/// 3e-2: egy tag a feloldott csoportban.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMember {
    pub name: String,
    pub devices: usize,
}

/// 3e-2: egy csoport címzettköre a küldés pillanatában (6.4/2): csoport (`g`) → aktív tagok →
/// érvényes tanúsítványú eszközök (`d` könyvtár) + a küldő többi eszköze, ujjlenyomat szerint
/// egyszer, a helyben visszavont identitások nélkül. A küldés EZT használja, akkor is, ha közben
/// új lista vagy könyvtár érkezik.
#[derive(Debug, Clone)]
pub struct GroupResolution {
    pub group: GroupRefV8,
    pub directory_version: u64,
    /// A tagok (a küldő nélkül), akiknek van legalább egy eszközük.
    pub members: Vec<GroupMember>,
    /// A címzettek: a tagok eszközei, aztán a küldő többi eszköze.
    pub recipients: Vec<Contact>,
    pub own_other_devices: usize,
    /// Kihagyott tagok, „név (ok)” alakban (letiltva, eltávolítva, nincs jóváhagyott eszköz…).
    pub skipped: Vec<String>,
    /// A küldő maga is tagja a csoportnak.
    pub sender_is_member: bool,
    /// A könyvtár vagy a csoportlista régebbi a megengedettnél (figyelmeztetés + megerősítés).
    pub stale: bool,
}

impl GroupResolution {
    /// A fájl címzettjeinek száma (a saját példánnyal, ha kéri).
    pub fn total(&self, include_self: bool) -> usize {
        self.recipients.len() + usize::from(include_self)
    }

    /// Az eszközök száma a tagoknál (a küldő többi eszköze nélkül).
    pub fn member_devices(&self) -> usize {
        self.members.iter().map(|m| m.devices).sum()
    }

    /// 4d: ha a fájl 256-nál több címzettnek szólna: a hibaszöveg a tényleges számokkal, és a
    /// legtöbb eszközzel rendelkező tagokkal. Ilyenkor semmi nem titkosítódik és nem töltődik fel.
    pub fn too_many(&self, include_self: bool) -> Option<String> {
        let total = self.total(include_self);
        if total <= MAX_RECIPIENTS_V8 {
            return None;
        }
        let mut top = self.members.clone();
        top.sort_by(|a, b| b.devices.cmp(&a.devices).then_with(|| a.name.cmp(&b.name)));
        let top: Vec<String> = top.iter().take(5).map(|m| format!("{} ({})", m.name, m.devices)).collect();
        let mut with = Vec::new();
        if self.own_other_devices > 0 {
            with.push(format!("your {} other device(s)", self.own_other_devices));
        }
        if include_self {
            with.push("your own copy".to_string());
        }
        let count = if with.is_empty() {
            format!(", that is {total} recipients")
        } else {
            format!("; with {} that makes {total} recipients", with.join(" and "))
        };
        Some(format!(
            "The {} group's {} member(s) have {} device(s){count}. One file can go to at most \
             {MAX_RECIPIENTS_V8} recipients. Nothing was sent. Send to two smaller groups, or ask the \
             administrator to split the group. Members with the most devices: {}.",
            self.group.name,
            self.members.len(),
            self.member_devices(),
            top.join(", ")
        ))
    }
}

/// 3e-2: egy csoport a választóban: „név: N tag, M eszköz” (a mostani könyvtár szerint, a küldő
/// saját eszközei nélkül).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSummary {
    pub id: String,
    pub name: String,
    pub members: usize,
    pub devices: usize,
}

/// 3e-2: a csoportok összesítése a választóhoz (a könyvtárat egyszer ellenőrzi). Nincs érvényes
/// lista vagy könyvtár: üres.
pub fn org_group_summaries(device_dir: &Path) -> Vec<GroupSummary> {
    let Ok(Some(state)) = load_org_state(device_dir) else { return Vec::new() };
    let Some(stored) = &state.groups else { return Vec::new() };
    let Ok(Some(v)) = verify_cached_snapshot(device_dir, &state, now_secs()) else { return Vec::new() };
    let own_staff = state.own_cert.as_ref().map(|c| c.staff_id.as_str());
    stored
        .groups
        .iter()
        .map(|g| GroupSummary {
            id: g.id.clone(),
            name: g.name.clone(),
            members: g.members.len(),
            devices: v
                .certs
                .iter()
                .filter(|c| Some(c.staff_id.as_str()) != own_staff && g.members.contains(&c.staff_id))
                .count(),
        })
        .collect()
}

/// A cégkönyvtár eszközei névjegyként (a címkében több eszköznél az eszköz sorszáma). A szinkron és
/// a csoport-feloldás ugyanezt használja.
fn org_entries(v: &crate::org::VerifiedSnapshot, profile: &ServerProfile) -> Vec<OrgContact> {
    let mut certs: Vec<&crate::org::OrgCert> = v.certs.iter().collect();
    certs.sort_by_key(|c| (c.staff_id.clone(), c.serial));
    let mut per_staff: HashMap<&str, usize> = HashMap::new();
    for c in &certs {
        *per_staff.entry(c.staff_id.as_str()).or_default() += 1;
    }
    let mut seen: HashMap<&str, usize> = HashMap::new();
    certs
        .iter()
        .map(|c| {
            let k = seen.entry(c.staff_id.as_str()).or_default();
            *k += 1;
            let label = if per_staff[c.staff_id.as_str()] > 1 {
                format!("{} (device {})", c.display_name, k)
            } else {
                c.display_name.clone()
            };
            OrgContact {
                fingerprint: c.fingerprint.clone(),
                label,
                bundle: c.bundle.clone(),
                mailbox: MailboxRef {
                    addr: profile.addr.clone(),
                    pins: profile.pins.clone(),
                    mailbox_id: c.device_id.clone(),
                    upload_token_b64: MEMBER_TOKEN.to_string(),
                    member: true,
                },
            }
        })
        .collect()
}

/// A visszavonás oka olvasható alakban.
fn withdrawn_reason(reason: &str) -> &'static str {
    match reason {
        "disabled" => "disabled",
        "removed" => "removed from the company",
        "revoked" => "device revoked",
        "key-changed" => "device key changed, waiting for approval",
        "superseded" => "replaced",
        _ => "removed from the company directory",
    }
}

/// 3e-2: egy csoport címzettkörének feloldása (6.4/2). Hiba, ha nincs érvényes csoportlista
/// (csoportnak ilyenkor nem lehet küldeni), a csoport már nincs a listán, vagy nincs érvényes könyvtár.
/// A 256-os korlátot a [`GroupResolution::too_many`] mondja meg (a küldés is ellenőrzi).
pub fn resolve_group(device_dir: &Path, group_id: &str) -> Result<GroupResolution> {
    let state = load_org_state(device_dir)?.ok_or_else(no_org_error)?;
    let stored = state.groups.as_ref().ok_or_else(|| {
        anyhow!(
            "Your company has no valid group list on this device yet, so you cannot send to a group. \
             Sending to individual colleagues still works."
        )
    })?;
    let group = crate::org::groups::find_group(&stored.groups, group_id)
        .filter(|g| g.id == group_id)
        .ok_or_else(|| anyhow!("This group is no longer in your company's group list. Sync and choose again."))?
        .clone();
    let now = now_secs();
    let v = verify_cached_snapshot(device_dir, &state, now)?
        .ok_or_else(|| anyhow!("Sync the company directory first."))?;
    let profile = load_server_profile(device_dir)?
        .ok_or_else(|| anyhow!("This device is not connected to the company server."))?;
    let org_id = v.body.org_id.clone();
    let own_fp = own_identity_fingerprint(device_dir).ok();
    let own_staff = state.own_cert.as_ref().map(|c| c.staff_id.clone());
    // Helyben visszavont identitás nem kaphat bejegyzést (fail closed: sérült lista = hiba).
    let locally_revoked: std::collections::HashSet<String> =
        list_revocations(device_dir)?.into_iter().map(|r| r.fingerprint).collect();
    let entries: HashMap<String, OrgContact> =
        org_entries(&v, &profile).into_iter().map(|e| (e.fingerprint.clone(), e)).collect();
    let contacts = load_contacts(device_dir).unwrap_or_default();
    let to_contact = |e: &OrgContact| Contact {
        fingerprint: e.fingerprint.clone(),
        label: e.label.clone(),
        bundle: e.bundle.clone(),
        verified: false,
        added_unix: 0,
        mailbox: Some(e.mailbox.clone()),
        mailbox_unix: 0,
        org: Some(org_id.clone()),
    };
    let mut res = GroupResolution {
        group: GroupRefV8 { id: group.id.clone(), name: group.name.clone(), groups_version: state.groups_version },
        directory_version: v.body.version,
        members: Vec::new(),
        recipients: Vec::new(),
        own_other_devices: 0,
        skipped: Vec::new(),
        sender_is_member: own_staff.as_ref().map(|s| group.members.contains(s)).unwrap_or(false),
        stale: state.stale(now) || now.saturating_sub(stored.issued_unix) > state.directory_max_age_secs(),
    };
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for m in &group.members {
        if Some(m) == own_staff.as_ref() {
            continue;
        }
        let certs: Vec<&crate::org::OrgCert> = v.certs.iter().filter(|c| &c.staff_id == m).collect();
        // A tag neve: a tanúsítványból; ha nincs, egy visszavont eszközének névjegyéből.
        let revs: Vec<&crate::org::RevokedCert> = v.body.revocations.iter().filter(|r| &r.staff_id == m).collect();
        let name = certs.first().map(|c| c.display_name.clone()).or_else(|| {
            revs.iter().find_map(|r| contacts.iter().find(|c| c.fingerprint == r.fingerprint)).map(|c| {
                let l = c.label.as_str();
                l.rfind(" (device ").filter(|_| l.ends_with(')')).map(|i| l[..i].to_string()).unwrap_or_else(|| l.to_string())
            })
        });
        let name = name.unwrap_or_else(|| format!("unknown employee {}", &m[..8.min(m.len())]));
        if certs.is_empty() {
            let reason = revs.iter().max_by_key(|r| r.revoked_unix).map(|r| withdrawn_reason(&r.reason)).unwrap_or("no approved device");
            res.skipped.push(format!("{name} ({reason})"));
            continue;
        }
        let mut devices = 0;
        for c in certs {
            if Some(&c.fingerprint) == own_fp.as_ref() {
                continue;
            }
            let Some(e) = entries.get(&c.fingerprint) else { continue };
            if locally_revoked.contains(&c.fingerprint) {
                res.skipped.push(format!("{} (key revoked by its owner)", e.label));
                continue;
            }
            if seen.insert(c.fingerprint.clone()) {
                res.recipients.push(to_contact(e));
                devices += 1;
            }
        }
        if devices > 0 {
            res.members.push(GroupMember { name, devices });
        }
    }
    // A küldő többi eszköze (hogy ott is olvasható legyen), mint az egyéni küldésnél.
    if let Some(own) = &own_staff {
        for c in v.certs.iter().filter(|c| &c.staff_id == own && Some(&c.fingerprint) != own_fp.as_ref()) {
            if locally_revoked.contains(&c.fingerprint) {
                continue;
            }
            if let Some(e) = entries.get(&c.fingerprint) {
                if seen.insert(c.fingerprint.clone()) {
                    res.recipients.push(to_contact(e));
                    res.own_other_devices += 1;
                }
            }
        }
    }
    Ok(res)
}

/// Név szerinti keresés (kis- és nagybetű nem számít, részszó is jó).
pub fn search_org_people<'a>(people: &'a OrgPeople, query: &str) -> Vec<&'a OrgPerson> {
    let q = query.trim().to_lowercase();
    people
        .people
        .iter()
        .filter(|p| q.is_empty() || p.name.to_lowercase().contains(&q))
        .collect()
}

/// Egy dolgozó tanúsítványai közvetlenül a szervertől (`DirGet`), a rögzített gyökerekkel és
/// a helyi visszavonási listával ellenőrizve. Hibás tanúsítvány: hiba.
///
/// A felület szándékosan nem használja: a szerver ugyanabból a kiadott könyvtárból szolgál ki, mint a
/// teljes szinkron, így nem ad frissebb adatot. Nagy cégnél (csoportok, 3. fázis) válhat hasznossá.
pub fn fetch_staff_certs(device_dir: &Path, staff_id: &str) -> Result<Vec<crate::org::OrgCert>> {
    let state = load_org_state(device_dir)?.ok_or_else(no_org_error)?;
    let now = now_secs();
    let cached = verify_cached_snapshot(device_dir, &state, now)?
        .ok_or_else(|| anyhow!("Sync the company directory first."))?;
    let roots: Vec<crate::org::OrgPublicKey> = cached
        .body
        .roots
        .iter()
        .filter(|r| r.fingerprint().map(|f| state.anchor.roots.contains(&f)).unwrap_or(false))
        .cloned()
        .collect();
    let revoked = cached.revoked_serials();
    let mut inbox = Inbox::open(device_dir)?;
    inbox.conn.require_org_cap()?;
    let (resp, len) = inbox
        .conn
        .call_raw(&Request::DirGet { staff_id: staff_id.to_string() }, &[])?;
    if !resp.ok && resp.error.as_deref() == Some(E_NOT_FOUND) {
        return Ok(Vec::new());
    }
    check_ok(resp)?;
    let bytes = read_body(&mut inbox.conn.tls, len, crate::org::MAX_DIRECTORY_BYTES)?;
    let certs: Vec<crate::org::SignedCert> =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("The server sent invalid certificates"))?;
    let org_id = cached.body.org_id.clone();
    certs
        .iter()
        .map(|sc| {
            let c = crate::org::verify_cert(sc, &roots, &org_id, now, &revoked)?;
            if c.staff_id != staff_id {
                return Err(anyhow!("The server sent a certificate of another employee"));
            }
            Ok(c)
        })
        .collect()
}

// ───────────────────────── Tesztek ─────────────────────────

#[cfg(test)]
mod phase2_tests {
    use super::*;
    use crate::phase0_tests::{keystore_available, KEYSTORE_LOCK};
    use crate::server;

    struct Env {
        _dir: tempfile::TempDir,
        data: PathBuf,
        srv: Option<server::RunningServer>,
    }

    impl Env {
        fn new(tweak: impl FnOnce(&mut server::ServerSettings)) -> Env {
            let dir = tempfile::tempdir().unwrap();
            let data = dir.path().join("srv");
            server::init(&data, "127.0.0.1:0", "127.0.0.1:7443", None).unwrap();
            let mut s = server::load_settings(&data).unwrap();
            tweak(&mut s);
            fs::write(data.join("config.json"), serde_json::to_vec_pretty(&s).unwrap()).unwrap();
            let srv = server::start(&data, Some("127.0.0.1:0")).unwrap();
            Env {
                _dir: dir,
                data,
                srv: Some(srv),
            }
        }
        fn addr(&self) -> String {
            format!("127.0.0.1:{}", self.srv.as_ref().unwrap().addr.port())
        }
        fn pins(&self) -> Vec<String> {
            self.srv.as_ref().unwrap().pins.clone()
        }
        fn enroll_token(&self) -> String {
            let code = server::create_enroll_code(&self.data, 3600).unwrap();
            ServerCode::decode(&code).unwrap().enroll_token_b64
        }
        /// Új postaláda a kulcstár nélkül (a MAK-ot a teszt tartja).
        fn mailbox(&self) -> (ServerProfile, EdSigningKey) {
            let mut seed = [0u8; 32];
            OsRng.fill_bytes(&mut seed);
            let mak = EdSigningKey::from_bytes(&seed);
            let mut c = Conn::open(&self.addr(), &self.pins()).unwrap();
            let r = c
                .call(&Request::Enroll {
                    token_b64: self.enroll_token(),
                    mak_pub_b64: B64.encode(mak.verifying_key().to_bytes()),
                })
                .unwrap();
            let profile = ServerProfile {
                version: 1,
                addr: self.addr(),
                pins: self.pins(),
                mailbox_id: r.mailbox_id.unwrap(),
                protection_mode: String::new(),
                mak_protected_b64: String::new(),
                enrolled_unix: 0,
                org_fp: None,
            };
            (profile, mak)
        }
        fn mailbox_ref(&self, p: &ServerProfile, mak: &EdSigningKey) -> (MailboxRef, String) {
            let mut inbox = Inbox::open_with(p.clone(), mak).unwrap();
            let token = inbox.issue_upload_token().unwrap();
            (
                MailboxRef {
                    addr: p.addr.clone(),
                    pins: p.pins.clone(),
                    mailbox_id: p.mailbox_id.clone(),
                    upload_token_b64: token.clone(),
                    member: false,
                },
                token,
            )
        }
    }

    impl Drop for Env {
        fn drop(&mut self) {
            if let Some(s) = self.srv.take() {
                s.stop();
            }
        }
    }

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i.wrapping_mul(31) ^ (i >> 7)) as u8).collect()
    }

    fn nocancel() -> AtomicBool {
        AtomicBool::new(false)
    }

    fn upload(mr: &MailboxRef, dir: &Path, data: &[u8]) -> Result<String> {
        let f = dir.join(format!("up-{}.bin", random_hex_id()));
        fs::write(&f, data).unwrap();
        upload_file(mr, &f, &mut |_, _| {}, &nocancel())
    }

    #[test]
    fn full_flow_upload_list_download_delete() {
        let env = Env::new(|_| {});
        let (p, mak) = env.mailbox();
        let (mr, _) = env.mailbox_ref(&p, &mak);
        let tmp = tempfile::tempdir().unwrap();
        // 9 MiB: három darab (4+4+1)
        let data = payload(9 * 1024 * 1024 + 123);
        let fid = upload(&mr, tmp.path(), &data).unwrap();

        let mut inbox = Inbox::open_with(p.clone(), &mak).unwrap();
        let list = inbox.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].fid, fid);
        assert_eq!(list[0].size, data.len() as u64);
        assert_eq!(list[0].parts, 3);

        let dest = tmp.path().join("got.2brecip");
        let mut last = (0, 0);
        inbox
            .download(&list[0], &dest, &mut |a, b| last = (a, b), &nocancel())
            .unwrap();
        assert_eq!(last, (data.len() as u64, data.len() as u64));
        assert_eq!(fs::read(&dest).unwrap(), data);
        // meglévő fájlt nem ír felül
        assert!(inbox
            .download(&list[0], &dest, &mut |_, _| {}, &nocancel())
            .is_err());

        inbox.delete(&fid).unwrap();
        assert!(inbox.list().unwrap().is_empty());
        assert!(inbox.delete(&fid).is_err());
        // a letöltési részfájlok nem maradtak a célkönyvtárban
        let stray = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(stray, 0);
    }

    #[test]
    fn pin_mismatch_is_refused_before_anything_is_sent() {
        let env = Env::new(|_| {});
        let wrong = vec![hex_encode(&[7u8; 32])];
        assert!(Conn::open(&env.addr(), &wrong).is_err());
        // jó pin mellett működik; több pin közül elég az egyik
        let mut pins = wrong;
        pins.extend(env.pins());
        Conn::open(&env.addr(), &pins).unwrap().ping().unwrap();
    }

    #[test]
    fn owner_auth_rejects_wrong_key_and_unauthenticated_use() {
        let env = Env::new(|_| {});
        let (p, mak) = env.mailbox();
        let mut other = [0u8; 32];
        OsRng.fill_bytes(&mut other);
        assert!(Inbox::open_with(p.clone(), &EdSigningKey::from_bytes(&other)).is_err());
        // nem létező postaláda ugyanúgy hibázik
        let mut ghost = p.clone();
        ghost.mailbox_id = random_hex_id();
        assert!(Inbox::open_with(ghost, &mak).is_err());
        // hitelesítés nélkül nincs tulajdonosi művelet
        let mut c = Conn::open(&env.addr(), &env.pins()).unwrap();
        assert!(c.call(&Request::List {}).is_err());
        // a jó kulcs működik
        Inbox::open_with(p, &mak).unwrap().list().unwrap();
    }

    #[test]
    fn auth_signature_is_bound_to_the_tls_connection() {
        let env = Env::new(|_| {});
        let (p, mak) = env.mailbox();
        // A: a támadó kapcsolata, B: az áldozat kapcsolata
        let mut a = Conn::open(&env.addr(), &env.pins()).unwrap();
        let mut b = Conn::open(&env.addr(), &env.pins()).unwrap();
        let nonce_of = |r: Response| -> [u8; 32] {
            B64.decode(r.nonce_b64.unwrap()).unwrap().as_slice().try_into().unwrap()
        };
        let na = nonce_of(a.call(&Request::AuthBegin { mailbox_id: p.mailbox_id.clone() }).unwrap());
        let nb = nonce_of(b.call(&Request::AuthBegin { mailbox_id: p.mailbox_id.clone() }).unwrap());
        // az áldozat B kapcsolatán aláír; a támadó ezt A-n próbálja felhasználni
        let sig_b = mak.sign(&auth_message(&p.mailbox_id, &nb, &b.exporter));
        let replay = a.call(&Request::AuthFinish { sig_b64: B64.encode(sig_b.to_bytes()) });
        assert!(replay.is_err());
        // saját kapcsolaton, saját kihívással rendben van
        let mut c = Conn::open(&env.addr(), &env.pins()).unwrap();
        let nc = nonce_of(c.call(&Request::AuthBegin { mailbox_id: p.mailbox_id.clone() }).unwrap());
        let good = mak.sign(&auth_message(&p.mailbox_id, &nc, &c.exporter));
        c.call(&Request::AuthFinish { sig_b64: B64.encode(good.to_bytes()) }).unwrap();
        c.call(&Request::List {}).unwrap();
        let _ = na;
    }

    #[test]
    fn upload_token_rules_wrong_revoked_and_foreign() {
        let env = Env::new(|_| {});
        let (p1, mak1) = env.mailbox();
        let (p2, mak2) = env.mailbox();
        let (mr1, tok1) = env.mailbox_ref(&p1, &mak1);
        let tmp = tempfile::tempdir().unwrap();

        let mut bad = mr1.clone();
        bad.upload_token_b64 = encode_b64url(&new_token());
        assert!(upload(&bad, tmp.path(), b"hello").is_err());
        // az 1-es postaláda tokenje a 2-esbe nem jó
        let mut foreign = mr1.clone();
        foreign.mailbox_id = p2.mailbox_id.clone();
        assert!(upload(&foreign, tmp.path(), b"hello").is_err());
        // jó token működik, majd visszavonás után nem
        upload(&mr1, tmp.path(), b"hello").unwrap();
        Inbox::open_with(p1.clone(), &mak1).unwrap().revoke_upload_token(&tok1).unwrap();
        assert!(upload(&mr1, tmp.path(), b"hello again").is_err());
        // a már megérkezett fájl megmaradt
        assert_eq!(Inbox::open_with(p1, &mak1).unwrap().list().unwrap().len(), 1);
        assert!(Inbox::open_with(p2, &mak2).unwrap().list().unwrap().is_empty());
    }

    #[test]
    fn quotas_are_enforced() {
        let env = Env::new(|s| {
            s.token_files_per_day = 2;
            s.max_file_bytes = 1000;
            s.max_mailbox_bytes = 1500;
        });
        let (p, mak) = env.mailbox();
        let (mr, _) = env.mailbox_ref(&p, &mak);
        let tmp = tempfile::tempdir().unwrap();
        // túl nagy fájl
        let e = upload(&mr, tmp.path(), &payload(1001)).unwrap_err();
        assert!(format!("{e}").contains(E_TOO_LARGE));
        // postaláda-kvóta (1000 + 600 > 1500)
        upload(&mr, tmp.path(), &payload(1000)).unwrap();
        let e = upload(&mr, tmp.path(), &payload(600)).unwrap_err();
        assert!(format!("{e}").contains(E_QUOTA));
        // napi fájlszám (a sikertelen kísérletek is számítanak a kezdésnél)
        upload(&mr, tmp.path(), &payload(10)).unwrap();
        let e = upload(&mr, tmp.path(), &payload(10)).unwrap_err();
        assert!(format!("{e}").contains(E_QUOTA));
    }

    #[test]
    fn interrupted_upload_resumes_and_incomplete_cannot_commit() {
        let env = Env::new(|_| {});
        let (p, mak) = env.mailbox();
        let (mr, _) = env.mailbox_ref(&p, &mak);
        let total = PART_SIZE * 2 + 5;
        let req = |op: fn(String, String, String) -> Request, fid: &str| {
            op(mr.mailbox_id.clone(), mr.upload_token_b64.clone(), fid.to_string())
        };
        let mut c = Conn::open(&env.addr(), &env.pins()).unwrap();
        let fid = c
            .call(&Request::UploadBegin {
                mailbox_id: mr.mailbox_id.clone(),
                token_b64: mr.upload_token_b64.clone(),
                total_len: total,
            })
            .unwrap()
            .fid
            .unwrap();
        let part = |c: &mut Conn, i: u64, len: usize| {
            c.call_with_body(
                &Request::UploadPart {
                    mailbox_id: mr.mailbox_id.clone(),
                    token_b64: mr.upload_token_b64.clone(),
                    fid: fid.clone(),
                    index: i,
                },
                &vec![i as u8; len],
            )
        };
        part(&mut c, 0, PART_SIZE as usize).unwrap();
        drop(c); // a kapcsolat megszakad
        let mut c = Conn::open(&env.addr(), &env.pins()).unwrap();
        let st = c
            .call(&req(|m, t, f| Request::UploadStatus { mailbox_id: m, token_b64: t, fid: f }, &fid))
            .unwrap();
        assert_eq!(st.parts_present.unwrap(), vec![0]);
        // hiányos feltöltés nem zárható le
        let commit = |c: &mut Conn| c.call(&req(|m, t, f| Request::UploadCommit { mailbox_id: m, token_b64: t, fid: f }, &fid));
        assert!(commit(&mut c).is_err());
        // rossz méretű darabot a szerver nem fogad el (és lezárja a kapcsolatot)
        assert!(part(&mut c, 1, 10).is_err());
        let mut c = Conn::open(&env.addr(), &env.pins()).unwrap();
        part(&mut c, 1, PART_SIZE as usize).unwrap();
        part(&mut c, 2, 5).unwrap();
        commit(&mut c).unwrap();
        // lezárt feltöltés már nem módosítható
        assert!(part(&mut Conn::open(&env.addr(), &env.pins()).unwrap(), 2, 5).is_err());
        let list = Inbox::open_with(p, &mak).unwrap().list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].size, total);
    }

    #[test]
    fn malformed_traffic_and_path_traversal_do_not_hurt_the_server() {
        let env = Env::new(|_| {});
        let (p, mak) = env.mailbox();
        // nyers, hibás keretek TLS-en át
        for garbage in [
            vec![0xff, 0xff, 0xff, 0xff, 1, 2, 3],
            vec![0, 0, 0, 0],
            vec![0, 0, 0, 5, b'{', b'x', b'}', b'!', b'!', 0, 0, 0, 0, 0, 0, 0, 0],
            b"GET / HTTP/1.1\r\n\r\n".to_vec(),
        ] {
            let mut c = Conn::open(&env.addr(), &env.pins()).unwrap();
            let _ = c.tls.write_all(&garbage);
            let _ = c.tls.flush();
            let mut sink = [0u8; 64];
            let _ = c.tls.read(&mut sink);
        }
        // ismeretlen mező és ismeretlen művelet
        let mut c = Conn::open(&env.addr(), &env.pins()).unwrap();
        let j = br#"{"op":"ping","extra":1}"#;
        let mut frame = (j.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(j);
        frame.extend_from_slice(&0u64.to_be_bytes());
        let _ = c.tls.write_all(&frame);
        let mut sink = [0u8; 64];
        let _ = c.tls.read(&mut sink);
        // útvonalbejárás
        let mut inbox = Inbox::open_with(p.clone(), &mak).unwrap();
        for bad in ["../../etc/passwd", "..", "/etc/passwd", &"a".repeat(32).to_uppercase()] {
            let r = inbox.conn.call(&Request::Download { fid: bad.to_string(), part: 0 });
            assert!(r.is_err(), "{bad}");
            let mut inbox2 = Inbox::open_with(p.clone(), &mak).unwrap();
            assert!(inbox2.delete(bad).is_err(), "{bad}");
            inbox = inbox2;
        }
        // a szerver még él
        Conn::open(&env.addr(), &env.pins()).unwrap().ping().unwrap();
        inbox.list().unwrap();
    }

    #[test]
    fn enrollment_codes_are_single_use_and_checked() {
        let env = Env::new(|_| {});
        let tok = env.enroll_token();
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let mak = EdSigningKey::from_bytes(&seed);
        let enroll = |tok: &str, key: &EdSigningKey| {
            Conn::open(&env.addr(), &env.pins()).unwrap().call(&Request::Enroll {
                token_b64: tok.to_string(),
                mak_pub_b64: B64.encode(key.verifying_key().to_bytes()),
            })
        };
        assert!(enroll(&encode_b64url(&new_token()), &mak).is_err());
        assert!(enroll("not-a-token", &mak).is_err());
        assert!(enroll(&tok, &mak).is_ok());
        assert!(enroll(&tok, &mak).is_err()); // egyszer használatos
        // érvénytelen publikus kulcs
        let tok2 = env.enroll_token();
        let r = Conn::open(&env.addr(), &env.pins()).unwrap().call(&Request::Enroll {
            token_b64: tok2,
            mak_pub_b64: B64.encode([0u8; 7]),
        });
        assert!(r.is_err());
        // lejárt kód
        let code = server::create_enroll_code(&env.data, 60).unwrap();
        let mut c = ServerCode::decode(&code).unwrap();
        c.expires_unix = 1;
        let dir = tempfile::tempdir().unwrap();
        assert!(connect_with_server_code(dir.path(), &c.encode().unwrap()).is_err());
        assert!(connect_with_server_code(dir.path(), "garbage").is_err());
    }

    #[test]
    fn expired_files_are_swept() {
        let env = Env::new(|s| {
            s.retention_secs = 1;
            s.pending_retention_secs = 1;
        });
        let (p, mak) = env.mailbox();
        let (mr, _) = env.mailbox_ref(&p, &mak);
        let tmp = tempfile::tempdir().unwrap();
        upload(&mr, tmp.path(), b"short-lived").unwrap();
        // félbehagyott feltöltés is
        let mut c = Conn::open(&env.addr(), &env.pins()).unwrap();
        c.call(&Request::UploadBegin {
            mailbox_id: mr.mailbox_id.clone(),
            token_b64: mr.upload_token_b64.clone(),
            total_len: 100,
        })
        .unwrap();
        let mut inbox = Inbox::open_with(p.clone(), &mak).unwrap();
        assert_eq!(inbox.list().unwrap().len(), 1);
        std::thread::sleep(Duration::from_millis(2300));
        env.srv.as_ref().unwrap().state().sweep();
        assert!(inbox.list().unwrap().is_empty());
        let files = env.data.join("mailboxes").join(&p.mailbox_id).join("files");
        assert_eq!(fs::read_dir(files).unwrap().count(), 0);
    }

    #[test]
    fn concurrent_uploads_all_arrive_intact() {
        let env = Env::new(|_| {});
        let (p, mak) = env.mailbox();
        let (mr, _) = env.mailbox_ref(&p, &mak);
        let tmp = tempfile::tempdir().unwrap();
        let tmp_path = tmp.path().to_path_buf();
        let handles: Vec<_> = (0..4usize)
            .map(|i| {
                let (mr, dir) = (mr.clone(), tmp_path.clone());
                std::thread::spawn(move || {
                    let data = payload(5 * 1024 * 1024 + i * 1000);
                    let fid = upload(&mr, &dir, &data).unwrap();
                    (fid, data)
                })
            })
            .collect();
        let sent: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let mut inbox = Inbox::open_with(p, &mak).unwrap();
        let list = inbox.list().unwrap();
        assert_eq!(list.len(), 4);
        for (fid, data) in sent {
            let info = list.iter().find(|f| f.fid == fid).unwrap();
            let dest = tmp.path().join(format!("{fid}.out"));
            inbox.download(info, &dest, &mut |_, _| {}, &nocancel()).unwrap();
            assert_eq!(fs::read(dest).unwrap(), data);
        }
    }

    #[test]
    fn cancel_stops_transfers() {
        let env = Env::new(|_| {});
        let (p, mak) = env.mailbox();
        let (mr, _) = env.mailbox_ref(&p, &mak);
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("x.bin");
        fs::write(&f, payload(5 * 1024 * 1024)).unwrap();
        let c = AtomicBool::new(true);
        assert!(upload_file(&mr, &f, &mut |_, _| {}, &c).is_err());
        // a megszakított feltöltés nem jelenik meg a postaládában
        assert!(Inbox::open_with(p, &mak).unwrap().list().unwrap().is_empty());
    }

    #[test]
    fn connect_with_code_and_inbox_with_real_keystore() {
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let env = Env::new(|_| {});
        let code = ServerCode {
            v: 1,
            addr: env.addr(),
            pins: env.pins(),
            enroll_token_b64: env.enroll_token(),
            expires_unix: now_secs() + 600,
            org_fp: None,
        }
        .encode()
        .unwrap();
        let dev = tempfile::tempdir().unwrap();
        let prof = connect_with_server_code(dev.path(), &code).unwrap();
        assert!(load_server_profile(dev.path()).unwrap().unwrap().mailbox_id == prof.mailbox_id);
        // második csatlakozás megtagadva
        assert!(connect_with_server_code(dev.path(), &code).is_err());
        // ugyanaz a (még nem lejárt) kód egy másik eszközön: „már felhasználták”, kérj újat
        let other = tempfile::tempdir().unwrap();
        let e = format!("{:#}", connect_with_server_code(other.path(), &code).err().unwrap());
        assert_eq!(e, ENROLL_CODE_REFUSED);
        assert!(e.contains("already been used") && e.contains("someone else") && e.contains("new code"), "{e}");
        assert!(load_server_profile(other.path()).unwrap().is_none(), "nothing is saved");
        let (profile, token) = issue_upload_token(dev.path()).unwrap();
        let mr = MailboxRef {
            addr: profile.addr.clone(),
            pins: profile.pins.clone(),
            mailbox_id: profile.mailbox_id.clone(),
            upload_token_b64: token,
            member: false,
        };
        let tmp = tempfile::tempdir().unwrap();
        upload(&mr, tmp.path(), b"through the real key store").unwrap();
        let mut inbox = Inbox::open(dev.path()).unwrap();
        assert_eq!(inbox.list().unwrap().len(), 1);
        assert_eq!(inbox.list_tokens().unwrap().len(), 1);
        // a profil nem tartalmaz nyers kulcsot
        let raw = fs::read_to_string(dev.path().join("server.json")).unwrap();
        assert!(raw.contains("mak_protected_b64") && !raw.contains("seed"));
        forget_server_profile(dev.path()).unwrap();
        assert!(load_server_profile(dev.path()).unwrap().is_none());
    }

    const PW: &[u8] = b"correct horse battery staple 42";

    fn code_for(env: &Env) -> String {
        ServerCode {
            v: 1,
            addr: env.addr(),
            pins: env.pins(),
            enroll_token_b64: env.enroll_token(),
            expires_unix: now_secs() + 600,
            org_fp: None,
        }
        .encode()
        .unwrap()
    }

    fn new_user(env: &Env, root: &Path, name: &str) -> PathBuf {
        let dev = root.join(name);
        generate_device_identity(&dev, PW).unwrap();
        connect_with_server_code(&dev, &code_for(env)).unwrap();
        dev
    }

    #[test]
    fn end_to_end_send_between_two_users_through_the_server() {
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let env = Env::new(|_| {});
        let root = tempfile::tempdir().unwrap();
        let alice = new_user(&env, root.path(), "alice");
        let bob = new_user(&env, root.path(), "bob");

        // kölcsönös meghívók postaládával
        let inv_b = root.path().join("bob.2binvite");
        let inv_a = root.path().join("alice.2binvite");
        create_invite_with_server(&bob, PW, "Bob", &inv_b, "Alice-nek").unwrap();
        create_invite_with_server(&alice, PW, "Alice", &inv_a, "Bob-nak").unwrap();
        let (bob_contact, _) = import_invite(&alice, &inv_b, None).unwrap();
        import_invite(&bob, &inv_a, None).unwrap();
        assert!(bob_contact.mailbox.is_some());
        assert_eq!(load_issued_tokens(&bob).len(), 1);

        // a meghívó aláírása a postaládát is védi: átírás után érvénytelen
        let raw = fs::read_to_string(&inv_b).unwrap();
        let mid = bob_contact.mailbox.as_ref().unwrap().mailbox_id.clone();
        let other = random_hex_id();
        let forged = root.path().join("forged.2binvite");
        fs::write(&forged, raw.replace(&mid, &other)).unwrap();
        assert!(read_invite(&forged).is_err());
        // mailbox-ot kivágva sem érvényes (v2 postaláda nélkül)
        let mut v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        v.as_object_mut().unwrap().remove("mailbox");
        fs::write(&forged, serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(read_invite(&forged).is_err());
        // v1-re visszaállítva a postaláda nélkül szintén nem jó aláírás
        v["version"] = 1.into();
        fs::write(&forged, serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(read_invite(&forged).is_err());

        // küldés
        let plain = payload(5 * 1024 * 1024 + 77);
        let src = root.path().join("terv.bin");
        fs::write(&src, &plain).unwrap();
        let contacts = load_contacts(&alice).unwrap();
        let mut last = (0, 0);
        let rep = send_via_server(
            &src,
            &alice,
            PW,
            &contacts,
            true,
            "Alice",
            true,
            &mut |_, a, b| last = (a, b),
            &nocancel(),
        )
        .unwrap();
        assert_eq!(rep.deliveries.len(), 1);
        assert!(rep.deliveries[0].result.is_ok());
        assert!(rep.original_deleted && !src.exists());
        assert!(rep.local_copy.is_none() && rep.without_mailbox.is_empty());
        assert_eq!(last.0, last.1);
        // az ideiglenes titkosított állomány nem maradt a lemezen
        assert_eq!(fs::read_dir(alice.join("outbox")).unwrap().count(), 0);

        // Bob letölti és visszafejti
        let mut inbox = Inbox::open(&bob).unwrap();
        let list = inbox.list().unwrap();
        assert_eq!(list.len(), 1);
        let got = root.path().join("got.2brecip");
        inbox.download(&list[0], &got, &mut |_, _| {}, &nocancel()).unwrap();
        let out = decrypt_v6(&got, &bob, PW, SenderPolicy::ContactsOnly).unwrap();
        assert_eq!(fs::read(&out.path).unwrap(), plain);
        assert_eq!(out.sender.contact_label.as_deref(), Some("Alice"));
        inbox.delete(&list[0].fid).unwrap();

        // visszavonás után Alice nem tud küldeni, az eredeti megmarad, a titkosított
        // másolat helyben marad
        let issued = load_issued_tokens(&bob);
        revoke_issued_token(&bob, &issued[0].token_hash_b64).unwrap();
        assert!(load_issued_tokens(&bob).is_empty());
        let src2 = root.path().join("masik.bin");
        fs::write(&src2, b"second file").unwrap();
        let rep = send_via_server(
            &src2, &alice, PW, &contacts, true, "Alice", true, &mut |_, _, _| {}, &nocancel(),
        )
        .unwrap();
        assert!(rep.deliveries[0].result.is_err());
        assert!(!rep.original_deleted && src2.exists());
        assert!(rep.local_copy.as_ref().unwrap().exists());

        // postaláda nélküli címzett: nincs kézbesítés, a fájl helyben marad
        let carol = new_identity_only(root.path(), "carol");
        let (cc, _) = add_contact(&alice, own_public_bundle(&carol).unwrap(), "Carol").unwrap();
        let rep = send_via_server(
            &src2, &alice, PW, &[cc], true, "Alice", false, &mut |_, _, _| {}, &nocancel(),
        )
        .unwrap();
        assert_eq!(rep.without_mailbox, vec!["Carol".to_string()]);
        assert!(rep.local_copy.is_some());
    }

    fn new_identity_only(root: &Path, name: &str) -> PathBuf {
        let dev = root.join(name);
        generate_device_identity(&dev, PW).unwrap();
        dev
    }

    #[test]
    fn older_invite_cannot_roll_back_a_contact_mailbox() {
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let env = Env::new(|_| {});
        let root = tempfile::tempdir().unwrap();
        let alice = new_user(&env, root.path(), "alice");
        let bob = new_user(&env, root.path(), "bob");
        let first = root.path().join("b1.2binvite");
        let second = root.path().join("b2.2binvite");
        create_invite_with_server(&bob, PW, "Bob", &first, "1").unwrap();
        std::thread::sleep(Duration::from_millis(1200));
        create_invite_with_server(&bob, PW, "Bob", &second, "2").unwrap();
        let token_of = |c: &Contact| c.mailbox.as_ref().unwrap().upload_token_b64.clone();
        let (c1, _) = import_invite(&alice, &first, None).unwrap();
        let (c2, created) = import_invite(&alice, &second, None).unwrap();
        assert!(!created);
        assert_ne!(token_of(&c1), token_of(&c2)); // az újabb meghívó frissít
        let (c3, _) = import_invite(&alice, &first, None).unwrap();
        assert_eq!(token_of(&c3), token_of(&c2)); // a régi nem írja vissza
        // és az 1. fázisú (postaláda nélküli) meghívó sem törli a postaládát
        let plain = root.path().join("plain.2binvite");
        export_invite(&bob, PW, "Bob", &plain).unwrap();
        let (c4, _) = import_invite(&alice, &plain, None).unwrap();
        assert_eq!(token_of(&c4), token_of(&c2));
    }

    // ── 3. fázis: prekey-ek a szerveren, előre titkos küldés ──

    fn fake_prekey() -> PrekeyPublic {
        PrekeyPublic {
            id: random_hex_id(),
            x25519_b64: B64.encode([7u8; PREKEY_X25519_LEN]),
            ml_kem_b64: B64.encode(vec![9u8; PREKEY_ML_KEM_EK_LEN]),
            created_unix: now_secs(),
            sig_ed25519_b64: B64.encode([1u8; PREKEY_ED_SIG_LEN]),
            sig_ml_dsa_b64: B64.encode(vec![2u8; PREKEY_ML_DSA_SIG_LEN]),
        }
    }

    #[test]
    fn server_prekey_store_rules() {
        let env = Env::new(|s| {
            s.max_prekeys = 12;
            s.token_prekeys_per_day = 5;
        });
        let (p1, mak1) = env.mailbox();
        let (p2, mak2) = env.mailbox();
        let (mr1, tok1) = env.mailbox_ref(&p1, &mak1);
        let mut owner = Inbox::open_with(p1.clone(), &mak1).unwrap();
        assert_eq!(owner.prekey_count().unwrap(), 0);
        // üres tárból nem adható ki prekey
        assert!(fetch_prekey(&mr1).unwrap().is_none());

        // feltöltés és számlálás
        let list: Vec<PrekeyPublic> = (0..10).map(|_| fake_prekey()).collect();
        assert_eq!(owner.put_prekeys(&list).unwrap(), 10);
        assert_eq!(owner.prekey_count().unwrap(), 10);
        // duplikáció és a tárolási korlát elutasítva
        assert!(owner.put_prekeys(&[list[0].clone()]).is_err());
        assert!(owner.put_prekeys(&[fake_prekey(), fake_prekey(), fake_prekey()]).is_err());
        assert_eq!(owner.prekey_count().unwrap(), 10);
        // hibás alakú, ismétlődő azonosítójú, jövőbeli és túl nagy kötegek
        let mut bad = fake_prekey();
        bad.ml_kem_b64 = B64.encode([0u8; 10]);
        assert!(owner.put_prekeys(&[bad]).is_err());
        let mut bad = fake_prekey();
        bad.id = "../../etc/passwd".into();
        assert!(owner.put_prekeys(&[bad]).is_err());
        let mut future = fake_prekey();
        future.created_unix = now_secs() + 10 * 24 * 3600;
        assert!(owner.put_prekeys(&[future]).is_err());
        let dup = fake_prekey();
        assert!(owner.put_prekeys(&[dup.clone(), dup]).is_err());
        assert_eq!(owner.prekey_count().unwrap(), 10);
        assert!(owner.put_prekeys(&[]).is_err());

        // kikérés: minden prekey legfeljebb egyszer jön ki, a szerver törli
        let mut got = std::collections::HashSet::new();
        for _ in 0..5 {
            let p = fetch_prekey(&mr1).unwrap().expect("prekey");
            assert!(list.iter().any(|l| *l == p), "returned prekey must be an unmodified stored one");
            assert!(got.insert(p.id));
        }
        assert_eq!(owner.prekey_count().unwrap(), 5);
        // a napi token-kvóta (5) elfogyott
        assert!(fetch_prekey(&mr1).is_err());
        assert_eq!(owner.prekey_count().unwrap(), 5);

        // idegen postaláda, hamis és visszavont token nem kérhet ki prekey-t
        let mut foreign = mr1.clone();
        foreign.mailbox_id = p2.mailbox_id.clone();
        assert!(fetch_prekey(&foreign).is_err());
        let mut wrong = mr1.clone();
        wrong.upload_token_b64 = encode_b64url(&new_token());
        assert!(fetch_prekey(&wrong).is_err());
        owner.revoke_upload_token(&tok1).unwrap();
        assert!(fetch_prekey(&mr1).is_err());
        assert_eq!(owner.prekey_count().unwrap(), 5);
        // a másik postaláda tulajdonosa nem látja és nem törölheti
        let mut other = Inbox::open_with(p2, &mak2).unwrap();
        assert_eq!(other.prekey_count().unwrap(), 0);
        other.clear_prekeys().unwrap();
        assert_eq!(owner.prekey_count().unwrap(), 5);
        // törlés
        owner.clear_prekeys().unwrap();
        assert_eq!(owner.prekey_count().unwrap(), 0);
    }

    #[test]
    fn concurrent_prekey_fetches_never_return_the_same_prekey() {
        let env = Env::new(|s| s.token_prekeys_per_day = 1000);
        let (p, mak) = env.mailbox();
        let mut owner = Inbox::open_with(p.clone(), &mak).unwrap();
        let list: Vec<PrekeyPublic> = (0..40).map(|_| fake_prekey()).collect();
        owner.put_prekeys(&list).unwrap();
        // 8 külön token (külön feladó), egyszerre
        let refs: Vec<MailboxRef> = (0..8).map(|_| env.mailbox_ref(&p, &mak).0).collect();
        let handles: Vec<_> = refs
            .into_iter()
            .map(|mr| {
                std::thread::spawn(move || {
                    let mut ids = Vec::new();
                    while let Ok(Some(pk)) = fetch_prekey(&mr) {
                        ids.push(pk.id);
                    }
                    ids
                })
            })
            .collect();
        let mut all = Vec::new();
        for h in handles {
            all.extend(h.join().unwrap());
        }
        let unique: std::collections::HashSet<_> = all.iter().cloned().collect();
        assert_eq!(all.len(), 40, "every stored prekey is handed out once");
        assert_eq!(unique.len(), 40, "no prekey was handed out twice");
        assert_eq!(owner.prekey_count().unwrap(), 0);
    }

    #[test]
    fn expired_prekeys_are_swept_and_never_handed_out() {
        let env = Env::new(|s| s.prekey_retention_secs = 1);
        let (p, mak) = env.mailbox();
        let (mr, _) = env.mailbox_ref(&p, &mak);
        let mut owner = Inbox::open_with(p, &mak).unwrap();
        owner.put_prekeys(&[fake_prekey(), fake_prekey()]).unwrap();
        std::thread::sleep(Duration::from_millis(2500));
        assert!(fetch_prekey(&mr).unwrap().is_none());
    }

    #[test]
    fn forward_secret_send_end_to_end() {
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let env = Env::new(|_| {});
        let root = tempfile::tempdir().unwrap();
        let alice = new_user(&env, root.path(), "alice");
        let bob = new_user(&env, root.path(), "bob");
        let inv_b = root.path().join("bob.2binvite");
        let inv_a = root.path().join("alice.2binvite");
        create_invite_with_server(&bob, PW, "Bob", &inv_b, "Alice-nek").unwrap();
        create_invite_with_server(&alice, PW, "Alice", &inv_a, "Bob-nak").unwrap();
        import_invite(&alice, &inv_b, None).unwrap();
        import_invite(&bob, &inv_a, None).unwrap();
        let contacts = load_contacts(&alice).unwrap();

        // Bob még nem töltött fel prekey-t: Required esetén nem megy ki a fájl
        let plain = payload(2 * 1024 * 1024 + 3);
        let src = root.path().join("a.bin");
        fs::write(&src, &plain).unwrap();
        let send = |fs_policy: ForwardSecrecy, include_self: bool, delete: bool| {
            send_via_server_opts(
                &src, &alice, PW, &contacts, include_self, "Alice", delete, fs_policy,
                &mut |_, _, _| {}, &nocancel(),
            )
            .unwrap()
        };
        let rep = send(ForwardSecrecy::Required, true, true);
        assert!(rep.deliveries[0].result.is_err());
        assert_eq!(rep.skipped_no_prekey, vec!["Bob".to_string()]);
        assert!(src.exists() && !rep.original_deleted && rep.local_copy.is_none());
        assert!(Inbox::open(&bob).unwrap().list().unwrap().is_empty());

        // Preferred: tartós kulcsra (v6) esik vissza, ezt jelzi is
        let rep = send(ForwardSecrecy::Preferred, true, false);
        assert!(rep.deliveries[0].result.is_ok() && !rep.deliveries[0].forward_secret);
        let mut inbox = Inbox::open(&bob).unwrap();
        let l = inbox.list().unwrap();
        assert_eq!(l.len(), 1);
        let f6 = root.path().join("v6.2brecip");
        inbox.download(&l[0], &f6, &mut |_, _| {}, &nocancel()).unwrap();
        assert_eq!(peek_file_version(&f6).unwrap(), 6);
        inbox.delete(&l[0].fid).unwrap();

        // Bob prekey-t tölt fel (csak kevés esetén), másodszorra már nem kell
        assert_eq!(replenish_prekeys(&bob, PW).unwrap(), PREKEY_BATCH);
        assert_eq!(replenish_prekeys(&bob, PW).unwrap(), 0);
        assert_eq!(Inbox::open(&bob).unwrap().prekey_count().unwrap(), PREKEY_BATCH);
        assert_eq!(local_prekey_count(&bob), PREKEY_BATCH);

        // Required küldés: v7, a saját példány nem készül, az eredeti törölhető
        let rep = send(ForwardSecrecy::Required, true, true);
        assert!(rep.deliveries[0].result.is_ok() && rep.deliveries[0].forward_secret);
        assert!(rep.skipped_no_prekey.is_empty() && rep.original_deleted && !src.exists());
        assert_eq!(fs::read_dir(alice.join("outbox")).unwrap().count(), 0);
        assert_eq!(Inbox::open(&bob).unwrap().prekey_count().unwrap(), PREKEY_BATCH - 1);

        let mut inbox = Inbox::open(&bob).unwrap();
        let l = inbox.list().unwrap();
        assert_eq!(l.len(), 1);
        let got = root.path().join("v7.2brecip");
        inbox.download(&l[0], &got, &mut |_, _| {}, &nocancel()).unwrap();
        assert_eq!(peek_file_version(&got).unwrap(), 7);
        // Alice (a feladó) a saját küldött fájlját már nem tudja megnyitni
        let for_alice = root.path().join("for-alice.2brecip");
        fs::copy(&got, &for_alice).unwrap();
        assert!(decrypt_v6(&for_alice, &alice, PW, SenderPolicy::AcceptUnknown).is_err());

        let d1 = root.path().join("d1");
        fs::create_dir_all(&d1).unwrap();
        let in1 = d1.join("v7.2brecip");
        fs::copy(&got, &in1).unwrap();
        let out = decrypt_v6(&in1, &bob, PW, SenderPolicy::ContactsOnly).unwrap();
        assert!(out.forward_secret && out.key_erased);
        assert_eq!(fs::read(&out.path).unwrap(), plain);
        assert_eq!(local_prekey_count(&bob), PREKEY_BATCH - 1);
        // a szerveren maradt példány sem nyitható meg újra (a kulcs elveszett)
        let d2 = root.path().join("d2");
        fs::create_dir_all(&d2).unwrap();
        let in2 = d2.join("v7.2brecip");
        fs::copy(&got, &in2).unwrap();
        assert!(decrypt_v6(&in2, &bob, PW, SenderPolicy::ContactsOnly).is_err());
        inbox.delete(&l[0].fid).unwrap();
    }

    #[test]
    fn phase2_config_without_prekey_settings_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("srv");
        server::init(&data, "127.0.0.1:0", "127.0.0.1:7443", None).unwrap();
        let mut v: serde_json::Value =
            serde_json::from_slice(&fs::read(data.join("config.json")).unwrap()).unwrap();
        let o = v.as_object_mut().unwrap();
        for k in ["max_prekeys", "token_prekeys_per_day", "prekey_retention_secs"] {
            assert!(o.remove(k).is_some(), "{k} should be a setting");
        }
        fs::write(data.join("config.json"), serde_json::to_vec(&v).unwrap()).unwrap();
        let s = server::load_settings(&data).unwrap();
        assert_eq!(s.max_prekeys, 200);
        assert_eq!(s.token_prekeys_per_day, 50);
    }

    // ── 4. fázis: az audit javításai ──

    #[test]
    fn mailbox_file_cap_keeps_list_usable() {
        let env = Env::new(|s| {
            s.max_files_per_mailbox = 30;
            s.token_files_per_day = 1000;
        });
        let (p, mak) = env.mailbox();
        let (mr, _) = env.mailbox_ref(&p, &mak);
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..30 {
            upload(&mr, tmp.path(), format!("f{i}").as_bytes()).unwrap();
        }
        // a 31. már nem fér be, és ez nem rontja el a listázást
        assert!(upload(&mr, tmp.path(), b"one too many").is_err());
        let mut owner = Inbox::open_with(p.clone(), &mak).unwrap();
        let list = owner.list().unwrap();
        assert_eq!(list.len(), 30);
        // törlés után újra lehet feltölteni
        owner.delete(&list[0].fid).unwrap();
        upload(&mr, tmp.path(), b"fits again").unwrap();
    }

    #[test]
    fn list_response_is_clipped_to_one_frame_with_a_large_old_config() {
        // egy régi (túl nagy korlátú) beállítás mellett sem romlik el a listázás
        let env = Env::new(|s| {
            s.max_files_per_mailbox = 1000;
            s.token_files_per_day = 1000;
        });
        let (p, mak) = env.mailbox();
        let (mr, _) = env.mailbox_ref(&p, &mak);
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..230 {
            upload(&mr, tmp.path(), format!("g{i}").as_bytes()).unwrap();
        }
        let mut owner = Inbox::open_with(p, &mak).unwrap();
        let list = owner.list().expect("List must not fail even with hundreds of files");
        assert!(!list.is_empty() && list.len() < 230, "clipped to a frame: {}", list.len());
        // a megjelenő rész törölhető, utána a következők is látszanak: végül mind elérhető
        let mut total = 0;
        loop {
            let l = owner.list().unwrap();
            if l.is_empty() {
                break;
            }
            for f in &l {
                owner.delete(&f.fid).unwrap();
            }
            total += l.len();
        }
        assert_eq!(total, 230);
    }

    #[test]
    fn per_ip_connection_cap_and_handshake_deadline() {
        let env = Env::new(|s| s.max_connections_per_ip = 3);
        let addr = env.addr();
        // három „csorgó" nyers kapcsolat foglalja a helyeket
        let held: Vec<std::net::TcpStream> = (0..3)
            .map(|_| std::net::TcpStream::connect(&addr).unwrap())
            .collect();
        std::thread::sleep(Duration::from_millis(300));
        // a negyedik (érvényes kliens) nem kap helyet
        assert!(Conn::open(&addr, &env.pins()).is_err());
        // a kézfogási határidő (10 s) letelte után a szerver lezárja a csorgókat,
        // a hely felszabadul
        std::thread::sleep(Duration::from_secs(12));
        let mut buf = [0u8; 1];
        for mut s in held {
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            // a lezárt szerver oldal: EOF (0) vagy hiba, de nem „még él"
            let r = std::io::Read::read(&mut s, &mut buf);
            assert!(matches!(r, Ok(0) | Err(_)));
        }
        std::thread::sleep(Duration::from_millis(300));
        Conn::open(&addr, &env.pins()).unwrap().ping().unwrap();
    }

    #[test]
    fn slow_request_frame_is_cut_off_by_the_deadline() {
        let env = Env::new(|_| {});
        let mut c = Conn::open(&env.addr(), &env.pins()).unwrap();
        // kérés-keret fele, majd csend: a szerver 60 s-nál zárja a kapcsolatot; a teszt
        // csak azt ellenőrzi, hogy egy félkész keret után a szerver többi kapcsolata él
        use std::io::Write;
        c.tls.write_all(&[0, 0, 0]).unwrap();
        c.tls.flush().unwrap();
        let mut other = Conn::open(&env.addr(), &env.pins()).unwrap();
        other.ping().unwrap();
    }

    #[test]
    fn hostile_file_descriptions_from_a_server_are_dropped() {
        let ok = FileInfo { fid: random_hex_id(), size: PART_SIZE + 1, parts: 2, received_unix: 1 };
        assert!(file_info_is_sane(&ok));
        let mut bad = ok.clone();
        bad.fid = "é".into();
        assert!(!file_info_is_sane(&bad));
        let mut bad = ok.clone();
        bad.fid = "abc".into();
        assert!(!file_info_is_sane(&bad));
        let mut bad = ok.clone();
        bad.parts = 1; // nem egyezik a mérettel
        assert!(!file_info_is_sane(&bad));
        let mut bad = ok.clone();
        bad.size = 0;
        assert!(!file_info_is_sane(&bad));
        let mut bad = ok.clone();
        bad.parts = MAX_PARTS + 1;
        bad.size = PART_SIZE * (MAX_PARTS + 1);
        assert!(!file_info_is_sane(&bad));
        let mut bad = ok.clone();
        bad.size = u64::MAX;
        assert!(!file_info_is_sane(&bad));
    }

    /// Véletlen, de jól formált és hibás keretek az élő szervernek: a szerver egyik sem
    /// dönti el, a végén a normál forgalom változatlanul működik.
    #[test]
    fn live_server_survives_random_garbage_frames() {
        use std::io::Write;
        let env = Env::new(|_| {});
        let (p, mak) = env.mailbox();
        let (mr, _) = env.mailbox_ref(&p, &mak);
        let mut rng = crate::proto::tests::Xorshift(0x5EED_u64);
        let mid = p.mailbox_id.clone();
        let tok = mr.upload_token_b64.clone();
        let templates: Vec<String> = vec![
            r#"{"op":"ping"}"#.into(),
            r#"{"op":"list"}"#.into(),
            format!(r#"{{"op":"fetch_prekey","mailbox_id":"{mid}","token_b64":"{tok}"}}"#),
            format!(r#"{{"op":"upload_begin","mailbox_id":"{mid}","token_b64":"{tok}","total_len":10}}"#),
            r#"{"op":"put_prekeys"}"#.into(),
            r#"{"op":"auth_begin","mailbox_id":"00000000000000000000000000000000"}"#.into(),
        ];
        for _ in 0..150 {
            let Ok(mut c) = Conn::open(&env.addr(), &env.pins()) else { continue };
            let json = if rng.below(3) == 0 {
                let n = rng.below(80);
                rng.bytes(n)
            } else {
                let i = rng.below(templates.len());
                rng.mutate(templates[i].as_bytes())
            };
            let mut frame = Vec::new();
            let declared = if rng.below(5) == 0 { rng.next() as u32 } else { json.len() as u32 };
            frame.extend_from_slice(&declared.to_be_bytes());
            frame.extend_from_slice(&json);
            let body_len: u64 = match rng.below(4) {
                0 => rng.next(),
                1 => rng.below(100) as u64,
                _ => 0,
            };
            frame.extend_from_slice(&body_len.to_be_bytes());
            let tn = rng.below(32);
            let tail = rng.bytes(tn);
            frame.extend_from_slice(&tail);
            let _ = c.tls.write_all(&frame);
            let _ = c.tls.flush();
            // a választ nem várjuk meg: a szerver feladata, hogy ne dőljön el
        }
        // a szerver él, a normál forgalom működik, a prekey-tár nem sérült. A hibás
        // belépések miatti átmeneti IP-tiltást (ez a kívánt viselkedés) feloldjuk.
        std::thread::sleep(Duration::from_millis(300));
        env.srv.as_ref().unwrap().state().reset_throttle();
        let mut owner = Inbox::open_with(p, &mak).unwrap();
        owner.list().unwrap();
        owner.prekey_count().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        upload(&mr, tmp.path(), b"still works").unwrap();
    }

    // ───────────── Vállalati mód, 2. fázis: cégkulcs, jóváhagyás, könyvtár, tagsági küldés ─────────────

    const ORG_PW: &[u8] = b"org admin password, long enough 9";

    /// Identitás kulcstár nélkül: érvényes publikus csomag és a hozzá tartozó aláíró.
    fn fake_identity() -> (PublicBundle, crate::sharing::HybridSigner) {
        let seeds = crate::sharing::generate_signing_seeds();
        let pubs = crate::sharing::signing_public_from_seeds(seeds.as_ref()).unwrap();
        let x = StaticSecret::random_from_rng(OsRng);
        let dk = DecapsulationKey768::generate();
        let ek = dk.encapsulation_key().clone();
        (
            PublicBundle {
                x25519_b64: B64.encode(PublicKey::from(&x).as_bytes()),
                ml_kem_b64: B64.encode(ek.to_bytes().as_slice()),
                ed25519_b64: B64.encode(&pubs.ed25519),
                ml_dsa_b64: B64.encode(&pubs.ml_dsa),
            },
            crate::sharing::HybridSigner::from_seeds(seeds.as_ref()).unwrap(),
        )
    }

    fn claim_for(mid: &str, b: &PublicBundle, signer: &crate::sharing::HybridSigner) -> crate::org::IdentityClaim {
        let created = now_secs();
        let (ed, dsa) = signer.sign(&crate::org::claim_message(mid, b, created)).unwrap();
        crate::org::IdentityClaim {
            mailbox_id: mid.to_string(),
            bundle: b.clone(),
            created_unix: created,
            sig_ed25519_b64: B64.encode(ed),
            sig_ml_dsa_b64: B64.encode(dsa),
        }
    }

    impl Env {
        /// Postaláda egy dolgozói (céges) kóddal, kulcstár nélkül.
        fn enroll_code(&self, code: &str) -> (ServerProfile, EdSigningKey) {
            let c = ServerCode::decode(code).unwrap();
            let mut seed = [0u8; 32];
            OsRng.fill_bytes(&mut seed);
            let mak = EdSigningKey::from_bytes(&seed);
            let r = Conn::open(&self.addr(), &self.pins())
                .unwrap()
                .call(&Request::Enroll {
                    token_b64: c.enroll_token_b64,
                    mak_pub_b64: B64.encode(mak.verifying_key().to_bytes()),
                })
                .unwrap();
            let profile = ServerProfile {
                version: 1,
                addr: self.addr(),
                pins: self.pins(),
                mailbox_id: r.mailbox_id.unwrap(),
                protection_mode: String::new(),
                mak_protected_b64: String::new(),
                enrolled_unix: 0,
                org_fp: c.org_fp,
            };
            (profile, mak)
        }
    }

    fn submit(p: &ServerProfile, mak: &EdSigningKey, claim: &crate::org::IdentityClaim) -> Result<Response> {
        let mut inbox = Inbox::open_with(p.clone(), mak)?;
        inbox.conn.call_with_body(&Request::SubmitIdentity {}, &serde_json::to_vec(claim).unwrap())
    }

    fn fetch_dir_since(p: &ServerProfile, mak: &EdSigningKey, since: u64) -> Result<(Option<u64>, Vec<u8>)> {
        let mut inbox = Inbox::open_with(p.clone(), mak)?;
        let (resp, len) = inbox.conn.call_raw(&Request::DirSnapshot { since }, &[])?;
        let resp = check_ok(resp)?;
        Ok((resp.dir_version, read_body(&mut inbox.conn.tls, len, crate::org::MAX_DIRECTORY_BYTES)?))
    }

    fn fetch_dir(p: &ServerProfile, mak: &EdSigningKey) -> Result<Vec<u8>> {
        fetch_dir_since(p, mak, 0).map(|(_, b)| b)
    }

    fn call_body(p: &ServerProfile, mak: &EdSigningKey, req: &Request) -> Result<Vec<u8>> {
        let mut inbox = Inbox::open_with(p.clone(), mak)?;
        let (resp, len) = inbox.conn.call_raw(req, &[])?;
        check_ok(resp)?;
        read_body(&mut inbox.conn.tls, len, crate::org::MAX_DIRECTORY_BYTES)
    }

    fn anchor_for(fp: &str) -> crate::org::TrustAnchor {
        crate::org::TrustAnchor { org_id: None, roots: vec![fp.to_string()] }
    }

    fn member_ref(p: &ServerProfile) -> MailboxRef {
        MailboxRef {
            addr: p.addr.clone(),
            pins: p.pins.clone(),
            mailbox_id: p.mailbox_id.clone(),
            upload_token_b64: MEMBER_TOKEN.to_string(),
            member: true,
        }
    }

    fn upload_as(mr: &MailboxRef, auth: Option<&MemberAuth>, dir: &Path, data: &[u8]) -> Result<String> {
        let f = dir.join(format!("up-{}.bin", random_hex_id()));
        fs::write(&f, data).unwrap();
        upload_file_as(mr, auth, &f, &mut |_, _| {}, &nocancel())
    }

    #[test]
    fn org_claims_approval_certs_revocations_and_member_uploads() {
        use crate::server::org::{self as sorg, DeviceState};
        use crate::server::staff;
        let env = Env::new(|_| {});
        let data = env.data.clone();
        // Cégkulcs nélkül a dolgozói kód 1-es, cégkulccsal 2-es, a cégkulcs ujjlenyomatával.
        let (_, plain) = staff::add_staff(&data, "Early Bird", 3600).unwrap();
        assert!(ServerCode::decode(&plain).unwrap().org_fp.is_none());
        let org_fp = sorg::init_org(&data, ORG_PW).unwrap();
        assert!(sorg::init_org(&data, ORG_PW).is_err(), "never overwrites the org key");
        let (_, code_a) = staff::add_staff(&data, "Kiss Anna", 3600).unwrap();
        let (_, code_b) = staff::add_staff(&data, "Nagy Béla", 3600).unwrap();
        assert_eq!(ServerCode::decode(&code_a).unwrap().org_fp.as_deref(), Some(org_fp.as_str()));
        // a sima (nem dolgozói) kód nem hordoz cégkulcsot
        let anon = server::create_enroll_code(&data, 600).unwrap();
        assert!(ServerCode::decode(&anon).unwrap().org_fp.is_none());

        let (pa, mak_a) = env.enroll_code(&code_a);
        let (pb, mak_b) = env.enroll_code(&code_b);
        let (outsider, mak_o) = env.mailbox();
        let (ba, sa) = fake_identity();
        let (bb, sb) = fake_identity();

        // OrgInfo: a dolgozó megkapja a gyökérkulcsot (1. fázisú átálláshoz), kívülálló nem.
        let public: crate::org::OrgPublicKey =
            serde_json::from_slice(&call_body(&pa, &mak_a, &Request::OrgInfo {}).unwrap()).unwrap();
        assert_eq!(public.fingerprint().unwrap(), org_fp);
        assert!(call_body(&outsider, &mak_o, &Request::OrgInfo {}).is_err());

        // Igénylés: csak a saját postaládára, érvényes aláírással, dolgozótól.
        assert!(submit(&pa, &mak_a, &claim_for(&pb.mailbox_id, &ba, &sa)).is_err());
        let mut forged = claim_for(&pa.mailbox_id, &ba, &sa);
        forged.bundle = bb.clone();
        assert!(submit(&pa, &mak_a, &forged).is_err());
        assert!(submit(&outsider, &mak_o, &claim_for(&outsider.mailbox_id, &ba, &sa)).is_err());
        submit(&pa, &mak_a, &claim_for(&pa.mailbox_id, &ba, &sa)).unwrap();

        let devs = sorg::list_devices(&data).unwrap();
        let anna = devs.iter().find(|d| d.name == "Kiss Anna").unwrap().clone();
        assert_eq!(anna.state, DeviceState::Pending);
        assert_eq!(anna.fingerprint.as_deref(), Some(ba.fingerprint().unwrap().as_str()));
        assert_eq!(devs.iter().find(|d| d.name == "Nagy Béla").unwrap().state, DeviceState::NoIdentity);

        // Jóváhagyás: rossz jelszó, más ujjlenyomat elutasítva.
        assert!(sorg::approve_device(&data, b"wrong password here!", &pa.mailbox_id, anna.fingerprint.as_ref().unwrap()).is_err());
        assert!(sorg::approve_device(&data, ORG_PW, &pa.mailbox_id, &bb.fingerprint().unwrap()).is_err());
        assert!(sorg::directory_info(&data).unwrap().is_none());
        let i1 = sorg::approve_device(&data, ORG_PW, &pa.mailbox_id, anna.fingerprint.as_ref().unwrap()).unwrap();
        assert_eq!(i1.entries, 1);
        submit(&pb, &mak_b, &claim_for(&pb.mailbox_id, &bb, &sb)).unwrap();
        assert_eq!(sorg::directory_info(&data).unwrap().unwrap().pending.len(), 0, "pending approval is not a pending signature");
        let i2 = sorg::approve_device(&data, ORG_PW, &pb.mailbox_id, &bb.fingerprint().unwrap()).unwrap();
        assert!(i2.version > i1.version && i2.entries == 2);
        assert!(sorg::directory_info(&data).unwrap().unwrap().up_to_date());
        // Annának a tanúsítványa nem lett újra kiadva (ugyanaz a sorszám), Bélának új van.
        let certs = sorg::list_certs(&data).unwrap();
        assert_eq!(certs.len(), 2);
        let anna_cert = certs.iter().find(|c| c.device_id == pa.mailbox_id).unwrap().clone();
        assert_eq!(anna_cert.display_name, "Kiss Anna");
        assert!(anna_cert.not_after > now_secs() + 360 * 24 * 3600, "12-month certificate");
        let i2b = sorg::publish_directory(&data, ORG_PW).unwrap();
        assert!(i2b.version > i2.version);
        let again = sorg::list_certs(&data).unwrap();
        assert_eq!(again.iter().find(|c| c.device_id == pa.mailbox_id).unwrap().serial, anna_cert.serial);
        assert!(sorg::list_revocations(&data).unwrap().is_empty());

        // Pillanatkép: a dolgozók megkapják és ellenőrizhetik, kívülálló nem; nincs változásnál
        // test nélküli válasz.
        let (ver, bytes) = fetch_dir_since(&pa, &mak_a, 0).unwrap();
        let v = crate::org::verify_snapshot(&bytes, &anchor_for(&org_fp), now_secs()).unwrap();
        assert_eq!((v.certs.len(), ver), (2, Some(v.body.version)));
        let (ver2, empty) = fetch_dir_since(&pa, &mak_a, v.body.version).unwrap();
        assert!(empty.is_empty() && ver2 == Some(v.body.version));
        assert!(fetch_dir(&outsider, &mak_o).is_err());
        // DirGet: egy dolgozó tanúsítványai külön, ellenőrizhetően.
        let bela = staff::find_staff(&data, "Béla").unwrap();
        let got: Vec<crate::org::SignedCert> =
            serde_json::from_slice(&call_body(&pa, &mak_a, &Request::DirGet { staff_id: bela.id.clone() }).unwrap()).unwrap();
        assert_eq!(got.len(), 1);
        let c = crate::org::verify_cert(&got[0], &v.body.roots, &org_fp, now_secs(), &v.revoked_serials()).unwrap();
        assert_eq!(c.fingerprint, bb.fingerprint().unwrap());
        assert!(call_body(&pa, &mak_a, &Request::DirGet { staff_id: "zz".into() }).is_err());

        // Tagsági feltöltés: Anna → Béla a saját belépésével; belépés nélkül, kívülállóként nem.
        let tmp = tempfile::tempdir().unwrap();
        let auth_a = MemberAuth { profile: pa.clone(), mak: EdSigningKey::from_bytes(&mak_a.to_bytes()) };
        let auth_o = MemberAuth { profile: outsider.clone(), mak: EdSigningKey::from_bytes(&mak_o.to_bytes()) };
        upload_as(&member_ref(&pb), Some(&auth_a), tmp.path(), b"hello colleague").unwrap();
        assert_eq!(Inbox::open_with(pb.clone(), &mak_b).unwrap().list().unwrap().len(), 1);
        assert!(upload_as(&member_ref(&pb), None, tmp.path(), b"x").is_err());
        env.srv.as_ref().unwrap().state().reset_throttle();
        assert!(upload_as(&member_ref(&pb), Some(&auth_o), tmp.path(), b"x").is_err(), "outsider is not a member");
        assert!(upload_as(&member_ref(&outsider), Some(&auth_a), tmp.path(), b"x").is_err(), "target is not a member");
        env.srv.as_ref().unwrap().state().reset_throttle();
        // a tagsági számláló nem jelenik meg a kiadott tokenek között
        assert!(Inbox::open_with(pb.clone(), &mak_b).unwrap().list_tokens().unwrap().is_empty());
        // tagsági hivatkozás tokennel érvénytelen
        let mut bad = member_ref(&pb);
        bad.upload_token_b64 = encode_b64url(&new_token());
        assert!(bad.validate().is_err());

        // Letiltás: a küldés azonnal megszűnik, a pillanatkép „aláírásra vár”, újraaláírás után
        // Béla tanúsítványa a visszavonási listára kerül („disabled” okkal).
        staff::set_disabled(&data, &bela.id, true).unwrap();
        assert!(upload_as(&member_ref(&pb), Some(&auth_a), tmp.path(), b"x").is_err());
        let auth_b = MemberAuth { profile: pb.clone(), mak: EdSigningKey::from_bytes(&mak_b.to_bytes()) };
        assert!(upload_as(&member_ref(&pa), Some(&auth_b), tmp.path(), b"x").is_err());
        env.srv.as_ref().unwrap().state().reset_throttle();
        let info = sorg::directory_info(&data).unwrap().unwrap();
        assert!(!info.up_to_date());
        assert!(info.pending.iter().any(|c| c.name == "Nagy Béla" && c.kind == "revoke: disabled"));
        assert!(sorg::publish_directory(&data, b"wrong password here!").is_err());
        let i3 = sorg::publish_directory(&data, ORG_PW).unwrap();
        assert!(i3.version > i2b.version && i3.entries == 1 && i3.revocations == 1);
        let rev = sorg::list_revocations(&data).unwrap();
        assert_eq!((rev[0].device_id.as_str(), rev[0].reason.as_str()), (pb.mailbox_id.as_str(), "disabled"));

        // Kulcscsere az eszközön: amíg nincs újra jóváhagyva, kimarad (a régi visszavonva).
        let (ba2, sa2) = fake_identity();
        submit(&pa, &mak_a, &claim_for(&pa.mailbox_id, &ba2, &sa2)).unwrap();
        let anna = sorg::list_devices(&data).unwrap().into_iter().find(|d| d.name == "Kiss Anna").unwrap();
        assert_eq!(anna.state, DeviceState::KeyChanged);
        assert!(!sorg::directory_info(&data).unwrap().unwrap().up_to_date());
        let i4 = sorg::publish_directory(&data, ORG_PW).unwrap();
        assert_eq!((i4.entries, i4.revocations), (0, 2));
        assert!(sorg::list_revocations(&data).unwrap().iter().any(|r| r.reason == "key-changed"));
        // újra jóváhagyva: új tanúsítvány, új sorszámmal
        sorg::approve_device(&data, ORG_PW, &pa.mailbox_id, &ba2.fingerprint().unwrap()).unwrap();
        let c2 = sorg::list_certs(&data).unwrap().pop().unwrap();
        assert!(c2.serial > anna_cert.serial && c2.fingerprint == ba2.fingerprint().unwrap());
        // Egy eszköz visszavonása: kikerül, visszavonási ok „revoked”.
        assert!(sorg::revoke_device(&data, b"wrong password here!", &pa.mailbox_id).is_err());
        let i5 = sorg::revoke_device(&data, ORG_PW, &pa.mailbox_id).unwrap();
        assert_eq!(i5.entries, 0);
        assert!(sorg::list_revocations(&data).unwrap().iter().any(|r| r.reason == "revoked" && r.serial == c2.serial));
        assert!(sorg::revoke_device(&data, ORG_PW, &pa.mailbox_id).is_err(), "not approved any more");

        // Sérült cégkulcs-fájl: nincs dolgozói kód és nincs aláírás (fail closed).
        fs::write(data.join("org.key.json"), b"{ broken").unwrap();
        assert!(staff::issue_code(&data, &staff::find_staff(&data, "Anna").unwrap().id, 600).is_err());
        assert!(sorg::publish_directory(&data, ORG_PW).is_err());
    }

    fn policy_get(p: &ServerProfile, mak: &EdSigningKey, since: u64) -> Result<(Option<u64>, Vec<u8>)> {
        let mut inbox = Inbox::open_with(p.clone(), mak)?;
        let (resp, len) = inbox.conn.call_raw(&Request::PolicyGet { since }, &[])?;
        let resp = check_ok(resp)?;
        Ok((resp.policy_version, read_body(&mut inbox.conn.tls, len, crate::org::policy::MAX_POLICY_BYTES)?))
    }

    /// 3c, szerveroldal: `PolicyGet`, a szerver által kényszerített mezők (vendégek, fájlméret,
    /// megőrzés, TOTP-jegy), hamis és visszagörgetett `policy.json`, a könyvtár újraaláírása.
    #[test]
    fn org_policy_get_server_enforcement_forgery_and_rollback() {
        use crate::org::policy::{verify_policy, PolicySettings};
        use crate::server::org as sorg;
        use crate::server::staff;
        let env = Env::new(|s| s.retention_secs = 5 * 24 * 3600);
        let data = env.data.clone();
        let state = env.srv.as_ref().unwrap().state().clone();
        let org_fp = sorg::init_org(&data, ORG_PW).unwrap();
        let (_, code_a) = staff::add_staff(&data, "Kiss Anna", 3600).unwrap();
        let (_, code_b) = staff::add_staff(&data, "Nagy Béla", 3600).unwrap();
        let (pa, mak_a) = env.enroll_code(&code_a);
        let (pb, mak_b) = env.enroll_code(&code_b);
        let (outsider, mak_o) = env.mailbox();
        let (ba, sa) = fake_identity();
        submit(&pa, &mak_a, &claim_for(&pa.mailbox_id, &ba, &sa)).unwrap();
        sorg::approve_device(&data, ORG_PW, &pa.mailbox_id, &ba.fingerprint().unwrap()).unwrap();
        assert!(Conn::open(&env.addr(), &env.pins()).unwrap().server_caps().unwrap().iter().any(|c| c == CAP_POLICY));

        // Házirend nélkül: not_found, és a mostani viselkedés (vendégek, config.json értékei).
        assert!(format!("{:#}", policy_get(&pa, &mak_a, 0).unwrap_err()).contains(E_NOT_FOUND));
        assert!(state.guests_allowed());
        assert_eq!((state.retention_secs(), state.ticket_secs()), (5 * 24 * 3600, crate::totp::SESSION_SECS));
        let (guest, _) = env.mailbox_ref(&pb, &mak_b);
        let tmp = tempfile::tempdir().unwrap();
        upload_as(&guest, None, tmp.path(), b"guest before the policy").unwrap();

        // Kiadás: rossz jelszóval nem, tartományon kívüli értékkel nem.
        let mut st = PolicySettings::initial();
        st.allow_guests = false;
        st.max_file_mb = 1;
        st.retention_days = 30;
        st.totp_every_hours = 2;
        st.max_directory_age_days = 2;
        assert!(sorg::publish_policy(&data, b"wrong password here!", st.clone()).is_err());
        let mut bad = st.clone();
        bad.totp_every_hours = 0;
        assert!(sorg::publish_policy(&data, ORG_PW, bad).is_err());
        let p1 = sorg::publish_policy(&data, ORG_PW, st.clone()).unwrap();
        let p1_bytes = fs::read(data.join("policy.json")).unwrap();
        // a könyvtár is újra lett aláírva, a házirend elavulási idejével (a 0.8.5-ös kliensnek is)
        assert_eq!(sorg::directory_info(&data).unwrap().unwrap().max_age_secs, 2 * 24 * 3600);

        // PolicyGet: dolgozónak az aláírt házirend, ellenőrizhetően; nincs változásnál üres válasz;
        // kívülállónak nem.
        let (ver, bytes) = policy_get(&pa, &mak_a, 0).unwrap();
        let snap = crate::org::verify_snapshot(&fetch_dir(&pa, &mak_a).unwrap(), &anchor_for(&org_fp), now_secs()).unwrap();
        let v = verify_policy(&bytes, &snap.anchor(), now_secs()).unwrap();
        assert_eq!((ver, &v.body.settings), (Some(p1.version), &st));
        let (ver2, empty) = policy_get(&pa, &mak_a, p1.version).unwrap();
        assert!(empty.is_empty() && ver2 == Some(p1.version));
        assert!(policy_get(&outsider, &mak_o, 0).is_err());

        // A szerver kényszerít: vendégfeltöltés és új vendégtoken tiltva (policy_denied), a tagsági
        // feltöltés megy, de legfeljebb 1 MiB; megőrzés: a kisebb (config 5 nap); jegy: 2 óra.
        let e = format!("{:#}", upload_as(&guest, None, tmp.path(), b"guest after").unwrap_err());
        assert!(e.contains(E_POLICY), "{e}");
        assert!(Inbox::open_with(pb.clone(), &mak_b).unwrap().issue_upload_token().is_err());
        let auth_a = MemberAuth { profile: pa.clone(), mak: EdSigningKey::from_bytes(&mak_a.to_bytes()) };
        upload_as(&member_ref(&pb), Some(&auth_a), tmp.path(), b"small member file").unwrap();
        assert!(upload_as(&member_ref(&pb), Some(&auth_a), tmp.path(), &vec![7u8; 2 * 1024 * 1024]).is_err());
        assert_eq!(state.max_file_bytes(), 1024 * 1024);
        assert_eq!(state.retention_secs(), 5 * 24 * 3600, "never above config.json");
        assert_eq!(state.ticket_secs(), 2 * 3600);
        state.reset_throttle();

        // A könyvtár újraaláírása a házirendet is újraaláírja (új változat, ugyanazok a mezők).
        sorg::publish_directory(&data, ORG_PW).unwrap();
        let p2 = sorg::policy_info(&data).unwrap().unwrap();
        assert!(p2.version > p1.version && p2.settings == st && !p2.stale);

        // Lazítás új változattal: a vendégek újra feltölthetnek.
        let mut st3 = st.clone();
        st3.allow_guests = true;
        let p3 = sorg::publish_policy(&data, ORG_PW, st3).unwrap();
        assert!(p3.version > p2.version && state.guests_allowed());
        // Visszagörgetés: a régi (érvényes) fájl visszaírva: a szerver a régebbit nem veszi át.
        fs::write(data.join("policy.json"), &p1_bytes).unwrap();
        assert!(state.guests_allowed(), "rollback ignored");
        // ... és a dolgozó sem kap belőle újat (a változatszám kisebb, mint amit már látott).
        assert!(policy_get(&pa, &mak_a, p3.version).unwrap().1.is_empty());
        // Hibás aláírású (a saját kulccsal aláírt, de utólag módosított) házirend: nem töltődik be.
        let p3_bytes = fs::read(data.join("policy.json")).unwrap();
        let mut tampered: serde_json::Value = serde_json::from_slice(&p3_bytes).unwrap();
        let body = tampered["body"].as_str().unwrap().replace("\"totp_every_hours\":2", "\"totp_every_hours\":72");
        tampered["body"] = body.into();
        fs::write(data.join("policy.json"), serde_json::to_vec(&tampered).unwrap()).unwrap();
        assert_eq!(state.ticket_secs(), 2 * 3600, "tampered policy ignored, last valid kept");
        assert!(sorg::policy_info(&data).is_err());
        assert_eq!(sorg::PolicyCache::default().effective(&data).0, Some(PolicySettings::strict()));
        // Törölt fájl egy érvényes után: az utolsó érvényes marad (nem a „nincs házirend” 12 órája).
        fs::remove_file(data.join("policy.json")).unwrap();
        assert_eq!(state.ticket_secs(), 2 * 3600, "deleted policy: last valid kept");
        assert!(state.guests_allowed());
        fs::write(data.join("policy.json"), &p3_bytes).unwrap();
        assert_eq!(state.ticket_secs(), 2 * 3600);
        // Hamis (idegen kulccsal aláírt) házirend: a szerver nem tölti be, az utolsó érvényes marad.
        let evil = crate::org::unlock_org_key(&crate::org::create_org_key(ORG_PW).unwrap(), ORG_PW).unwrap();
        let mut strict_looking = PolicySettings::initial();
        strict_looking.allow_guests = false;
        let forged = crate::org::policy::sign_policy(
            &evil,
            &crate::org::policy::new_policy_body(&org_fp, p3.version + 10, now_secs(), strict_looking),
        )
        .unwrap();
        fs::write(data.join("policy.json"), &forged).unwrap();
        assert!(state.guests_allowed(), "forged policy ignored, last valid kept");
        assert!(sorg::policy_info(&data).is_err());
        // Érvénytelen fájl, korábbi érvényes nélkül (pl. újraindítás után): szigorú alapérték.
        let fresh = sorg::PolicyCache::default();
        let (eff, msg) = fresh.effective(&data);
        assert_eq!(eff, Some(PolicySettings::strict()));
        assert!(msg.unwrap().contains("strict default"));
        // Eltűnt fájl: az utolsó érvényes marad (nem lazul a „nincs házirend” felé).
        fs::remove_file(data.join("policy.json")).unwrap();
        assert_eq!(fresh.effective(&data).0, Some(PolicySettings::strict()));
        // A szigorú alapérték semmiből nem zár ki: egy érvénytelen házirenddel induló szerver (nincs
        // korábbi érvényes) a vendég- és a tagsági feltöltést is fogadja, a fájlméret a config.json-é.
        fs::write(data.join("policy.json"), &forged).unwrap();
        let srv2 = server::start(&data, Some("127.0.0.1:0")).unwrap();
        let st2 = srv2.state().clone();
        assert!(st2.guests_allowed() && st2.max_file_bytes() == server::load_settings(&data).unwrap().max_file_bytes);
        assert_eq!(st2.retention_secs(), 5 * 24 * 3600);
        let port = srv2.addr.port();
        let mut guest2 = guest.clone();
        guest2.addr = format!("127.0.0.1:{port}");
        let mut bela_member = member_ref(&pb);
        bela_member.addr = guest2.addr.clone();
        let mut pa2 = pa.clone();
        pa2.addr = guest2.addr.clone();
        let auth_a2 = MemberAuth { profile: pa2, mak: EdSigningKey::from_bytes(&mak_a.to_bytes()) };
        upload_as(&guest2, None, tmp.path(), b"guest with a strict server").unwrap();
        upload_as(&bela_member, Some(&auth_a2), tmp.path(), b"member with a strict server").unwrap();
        srv2.stop();
        fs::remove_file(data.join("policy.json")).unwrap();
        // A könyvtár kiadását az érvénytelen házirend nem akasztja meg.
        fs::write(data.join("policy.json"), &forged).unwrap();
        sorg::publish_directory(&data, ORG_PW).unwrap();
        assert_eq!(fs::read(data.join("policy.json")).unwrap(), forged, "invalid policy is not re-signed");

        // Rövidebb megőrzés: az admin előre látja, hány kézbesített üzenet törlődne.
        let (n_now, _) = server::files_expiring_with_retention(&data, 1).unwrap();
        assert_eq!(n_now, 0, "everything is fresh");
        let files_dir = data.join("mailboxes").join(&pb.mailbox_id).join("files");
        let first = fs::read_dir(&files_dir).unwrap().flatten().next().unwrap().path().join("meta.json");
        let mut meta: serde_json::Value = serde_json::from_slice(&fs::read(&first).unwrap()).unwrap();
        meta["committed_unix"] = (now_secs() - 3 * 24 * 3600).into();
        fs::write(&first, serde_json::to_vec(&meta).unwrap()).unwrap();
        let (n, bytes) = server::files_expiring_with_retention(&data, 2).unwrap();
        assert!(n == 1 && bytes > 0, "{n} {bytes}");
        assert_eq!(server::files_expiring_with_retention(&data, 4).unwrap().0, 0);
        // a config.json (5 nap) a felső határ: 30 nap sem tartja meg a 6 naposat
        meta["committed_unix"] = (now_secs() - 6 * 24 * 3600).into();
        fs::write(&first, serde_json::to_vec(&meta).unwrap()).unwrap();
        assert_eq!(server::files_expiring_with_retention(&data, 30).unwrap().0, 1);
    }

    /// 3c, kliensoldal (valódi kulcstárral): szinkron, a kliens által betartott mezők, hamis és
    /// régebbi házirend, szigorú alapérték, „nincs házirend” válasz, `org.json` 1 → 2 migráció.
    #[test]
    fn org_policy_client_sync_rules_forgery_and_migration_with_real_keystore() {
        use crate::org::policy::{FsPolicy, PolicySettings, UnknownSender, UnlockMin};
        use crate::server::org as sorg;
        use crate::server::staff;
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let env = Env::new(|_| {});
        let data = env.data.clone();
        let root = tempfile::tempdir().unwrap();
        let org_fp = sorg::init_org(&data, ORG_PW).unwrap();
        let (_, code_a) = staff::add_staff(&data, "Kiss Anna", 3600).unwrap();
        let (_, code_b) = staff::add_staff(&data, "Nagy Béla", 3600).unwrap();
        let (anna, pa) = join(&env, root.path(), "anna", &code_a);
        let (bela, pb) = join(&env, root.path(), "bela", &code_b);
        for (dev, p) in [(&anna, &pa), (&bela, &pb)] {
            let fp = submit_org_identity(dev, PW).unwrap();
            sorg::approve_device(&data, ORG_PW, &p.mailbox_id, &fp).unwrap();
        }
        crate::ensure_signing_keys(&anna, PW).unwrap();
        crate::pin::set_pin(&anna, PW, "135790").unwrap();

        // Nincs házirend: a szinkron rendben, a beépített viselkedés marad.
        let r = sync_org_directory(&anna).unwrap();
        assert_eq!(r.policy, Ok(PolicySyncReport { supported: true, changed: false, version: 0 }));
        let eff = effective_policy(&anna);
        assert_eq!(eff, EffectivePolicy::default());
        assert!(eff.refuses_unknown_sender(true) && eff.pin_allowed() && eff.send_blocked().is_none());
        assert_eq!(eff.clamp_fs(ForwardSecrecy::Off), ForwardSecrecy::Off);

        // org.json 1 → 2: a 2. fázisú (1-es) állapot betölthető, a következő mentés 2-es.
        let st = load_org_state(&anna).unwrap().unwrap();
        let mut v1 = serde_json::to_value(&st).unwrap();
        v1["version"] = 1.into();
        v1.as_object_mut().unwrap().remove("policy_version");
        let v1 = serde_json::to_vec_pretty(&v1).unwrap();
        write_file_atomic(&org_file(&anna), &v1).unwrap();
        crate::sharing::write_seal(&anna.join(ORG_SEAL_FILE), ORG_SEAL_DOMAIN, &v1).unwrap();
        let migrated = load_org_state(&anna).unwrap().unwrap();
        assert_eq!((migrated.version, migrated.policy_version, migrated.policy.is_none()), (3, 0, true));
        // ellentmondásos állapot (változat házirend nélkül): sérült
        let mut bad = serde_json::to_value(&migrated).unwrap();
        bad["policy_version"] = 5.into();
        let bad = serde_json::to_vec_pretty(&bad).unwrap();
        write_file_atomic(&org_file(&anna), &bad).unwrap();
        crate::sharing::write_seal(&anna.join(ORG_SEAL_FILE), ORG_SEAL_DOMAIN, &bad).unwrap();
        assert!(load_org_state(&anna).is_err());
        // sérült helyi állapot vállalati módban: szigorú alapérték (fail closed, de nem kizáró)
        assert!(effective_policy(&anna).strict);
        save_org_state(&anna, &migrated).unwrap();

        // Házirend: a kliens által betartott mezők.
        let mut st = PolicySettings::initial();
        st.unknown_sender = UnknownSender::Warn;
        st.fs_policy = FsPolicy::Required;
        st.unlock_min = UnlockMin::MasterPassword;
        st.min_client_version = "99.0.0".into();
        st.max_directory_age_days = 2;
        st.autolock_minutes = 3;
        st.secure_delete_original = true;
        let p1 = sorg::publish_policy(&data, ORG_PW, st.clone()).unwrap();
        let p1_bytes = fs::read(data.join("policy.json")).unwrap();
        let r = sync_org_directory(&anna).unwrap();
        assert_eq!(r.policy, Ok(PolicySyncReport { supported: true, changed: true, version: p1.version }));
        let eff = effective_policy(&anna);
        assert_eq!((eff.settings.as_ref(), eff.version, eff.strict, eff.fault.as_ref()), (Some(&st), p1.version, false, None));
        assert!(!eff.refuses_unknown_sender(true));
        assert_eq!(eff.clamp_fs(ForwardSecrecy::Off), ForwardSecrecy::Required);
        assert_eq!(eff.clamp_fs(ForwardSecrecy::Preferred), ForwardSecrecy::Required);
        assert_eq!((eff.autolock_secs(), eff.secure_delete_default()), (Some(180), Some(true)));
        // PIN tiltva: feloldás és beállítás is (a meglévő PIN nem törlődik)
        assert!(!eff.pin_allowed());
        let e = crate::pin::unlock_with_pin(&anna, "135790").unwrap_err();
        assert_eq!(e.downcast_ref::<crate::pin::PinError>(), Some(&crate::pin::PinError::DisabledByPolicy));
        assert!(crate::pin::set_pin(&anna, PW, "246813").is_err());
        assert!(crate::pin::pin_status(&anna).configured);
        // régi kliens: nem küld (fogadni tud)
        let tmp = tempfile::tempdir().unwrap();
        let input = tmp.path().join("a.txt");
        fs::write(&input, b"x").unwrap();
        let contacts = load_contacts(&anna).unwrap();
        let e = format!(
            "{:#}",
            send_via_server_opts(&input, &anna, PW, &contacts, false, "Anna", false, ForwardSecrecy::Off, &mut |_, _, _| {}, &nocancel())
                .unwrap_err()
        );
        assert!(e.contains("99.0.0"), "{e}");
        assert_eq!(Inbox::open(&anna).unwrap().list().unwrap().len(), 0, "receiving still works");
        // elavulás: a házirend 2 napja (a könyvtáré is)
        let state = load_org_state(&anna).unwrap().unwrap();
        let now = now_secs();
        assert!(!state.stale(now) && state.stale(now + 3 * 24 * 3600));
        assert!(!state.effective_policy(now).stale && state.effective_policy(now + 3 * 24 * 3600).stale);

        // Visszajátszás: a régebbi (vagy ugyanaz a) házirend nem fogadható el újként.
        assert!(check_new_policy(&p1_bytes, &state, Some(p1.version), now).is_err());
        let p2 = sorg::publish_directory(&data, ORG_PW).map(|_| sorg::policy_info(&data).unwrap().unwrap()).unwrap();
        let p2_bytes = fs::read(data.join("policy.json")).unwrap();
        assert!(check_new_policy(&p2_bytes, &state, Some(p2.version), now).is_ok());
        assert!(check_new_policy(&p2_bytes, &state, Some(p2.version + 1), now).is_err(), "announced version must match");

        // Rosszindulatú szerver válaszai a teljes kliensúton (elfogadás + mentés): régebbi (visszajátszott)
        // házirend, eltérő bejelentett változat, hibás aláírás, ismeretlen (újabb) formátum. Mind
        // elutasítva, a meglévő házirend marad, a hiba megjegyződik.
        let mut st_a = load_org_state(&anna).unwrap().unwrap();
        assert_eq!(st_a.policy_version, p1.version);
        sync_org_directory(&anna).unwrap().policy.unwrap();
        let mut st_a2 = load_org_state(&anna).unwrap().unwrap();
        assert_eq!(st_a2.policy_version, p2.version);
        assert!(accept_fetched_policy(&anna, &mut st_a2, &p1_bytes, Some(p1.version), now).is_err(), "replayed older policy");
        let mut tampered: serde_json::Value = serde_json::from_slice(&p2_bytes).unwrap();
        let body = tampered["body"].as_str().unwrap().replace("\"autolock_minutes\":3", "\"autolock_minutes\":200");
        tampered["body"] = body.into();
        let tampered = serde_json::to_vec(&tampered).unwrap();
        st_a = load_org_state(&anna).unwrap().unwrap();
        assert!(accept_fetched_policy(&anna, &mut st_a, &tampered, Some(p2.version), now).is_err(), "bad signature");
        let st_now = load_org_state(&anna).unwrap().unwrap();
        assert_eq!((st_now.policy_version, st_now.policy.as_ref().map(|p| &p.settings)), (p2.version, Some(&st)));
        assert!(st_now.policy_fault.is_some());

        // Hamis, újabbnak mondott házirend (a szerver saját kulccsal írta alá).
        let evil = crate::org::unlock_org_key(&crate::org::create_org_key(ORG_PW).unwrap(), ORG_PW).unwrap();
        let mut loose = PolicySettings::initial();
        loose.unlock_min = UnlockMin::Pin;
        loose.min_client_version = "0.0.0".into();
        let forged = crate::org::policy::sign_policy(
            &evil,
            &crate::org::policy::new_policy_body(&org_fp, p2.version + 100, now_secs(), loose),
        )
        .unwrap();
        fs::write(data.join("policy.json"), &forged).unwrap();
        // Anna: a meglévő házirend marad (nem lazul), a hiba látszik.
        let r = sync_org_directory(&anna).unwrap();
        assert!(r.policy.as_ref().unwrap_err().contains("last valid"), "{:?}", r.policy);
        let eff = effective_policy(&anna);
        assert!(eff.fault.is_some() && !eff.strict && eff.settings.as_ref() == Some(&st) && !eff.pin_allowed());
        // Béla: még nincs érvényes házirendje: szigorú alapérték.
        let r = sync_org_directory(&bela).unwrap();
        assert!(r.policy.as_ref().unwrap_err().contains("strict default"), "{:?}", r.policy);
        let eb = effective_policy(&bela);
        assert!(eb.strict && eb.settings == Some(PolicySettings::strict()));
        assert!(eb.refuses_unknown_sender(true) && eb.clamp_fs(ForwardSecrecy::Off) == ForwardSecrecy::Preferred);
        assert!(eb.pin_allowed() && eb.send_blocked().is_none());
        // A szigorú alapérték semmiből nem zár ki, ami eddig működött: fogadás (vendégtokennel is),
        // visszafejtés, mesterjelszós feloldás, PIN beállítása, küldés (előkulcs nélküli címzettnek is).
        crate::ensure_signing_keys(&bela, PW).unwrap();
        let anna_c = load_contacts(&bela).unwrap().into_iter().find(|c| c.label == "Kiss Anna").unwrap();
        let bela_c = load_contacts(&anna).unwrap().into_iter().find(|c| c.label == "Nagy Béla").unwrap();
        let src = tmp.path().join("to-bela.txt");
        fs::write(&src, b"for Bela in strict mode").unwrap();
        let enc = crate::sharing::encrypt_for_contacts(&src, &anna, PW, &[bela_c], false, "Anna", false).unwrap();
        let (_, guest_token) = issue_upload_token(&bela).unwrap();
        let guest = MailboxRef {
            addr: pb.addr.clone(),
            pins: pb.pins.clone(),
            mailbox_id: pb.mailbox_id.clone(),
            upload_token_b64: guest_token,
            member: false,
        };
        upload_file_as(&guest, None, &enc, &mut |_, _| {}, &nocancel()).unwrap();
        let mut inbox = Inbox::open(&bela).unwrap();
        let list = inbox.list().unwrap();
        assert_eq!(list.len(), 1, "receiving works in strict mode");
        let got = tmp.path().join("got.2brecip");
        inbox.download(&list[0], &got, &mut |_, _| {}, &nocancel()).unwrap();
        drop(inbox);
        let out = crate::sharing::decrypt_v6(&got, &bela, PW, SenderPolicy::ContactsOnly).unwrap();
        assert_eq!(fs::read(&out.path).unwrap(), b"for Bela in strict mode");
        crate::pin::set_pin(&bela, PW, "246813").unwrap();
        crate::pin::unlock_with_pin(&bela, "246813").unwrap();
        let rep = send_via_server_opts(&src, &bela, PW, &[anna_c], false, "Béla", false, ForwardSecrecy::Off, &mut |_, _, _| {}, &nocancel())
            .unwrap();
        assert!(rep.deliveries.len() == 1 && rep.deliveries[0].result.is_ok(), "{rep:?}");
        assert!(!rep.deliveries[0].forward_secret, "Off is raised to Preferred; no one-time key: long-term key");
        // A szerver „nincs házirend”-et mond: Annánál a meglévő, Bélánál a szigorú marad.
        fs::remove_file(data.join("policy.json")).unwrap();
        sync_org_directory(&anna).unwrap().policy.unwrap();
        sync_org_directory(&bela).unwrap().policy.unwrap();
        assert_eq!(effective_policy(&anna).settings.as_ref(), Some(&st));
        assert!(effective_policy(&bela).strict);

        // Érvényes, újabb házirend: mindkettőnél elfogadva, a hiba törlődik, a PIN újra megy.
        let mut st3 = st.clone();
        st3.unlock_min = UnlockMin::Pin;
        st3.min_client_version = "0.0.0".into();
        let p3 = sorg::publish_policy(&data, ORG_PW, st3.clone()).unwrap();
        assert!(p3.version > p2.version, "versions only grow, even after policy.json was deleted");
        for dev in [&anna, &bela] {
            assert_eq!(sync_org_directory(dev).unwrap().policy.unwrap().version, p3.version);
            let e = effective_policy(dev);
            assert!(e.fault.is_none() && !e.strict && e.settings.as_ref() == Some(&st3));
        }
        crate::pin::unlock_with_pin(&anna, "135790").unwrap();
        // A céges könyvtár elfelejtése a házirendet is viszi.
        forget_org(&anna).unwrap();
        assert_eq!(effective_policy(&anna), EffectivePolicy::default());
    }

    fn join(env: &Env, root: &Path, tag: &str, code: &str) -> (PathBuf, ServerProfile) {
        // a tesztszerver véletlen porton fut: a kódban lévő címet ahhoz igazítjuk
        let mut c = ServerCode::decode(code).unwrap();
        c.addr = env.addr();
        let code = c.encode().unwrap();
        let dev = root.join(tag);
        generate_device_identity(&dev, PW).unwrap();
        let p = connect_with_server_code(&dev, &code).unwrap();
        (dev, p)
    }

    /// 3e-2: a csoportlista a kliensen (szinkron, hibák, elavulás, `org.json` 2 → 3), a címzettkör
    /// feloldása (letiltott tag kimarad, a saját többi eszköz bent van), a küldés előkulcsokkal egy
    /// kapcsolaton, és a 6.4 négy esete: a küldés a feloldáskor rögzített körnek megy.
    #[test]
    fn org_groups_client_sync_resolution_and_membership_changes_with_real_keystore() {
        use crate::org::groups::{self as gr, OrgGroup};
        use crate::server::org as sorg;
        use crate::server::staff;
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let env = Env::new(|s| s.max_connections_per_ip = 64);
        let data = env.data.clone();
        let root = tempfile::tempdir().unwrap();
        let org_fp = sorg::init_org(&data, ORG_PW).unwrap();
        let mut ids = HashMap::new();
        let mut devs = HashMap::new();
        for (tag, name) in [("anna", "Kiss Anna"), ("bela", "Nagy Béla"), ("cili", "Szabó Cili"), ("dora", "Tóth Dóra")] {
            let (v, code) = staff::add_staff(&data, name, 3600).unwrap();
            ids.insert(tag, v.id.clone());
            devs.insert(tag, join(&env, root.path(), tag, &code));
        }
        let code2 = staff::issue_code(&data, &ids["anna"], 3600).unwrap();
        devs.insert("anna2", join(&env, root.path(), "anna2", &code2));
        for (dev, p) in devs.values() {
            let fp = submit_org_identity(dev, PW).unwrap();
            sorg::approve_device(&data, ORG_PW, &p.mailbox_id, &fp).unwrap();
            crate::ensure_signing_keys(dev, PW).unwrap();
        }
        sorg::publish_directory(&data, ORG_PW).unwrap();
        let dev = |t: &str| devs[t].0.clone();
        let anna = dev("anna");
        let publish = |groups: Vec<OrgGroup>| sorg::publish_groups_with(&data, sorg::OrgKeySource::Server, ORG_PW, groups).unwrap().version;
        let id = |t: &str| ids[t].clone();

        // ── még nincs csoportlista: csoportnak nem lehet küldeni ──
        let r = sync_org_directory(&anna).unwrap();
        assert_eq!(r.groups, Ok(GroupsSyncReport { supported: true, changed: false, version: 0 }));
        assert!(!load_org_groups(&anna).available);
        let e = format!("{:#}", resolve_group(&anna, &random_hex_id()).unwrap_err());
        assert!(e.contains("no valid group list"), "{e}");

        // ── kiadás és szinkron ──
        let fin = OrgGroup { id: random_hex_id(), name: "Pénzügy".into(), members: vec![id("anna"), id("bela"), id("cili"), id("dora")] };
        let jog = OrgGroup { id: random_hex_id(), name: "Jog".into(), members: vec![id("cili")] };
        let g1 = publish(vec![fin.clone(), jog.clone()]);
        let g1_bytes = fs::read(data.join("groups.json")).unwrap();
        let r = sync_org_directory(&anna).unwrap();
        assert_eq!(r.groups, Ok(GroupsSyncReport { supported: true, changed: true, version: g1 }));
        let view = load_org_groups(&anna);
        assert!(view.available && !view.stale && view.fault.is_none());
        assert_eq!((view.version, view.groups.len()), (g1, 2));
        // a változatlan lista újra: nincs változás
        assert_eq!(sync_org_directory(&anna).unwrap().groups, Ok(GroupsSyncReport { supported: true, changed: false, version: g1 }));

        // ── feloldás: tagok, a saját másik eszköz, a változatok ──
        let st = load_org_state(&anna).unwrap().unwrap();
        let res = resolve_group(&anna, &fin.id).unwrap();
        let names: Vec<(String, usize)> = res.members.iter().map(|m| (m.name.clone(), m.devices)).collect();
        assert_eq!(names, vec![("Nagy Béla".into(), 1), ("Szabó Cili".into(), 1), ("Tóth Dóra".into(), 1)]);
        assert_eq!((res.own_other_devices, res.recipients.len(), res.sender_is_member), (1, 4, true));
        assert_eq!((res.group.groups_version, res.directory_version), (g1, st.snapshot_version));
        assert!(res.skipped.is_empty() && !res.stale && res.too_many(true).is_none());
        assert!(res.recipients.iter().all(|c| c.mailbox.as_ref().map(|m| m.member).unwrap_or(false)));
        assert!(format!("{:#}", resolve_group(&anna, &random_hex_id()).unwrap_err()).contains("no longer in your company"));

        // ── letiltott tag: kimarad, név és ok szerint ──
        staff::set_disabled(&data, &id("dora"), true).unwrap();
        sorg::publish_directory(&data, ORG_PW).unwrap();
        sync_org_directory(&anna).unwrap();
        let res = resolve_group(&anna, &fin.id).unwrap();
        assert_eq!(res.skipped, vec!["Tóth Dóra (disabled)".to_string()]);
        assert_eq!(res.recipients.len(), 3);
        assert!(res.group.groups_version > g1, "the directory re-sign re-signed the group list too");

        // ── előre-titkos küldés: az előkulcsok egy kapcsolaton jönnek, mindenki előkulcsot kap ──
        for t in ["bela", "cili", "anna2"] {
            replenish_prekeys(&dev(t), PW).unwrap();
        }
        let before: Vec<usize> = ["bela", "cili"].iter().map(|t| Inbox::open(&dev(t)).unwrap().prekey_count().unwrap()).collect();
        let tmp = tempfile::tempdir().unwrap();
        let input = tmp.path().join("report.txt");
        fs::write(&input, b"quarterly numbers").unwrap();
        let send = |res: &GroupResolution, fs: ForwardSecrecy| {
            send_to_group_with(&input, &anna, Credential::Password(PW), res, false, "Anna", false, fs, &mut |_, _, _| {}, &nocancel())
                .unwrap()
        };
        let rep = send(&res, ForwardSecrecy::Required);
        assert_eq!(rep.deliveries.len(), 3, "{rep:?}");
        assert!(rep.deliveries.iter().all(|d| d.result.is_ok() && d.forward_secret), "{rep:?}");
        assert_eq!(rep.skipped_members, vec!["Tóth Dóra (disabled)".to_string()]);
        let after: Vec<usize> = ["bela", "cili"].iter().map(|t| Inbox::open(&dev(t)).unwrap().prekey_count().unwrap()).collect();
        assert_eq!(after, before.iter().map(|n| n - 1).collect::<Vec<_>>());
        let delivered_to = |rep: &SendReport| -> Vec<String> {
            let mut v: Vec<String> = rep.deliveries.iter().filter(|d| d.result.is_ok()).map(|d| d.contact_label.clone()).collect();
            v.sort();
            v
        };

        // ── 6.4/1: akit a feloldás után letiltottak: a feltöltése elbukik, a jelentésben hiba ──
        let res = resolve_group(&anna, &fin.id).unwrap();
        staff::set_disabled(&data, &id("bela"), true).unwrap();
        let rep = send(&res, ForwardSecrecy::Off);
        let bela_d = rep.deliveries.iter().find(|d| d.contact_label == "Nagy Béla").unwrap();
        assert!(bela_d.result.is_err(), "{rep:?}");
        assert!(rep.local_copy.is_some(), "a failed delivery keeps the encrypted copy next to the input");
        assert!(delivered_to(&rep).contains(&"Szabó Cili".to_string()));
        staff::set_disabled(&data, &id("bela"), false).unwrap();

        // ── 6.4/2: akit közben kivettek a csoportból, de aktív: megkapja (a fájl már rá is készült) ──
        let res = resolve_group(&anna, &fin.id).unwrap();
        let mut fin2 = fin.clone();
        fin2.members.retain(|m| *m != id("cili"));
        publish(vec![fin2.clone(), jog.clone()]);
        sync_org_directory(&anna).unwrap(); // a háttérszinkron közben új listát hoz
        let rep = send(&res, ForwardSecrecy::Off);
        assert!(delivered_to(&rep).contains(&"Szabó Cili".to_string()), "{rep:?}");
        assert!(!resolve_group(&anna, &fin.id).unwrap().recipients.iter().any(|c| c.label == "Szabó Cili"));

        // ── 6.4/3: akit közben felvettek: nem kapja meg; egy új feloldás már tartalmazza ──
        let res = resolve_group(&anna, &fin.id).unwrap();
        let (v, code_e) = staff::add_staff(&data, "Varga Erik", 3600).unwrap();
        let (erik, pe) = join(&env, root.path(), "erik", &code_e);
        let fp = submit_org_identity(&erik, PW).unwrap();
        sorg::approve_device(&data, ORG_PW, &pe.mailbox_id, &fp).unwrap();
        let mut fin3 = fin2.clone();
        fin3.members.push(v.id.clone());
        publish(vec![fin3, jog.clone()]);
        sync_org_directory(&anna).unwrap();
        let rep = send(&res, ForwardSecrecy::Off);
        assert!(!rep.deliveries.iter().any(|d| d.contact_label == "Varga Erik"), "{rep:?}");
        assert_eq!(Inbox::open(&erik).unwrap().list().unwrap().len(), 0);
        let fresh = resolve_group(&anna, &fin.id).unwrap();
        assert!(fresh.recipients.iter().any(|c| c.label == "Varga Erik"));
        assert!(fresh.group.groups_version > res.group.groups_version && fresh.directory_version > res.directory_version);

        // ── a cég fájlméret-korlátja a titkosítás ELŐTT: semmi nem készül, semmi nem megy fel ──
        let mut pol = crate::org::policy::PolicySettings::initial();
        pol.max_file_mb = 1;
        sorg::publish_policy_with(&data, sorg::OrgKeySource::Server, ORG_PW, pol).unwrap();
        sync_org_directory(&anna).unwrap();
        let big = tmp.path().join("big.bin");
        fs::write(&big, vec![7u8; 3 << 19]).unwrap();
        let inbox_count = |t: &str| Inbox::open(&dev(t)).unwrap().list().unwrap().len();
        let before_b = inbox_count("bela");
        let res = resolve_group(&anna, &fin.id).unwrap();
        let e = format!(
            "{:#}",
            send_to_group_with(&big, &anna, Credential::Password(PW), &res, false, "Anna", false, ForwardSecrecy::Off, &mut |_, _, _| {}, &nocancel())
                .unwrap_err()
        );
        assert!(e.contains("limit of 1 MB") && e.contains("Nothing was encrypted or sent"), "{e}");
        assert_eq!(inbox_count("bela"), before_b);
        let names: Vec<String> = fs::read_dir(tmp.path()).unwrap().map(|f| f.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert!(!names.iter().any(|n| n.starts_with("big") && n != "big.bin"), "{names:?}");
        assert!(big.exists());

        // ── rosszindulatú szerver: régebbi, ugyanaz a változat más tartalommal, idegen kulcs, újabb formátum ──
        let now = now_secs();
        let mut st = load_org_state(&anna).unwrap().unwrap();
        let accepted = st.groups.clone();
        let e = format!("{:#}", accept_fetched_groups(&anna, &mut st, &g1_bytes, Some(g1), now).unwrap_err());
        assert!(e.contains("older") && e.contains("stays in use"), "{e}");
        let signer = {
            let f: crate::org::OrgKeyFile = serde_json::from_slice(&fs::read(data.join("org.key.json")).unwrap()).unwrap();
            crate::org::unlock_org_key(&f, ORG_PW).unwrap()
        };
        let gv = st.groups_version;
        let same_v = gr::sign_groups(&signer, &gr::new_groups_body(&org_fp, gv, now, vec![jog.clone()])).unwrap();
        let e = format!("{:#}", accept_fetched_groups(&anna, &mut st, &same_v, Some(gv), now).unwrap_err());
        assert!(e.contains("under the version already accepted"), "{e}");
        let higher = gr::sign_groups(&signer, &gr::new_groups_body(&org_fp, gv + 5, now, vec![jog.clone()])).unwrap();
        assert!(accept_fetched_groups(&anna, &mut st, &higher, Some(gv + 6), now).is_err(), "announced mismatch");
        let evil = crate::org::unlock_org_key(&crate::org::create_org_key(ORG_PW).unwrap(), ORG_PW).unwrap();
        let forged = gr::sign_groups(&evil, &gr::new_groups_body(&org_fp, gv + 100, now, vec![jog.clone()])).unwrap();
        assert!(accept_fetched_groups(&anna, &mut st, &forged, Some(gv + 100), now).is_err());
        let st_now = load_org_state(&anna).unwrap().unwrap();
        assert_eq!(st_now.groups, accepted, "the last valid list stays");
        assert!(st_now.groups_fault.is_some());
        assert!(load_org_groups(&anna).fault.is_some() && load_org_groups(&anna).available);
        // a hamis lista a szerveren: Anna az utolsó érvényeset tartja, Béla (még soha nem kapott érvényeset) nem küldhet csoportnak
        fs::write(data.join("groups.json"), &forged).unwrap();
        let r = sync_org_directory(&anna).unwrap();
        assert!(r.groups.as_ref().unwrap_err().contains("stays in use"), "{:?}", r.groups);
        assert!(resolve_group(&anna, &fin.id).is_ok());
        let r = sync_org_directory(&dev("bela")).unwrap();
        assert!(r.groups.as_ref().unwrap_err().contains("not possible until"), "{:?}", r.groups);
        let vb = load_org_groups(&dev("bela"));
        assert!(!vb.available && vb.fault.is_some());
        assert!(resolve_group(&dev("bela"), &fin.id).is_err());
        // jó lista után a hiba eltűnik
        publish(vec![fin.clone(), jog.clone()]);
        let r = sync_org_directory(&dev("bela")).unwrap();
        assert!(r.groups.as_ref().unwrap().changed);
        assert!(load_org_groups(&dev("bela")).fault.is_none());

        // ── elavulás: figyelmeztetés (a feloldás is jelzi), elutasítás nincs ──
        let mut st = load_org_state(&anna).unwrap().unwrap();
        sync_org_directory(&anna).unwrap();
        st = load_org_state(&anna).unwrap().unwrap_or(st);
        if let Some(g) = st.groups.as_mut() {
            g.issued_unix = now - 40 * 24 * 3600;
        }
        save_org_state(&anna, &st).unwrap();
        assert!(load_org_groups(&anna).stale);
        assert!(resolve_group(&anna, &fin.id).unwrap().stale);

        // ── org.json 2 → 3 (egyirányú), és az ellentmondásos 3-as állapot sérült ──
        let mut v2 = serde_json::to_value(load_org_state(&anna).unwrap().unwrap()).unwrap();
        v2["version"] = 2.into();
        for k in ["groups_version", "groups", "groups_fault"] {
            v2.as_object_mut().unwrap().remove(k);
        }
        let write = |v: &serde_json::Value| {
            let b = serde_json::to_vec_pretty(v).unwrap();
            write_file_atomic(&org_file(&anna), &b).unwrap();
            crate::sharing::write_seal(&anna.join(ORG_SEAL_FILE), ORG_SEAL_DOMAIN, &b).unwrap();
        };
        write(&v2);
        let m = load_org_state(&anna).unwrap().unwrap();
        assert_eq!((m.version, m.groups_version, m.groups.is_none()), (3, 0, true));
        let mut bad = serde_json::to_value(&m).unwrap();
        bad["groups_version"] = 9.into();
        write(&bad);
        assert!(load_org_state(&anna).is_err());
        save_org_state(&anna, &m).unwrap();
        let _ = pe;
    }

    /// Letiltott dolgozó és visszavont eszköz egy 67 címzettesnek indított (v8) küldésben: egy korábbi, elavult
    /// névjegylistából is a címzettek közé kerülhetnek, de bejegyzést nem kapnak, feltöltést sem, a
    /// jelentés név és ok szerint mutatja őket, és az eredeti megmarad.
    #[test]
    fn withdrawn_company_recipients_get_no_v8_entry_with_real_keystore() {
        use crate::server::org as sorg;
        use crate::server::staff;
        use crate::sharing::{decrypt_v6, SenderPolicy};
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let env = Env::new(|_| {});
        let data = env.data.clone();
        let root = tempfile::tempdir().unwrap();
        sorg::init_org(&data, ORG_PW).unwrap();
        let mut devs = Vec::new();
        for name in ["Kiss Anna", "Nagy Béla", "Szabó Cili", "Tóth Dóra"] {
            let (_, code) = staff::add_staff(&data, name, 3600).unwrap();
            let (dev, p) = join(&env, root.path(), &name.replace(' ', "_"), &code);
            let fp = submit_org_identity(&dev, PW).unwrap();
            sorg::approve_device(&data, ORG_PW, &p.mailbox_id, &fp).unwrap();
            devs.push((dev, p));
        }
        let (anna, bela, cili, dora) = (&devs[0].0, &devs[1].0, &devs[2].0, &devs[3].0);
        sync_org_directory(anna).unwrap();
        // Az elavult lista: Béla, Cili és Dóra még tagsági postaládával.
        let stale_list = load_contacts(anna).unwrap();
        assert_eq!(stale_list.len(), 3);
        assert!(stale_list.iter().all(|c| c.mailbox.is_some()));
        assert!(org_withdrawn_fingerprints(anna).is_empty());

        // Béla letiltva, Dóra eszköze visszavonva; Anna szinkronizál.
        let bela_id = staff::find_staff(&data, "Béla").unwrap().id;
        staff::set_disabled(&data, &bela_id, true).unwrap();
        sorg::publish_directory(&data, ORG_PW).unwrap();
        sorg::revoke_device(&data, ORG_PW, &devs[3].1.mailbox_id).unwrap();
        sync_org_directory(anna).unwrap();
        let withdrawn = org_withdrawn_fingerprints(anna);
        assert_eq!(withdrawn.get(&own_identity_fingerprint(bela).unwrap()).map(String::as_str), Some("disabled"));
        assert_eq!(withdrawn.get(&own_identity_fingerprint(dora).unwrap()).map(String::as_str), Some("revoked"));
        assert!(!withdrawn.contains_key(&own_identity_fingerprint(cili).unwrap()));

        // 64 személyes névjegy postaláda nélkül + az elavult lista 3 kollégája = 67 címzett; a 2 visszavont
        // kiszűrése után 65 marad, ez v8.
        let mut to: Vec<Contact> = (0..64)
            .map(|i| {
                let (b, _) = fake_identity();
                Contact {
                    fingerprint: b.fingerprint().unwrap(),
                    label: format!("friend {i}"),
                    bundle: b,
                    verified: false,
                    added_unix: 0,
                    mailbox: None,
                    mailbox_unix: 0,
                    org: None,
                }
            })
            .collect();
        to.extend(stale_list.iter().cloned());
        let tmp = tempfile::tempdir().unwrap();
        let input = tmp.path().join("budget.xlsx");
        fs::write(&input, b"numbers for everyone").unwrap();
        let rep = send_via_server_opts(&input, anna, PW, &to, false, "Anna", true, ForwardSecrecy::Off, &mut |_, _, _| {}, &nocancel())
            .unwrap();
        let mut skipped = rep.skipped_withdrawn.clone();
        skipped.sort();
        assert_eq!(skipped, ["Nagy Béla (disabled)", "Tóth Dóra (revoked)"], "{rep:?}");
        assert_eq!(rep.deliveries.len(), 1, "only Cili gets an upload: {rep:?}");
        assert!(rep.deliveries[0].result.is_ok() && rep.deliveries[0].contact_label.contains("Cili"));
        assert_eq!(rep.without_mailbox.len(), 64);
        assert!(input.exists() && !rep.original_deleted, "the original stays when a recipient was withdrawn");
        assert_eq!(Inbox::open(cili).unwrap().list().unwrap().len(), 1);
        assert_eq!(Inbox::open(dora).unwrap().list().unwrap().len(), 0);
        // A megőrzött másolat v8, 65 bejegyzéssel: Béla és Dóra nincs benne.
        let copy = rep.local_copy.clone().unwrap();
        assert_eq!(crate::sharing::peek_file_version(&copy).unwrap(), 8);
        // n (u16) a fejléc 14. bájtjánál; a fejléc a fájl 13. bájtjánál kezdődik (MAGIC 8 + verzió 1 + H 4).
        let bytes = fs::read(&copy).unwrap();
        assert_eq!(u16::from_be_bytes([bytes[13 + 14], bytes[13 + 15]]), 65);
        for (who, dev) in [("Béla", bela), ("Dóra", dora)] {
            let e = format!("{:#}", decrypt_v6(&copy, dev, PW, SenderPolicy::AcceptUnknown).unwrap_err());
            assert!(e.contains("not addressed to this identity"), "{who}: {e}");
        }
        let o = decrypt_v6(&copy, cili, PW, SenderPolicy::AcceptUnknown).unwrap();
        assert_eq!(fs::read(&o.path).unwrap(), b"numbers for everyone");

        // Ha csak visszavont címzett maradna: semmi nem titkosítódik, és a hiba megnevezi őket.
        let only: Vec<Contact> = stale_list.iter().filter(|c| c.label.contains("Béla")).cloned().collect();
        let e = format!(
            "{:#}",
            send_via_server_opts(&input, anna, PW, &only, false, "Anna", false, ForwardSecrecy::Off, &mut |_, _, _| {}, &nocancel())
                .unwrap_err()
        );
        assert!(e.contains("Nothing was sent") && e.contains("Nagy Béla (disabled)"), "{e}");
    }

    #[test]
    fn org_directory_sync_multi_device_revocation_and_migration_with_real_keystore() {
        use crate::server::org as sorg;
        use crate::server::staff;
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let env = Env::new(|_| {});
        let data = env.data.clone();
        let root = tempfile::tempdir().unwrap();
        // 1. fázisú dolgozó: még cégkulcs előtt csatlakozott (ujjlenyomat nélküli kód).
        let (_, early_code) = staff::add_staff(&data, "Early Bird", 3600).unwrap();
        let (early, ep) = join(&env, root.path(), "early", &early_code);
        assert!(ep.org_fp.is_none());
        assert_eq!(adopt_server_org(&early).unwrap(), None, "no org key yet");
        assert!(!is_enterprise(&early));

        let org_fp = sorg::init_org(&data, ORG_PW).unwrap();
        let (_, code_a) = staff::add_staff(&data, "Kiss Anna", 3600).unwrap();
        let (_, code_b) = staff::add_staff(&data, "Nagy Béla", 3600).unwrap();
        let bela_id = staff::find_staff(&data, "Béla").unwrap().id;
        let code_b2 = staff::issue_code(&data, &bela_id, 3600).unwrap();
        let (anna, pa) = join(&env, root.path(), "anna", &code_a);
        assert_eq!(pa.org_fp.as_deref(), Some(org_fp.as_str()));
        // amíg senki nincs jóváhagyva, nincs kiadott könyvtár
        assert!(sync_org_directory(&anna).is_err());
        // Régebbi (képességeket nem jelentő) szerver: az átállás csendben kimarad, a céges
        // műveletek érthető hibát adnak, és ismeretlen műveletet nem küldünk.
        let srv_state = env.srv.as_ref().unwrap().state().clone();
        srv_state.emulate_legacy_ping(true);
        assert!(Conn::open(&env.addr(), &env.pins()).unwrap().server_caps().unwrap().is_empty());
        assert_eq!(adopt_server_org(&early).unwrap(), None, "old server: no adoption");
        assert!(load_org_state(&early).unwrap().is_none());
        let e = format!("{:#}", sync_org_directory(&anna).unwrap_err());
        assert!(e.contains("older version"), "{e}");
        let e = format!("{:#}", submit_org_identity(&anna, PW).unwrap_err());
        assert!(e.contains("older version"), "{e}");
        srv_state.emulate_legacy_ping(false);
        assert!(Conn::open(&env.addr(), &env.pins()).unwrap().server_caps().unwrap().iter().any(|c| c == CAP_ORG));
        let (bela1, pb1) = join(&env, root.path(), "bela1", &code_b);
        let (bela2, pb2) = join(&env, root.path(), "bela2", &code_b2);
        for (dev, p) in [(&anna, &pa), (&bela1, &pb1), (&bela2, &pb2)] {
            let fp = submit_org_identity(dev, PW).unwrap();
            assert_eq!(fp, own_identity_fingerprint(dev).unwrap());
            assert_eq!(load_org_state(dev).unwrap().unwrap().submitted_fp.as_deref(), Some(fp.as_str()));
            sorg::approve_device(&data, ORG_PW, &p.mailbox_id, &fp).unwrap();
        }
        // Átállás: a szerver cégkulcsát átveszi, de „szervertől” jelöléssel (egyeztetendő).
        let adopted = adopt_server_org(&early).unwrap().unwrap();
        assert_eq!(adopted, org_fp);
        assert_eq!(load_org_state(&early).unwrap().unwrap().pin_source, PIN_FROM_SERVER);
        let fp = submit_org_identity(&early, PW).unwrap();
        sorg::approve_device(&data, ORG_PW, &ep.mailbox_id, &fp).unwrap();
        let r = sync_org_directory(&early).unwrap();
        assert!(r.changed && r.own_cert && r.entries == 4);

        // Anna szinkronizál: Béla két eszköze, Early Bird; a saját tanúsítványa megvan.
        let r = sync_org_directory(&anna).unwrap();
        assert_eq!((r.entries, r.merge.added, r.own_cert, r.stale), (4, 3, true, false));
        let st = load_org_state(&anna).unwrap().unwrap();
        assert_eq!(st.org_fp(), org_fp);
        assert_eq!(st.own_cert.as_ref().unwrap().display_name, "Kiss Anna");
        assert!(!st.stale(now_secs()) && st.stale(now_secs() + 8 * 24 * 3600), "7-day max age");
        assert!(is_enterprise(&anna));
        let contacts = load_contacts(&anna).unwrap();
        let mut labels: Vec<_> = contacts.iter().map(|c| c.label.clone()).collect();
        labels.sort();
        assert_eq!(labels, ["Early Bird", "Nagy Béla (device 1)", "Nagy Béla (device 2)"]);
        assert!(contacts.iter().all(|c| c.org.as_deref() == Some(org_fp.as_str()) && !c.verified));
        // második szinkron: nincs változás (a szerver test nélkül felel)
        let r = sync_org_directory(&anna).unwrap();
        assert!(!r.changed && r.merge == OrgMerge::default());

        // Névkeresés: egy személy, két eszköz; Bélánál a saját másik eszköze is megjelenik.
        let people = load_org_people(&anna).unwrap();
        let hits = search_org_people(&people, "béla");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].fingerprints.len(), 2);
        assert!(people.own_other_devices.is_empty());
        sync_org_directory(&bela1).unwrap();
        let bp = load_org_people(&bela1).unwrap();
        assert_eq!(bp.own_other_devices, vec![own_identity_fingerprint(&bela2).unwrap()]);
        assert_eq!(bp.people.len(), 2, "Anna and Early Bird");
        // DirGet a kliensből: ellenőrzött tanúsítványok
        assert_eq!(fetch_staff_certs(&anna, &bela_id).unwrap().len(), 2);

        // Küldés Béla mindkét eszközére, előre titkosan.
        for b in [&bela1, &bela2] {
            replenish_prekeys(b, PW).unwrap();
        }
        let to_bela: Vec<Contact> = contacts.iter().filter(|c| hits[0].fingerprints.contains(&c.fingerprint)).cloned().collect();
        let tmp = tempfile::tempdir().unwrap();
        let input = tmp.path().join("report.txt");
        fs::write(&input, b"quarterly numbers").unwrap();
        let send = |to: &[Contact]| {
            send_via_server_opts(&input, &anna, PW, to, false, "Anna", false, ForwardSecrecy::Required, &mut |_, _, _| {}, &nocancel())
                .unwrap()
        };
        let rep = send(&to_bela);
        assert!(rep.deliveries.len() == 2 && rep.deliveries.iter().all(|d| d.result.is_ok() && d.forward_secret), "{rep:?}");
        assert_eq!(Inbox::open(&bela1).unwrap().list().unwrap().len(), 1);
        assert_eq!(Inbox::open(&bela2).unwrap().list().unwrap().len(), 1);

        // Vendég (meghívós, tokenes) feltöltés a céges postaládába továbbra is működik.
        let (_, guest_token) = issue_upload_token(&bela1).unwrap();
        let guest = MailboxRef {
            addr: pb1.addr.clone(),
            pins: pb1.pins.clone(),
            mailbox_id: pb1.mailbox_id.clone(),
            upload_token_b64: guest_token,
            member: false,
        };
        upload_as(&guest, None, tmp.path(), b"from a guest").unwrap();
        assert_eq!(Inbox::open(&bela1).unwrap().list().unwrap().len(), 2);

        // Visszajátszás: a régi pillanatkép nem fogadható el, ha már újabb van.
        let old = fetch_dir(&pa, &mak_from_profile(&pa).unwrap()).unwrap();
        let old_v = crate::org::peek_snapshot(&old).unwrap().version;

        // Béla 2. eszközét visszavonják: Annánál kikerül, és nem kap több fájlt.
        let i = sorg::revoke_device(&data, ORG_PW, &pb2.mailbox_id).unwrap();
        assert_eq!(i.entries, 3);
        let r = sync_org_directory(&anna).unwrap();
        assert_eq!(r.merge.removed, 1);
        let st = load_org_state(&anna).unwrap().unwrap();
        assert!(check_new_snapshot(&old, &st, Some(old_v), now_secs()).is_err(), "rollback rejected");
        let contacts = load_contacts(&anna).unwrap();
        let revoked = contacts.iter().find(|c| c.fingerprint == own_identity_fingerprint(&bela2).unwrap()).unwrap();
        assert!(revoked.org.is_none() && revoked.mailbox.is_none());
        let people = load_org_people(&anna).unwrap();
        let fps = &search_org_people(&people, "béla")[0].fingerprints;
        assert_eq!(fps.len(), 1);
        let to_bela: Vec<Contact> = contacts.iter().filter(|c| fps.contains(&c.fingerprint)).cloned().collect();
        let rep = send(&to_bela);
        assert!(rep.deliveries.len() == 1 && rep.deliveries[0].result.is_ok());
        assert_eq!(Inbox::open(&bela2).unwrap().list().unwrap().len(), 1, "the revoked device gets no new file");
        // A visszavont eszköz maga sem tud többé tagként küldeni? (A szerveren a postaládája
        // aktív marad; a kollégák kliensei azonban már nem küldenek neki.)

        // Letiltott feladó: a szerver elutasítja a tagsági feltöltését.
        staff::set_disabled(&data, &bela_id, true).unwrap();
        let bela_sees_anna: Vec<Contact> = load_contacts(&bela1).unwrap().into_iter().filter(|c| c.label == "Kiss Anna").collect();
        let input2 = tmp.path().join("x.txt");
        fs::write(&input2, b"x").unwrap();
        let rep = send_via_server_opts(&input2, &bela1, PW, &bela_sees_anna, false, "Béla", false, ForwardSecrecy::Preferred, &mut |_, _, _| {}, &nocancel())
            .unwrap();
        assert!(rep.deliveries.iter().all(|d| d.result.is_err()), "disabled sender rejected");
        staff::set_disabled(&data, &bela_id, false).unwrap();

        // A helyi állapot pecsétje: kézi módosítás hiba (fail closed), elfelejtés visszaállít.
        let path = anna.join("org.json");
        let mut raw: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        raw["snapshot_version"] = serde_json::json!(1);
        fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
        assert!(load_org_state(&anna).is_err());
        assert!(sync_org_directory(&anna).is_err());
        forget_org(&anna).unwrap();
        assert!(!is_enterprise(&anna));
        let r = sync_org_directory(&anna).unwrap();
        assert!(r.changed && r.own_cert);
    }

    // ───────────────────────── 3a: TOTP ─────────────────────────

    /// A hibaüzenet szögletes zárójeles kódja (`check_ok` formátuma).
    fn code_of(e: anyhow::Error) -> String {
        let s = format!("{e:#}");
        s.rsplit_once('[').map(|(_, c)| c.trim_end_matches(']').to_string()).unwrap_or(s)
    }

    /// Dolgozói postaláda kulcstár nélkül: a dolgozó kódjával beléptetve.
    fn staff_mailbox(env: &Env, code: &str) -> (ServerProfile, EdSigningKey) {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let mak = EdSigningKey::from_bytes(&seed);
        let mut c = Conn::open(&env.addr(), &env.pins()).unwrap();
        let r = c
            .call(&Request::Enroll {
                token_b64: ServerCode::decode(code).unwrap().enroll_token_b64,
                mak_pub_b64: B64.encode(mak.verifying_key().to_bytes()),
            })
            .unwrap();
        let profile = ServerProfile {
            version: 1,
            addr: env.addr(),
            pins: env.pins(),
            mailbox_id: r.mailbox_id.unwrap(),
            protection_mode: String::new(),
            mak_protected_b64: String::new(),
            enrolled_unix: 0,
            org_fp: None,
        };
        (profile, mak)
    }

    /// Egy kód, ami biztosan nem érvényes most (a tűrésablak egyik lépésének sem a kódja).
    fn wrong_code(secret: &[u8]) -> String {
        let st = crate::totp::step_of(now_secs());
        let valid: Vec<String> = (st.saturating_sub(2)..=st + 2)
            .map(|s| crate::totp::hotp(crate::totp::Alg::Sha1, secret, s, crate::totp::DIGITS))
            .collect();
        (0..1000u32).map(|i| format!("{:06}", i * 7919 % 1_000_000)).find(|c| !valid.contains(c)).unwrap()
    }

    fn srv_state_clear(env: &Env) {
        env.srv.as_ref().unwrap().state().clear_throttle();
    }

    fn code_at(secret: &[u8], step: u64) -> String {
        crate::totp::hotp(crate::totp::Alg::Sha1, secret, step, crate::totp::DIGITS)
    }

    #[test]
    fn totp_gate_enroll_replay_lockout_ticket_and_reset() {
        use crate::server::{staff, twofa};
        // A teszt sok kapcsolatot tart egyszerre nyitva (mindegyik Inbox egy kapcsolat).
        let env = Env::new(|s| s.max_connections_per_ip = 64);
        let data = env.data.clone();
        let (_, code_a) = staff::add_staff(&data, "Kiss Anna", 3600).unwrap();
        let (_, code_b) = staff::add_staff(&data, "Nagy Béla", 3600).unwrap();
        let anna_id = staff::find_staff(&data, "Anna").unwrap().id;
        let (pa, ka) = staff_mailbox(&env, &code_a);
        let (pb, kb) = staff_mailbox(&env, &code_b);
        let (pp, kp) = env.mailbox(); // személyes (nem dolgozói) postaláda
        let open = |p: &ServerProfile, k: &EdSigningKey| Inbox::open_with(p.clone(), k).unwrap();
        assert!(Conn::open(&env.addr(), &env.pins()).unwrap().server_caps().unwrap().iter().any(|c| c == CAP_TOTP));

        // Nem kötelező: minden megy kód nélkül.
        open(&pa, &ka).list().unwrap();
        twofa::set_required(&data, true).unwrap();
        assert!(twofa::is_required(&data));
        // Kötelező: a dolgozónak kód kell, a személyes postaládának nem.
        assert_eq!(code_of(open(&pa, &ka).list().unwrap_err()), E_TOTP_REQUIRED);
        open(&pp, &kp).list().unwrap();
        // Tagsági feltöltés is a kapu mögött van (a feladó belépése számít).
        let mut ib = open(&pb, &kb);
        let e = ib
            .conn
            .call(&Request::UploadBegin { mailbox_id: pa.mailbox_id.clone(), token_b64: MEMBER_TOKEN.into(), total_len: 10 })
            .unwrap_err();
        assert_eq!(code_of(e), E_TOTP_REQUIRED);

        // Állapot, belépés beállítás előtt: nincs mit ellenőrizni.
        let mut ia = open(&pa, &ka);
        let st = ia.conn.call(&Request::TotpStatus {}).unwrap().totp.unwrap();
        assert_eq!((st.required, st.enrolled, st.step_up), (Some(true), Some(false), Some(false)));
        assert_eq!(code_of(ia.conn.call(&Request::TotpVerify { code: "123456".into() }).unwrap_err()), E_NOT_FOUND);
        assert_eq!(twofa::state_of(&data, &anna_id), twofa::TwoFaState::Off);

        // Beállítás: titok, rossz kód, jó kód → munkamenet ezen a kapcsolaton.
        let info = ia.conn.call(&Request::TotpEnrollBegin {}).unwrap().totp.unwrap();
        let secret = crate::totp::base32_decode(info.secret_b32.as_deref().unwrap()).unwrap();
        assert!(info.uri.unwrap().starts_with("otpauth://totp/2BSecret:Kiss%20Anna?secret="));
        assert_eq!(twofa::state_of(&data, &anna_id), twofa::TwoFaState::Pending);
        let e = ia.conn.call(&Request::TotpEnrollFinish { code: wrong_code(&secret) }).unwrap_err();
        assert_eq!(code_of(e), E_UNAUTHORIZED);
        let step = crate::totp::step_of(now_secs());
        let done = ia.conn.call(&Request::TotpEnrollFinish { code: code_at(&secret, step) }).unwrap().totp.unwrap();
        let ticket = done.ticket_b64.unwrap();
        let exp = done.expires_unix.unwrap();
        assert!(exp > now_secs() + crate::totp::SESSION_SECS - 60 && exp <= now_secs() + crate::totp::SESSION_SECS);
        ia.list().unwrap();
        assert_eq!(twofa::state_of(&data, &anna_id), twofa::TwoFaState::Active);
        // A megerősített titok nem cserélhető le (csak „Reset 2FA” után).
        assert_eq!(code_of(ia.conn.call(&Request::TotpEnrollBegin {}).unwrap_err()), E_TOTP_ENROLLED);

        // Új kapcsolat: kód kell; a jegy beváltható; idegen jegy és más postaláda nem.
        let mut i2 = open(&pa, &ka);
        assert_eq!(code_of(i2.list().unwrap_err()), E_TOTP_REQUIRED);
        let mut i2 = open(&pa, &ka);
        i2.conn.call(&Request::AuthTicket { ticket_b64: ticket.clone() }).unwrap();
        i2.list().unwrap();
        let mut ix = open(&pa, &ka);
        let bogus = encode_b64url(&[7u8; 32]);
        assert_eq!(code_of(ix.conn.call(&Request::AuthTicket { ticket_b64: bogus }).unwrap_err()), E_UNAUTHORIZED);
        let mut ibx = open(&pb, &kb);
        assert_eq!(code_of(ibx.conn.call(&Request::AuthTicket { ticket_b64: ticket.clone() }).unwrap_err()), E_UNAUTHORIZED);

        // Visszajátszás: a már elfogadott lépés kódja nem jó újra (más kapcsolaton sem).
        let mut i3 = open(&pa, &ka);
        let e = i3.conn.call(&Request::TotpVerify { code: code_at(&secret, step) }).unwrap_err();
        assert_eq!(code_of(e), E_TOTP_USED, "replayed code accepted");
        // …és nem számít hibás próbának.
        let rec_path = data.join("totp").join(format!("{anna_id}.json"));
        assert_eq!(crate::totp::TotpRecord::parse(&fs::read(&rec_path).unwrap()).unwrap().fails, 0);

        // Zárolás mint DoS: Anna számlálóját csak Anna MAK-jával hitelesített kapcsolat érheti el.
        // Hitelesítetlen kapcsolat, egy másik dolgozó és egy személyes postaláda tetszőleges számú
        // rossz kódja sem számít Anna hibás próbái közé, és nem zárolja ki őt.
        let fails = || crate::totp::TotpRecord::parse(&fs::read(&rec_path).unwrap()).unwrap().fails;
        srv_state_clear(&env);
        for _ in 0..2 * crate::totp::MAX_FAILS {
            let mut c = Conn::open(&env.addr(), &env.pins()).unwrap();
            let e = c.call(&Request::TotpVerify { code: wrong_code(&secret) }).unwrap_err();
            assert_ne!(code_of(e), E_TOTP_USED);
        }
        srv_state_clear(&env);
        let mut ib2 = open(&pb, &kb); // Béla: még nincs TOTP-ja, a kérés csak a sajátjára vonatkozhat
        for _ in 0..2 * crate::totp::MAX_FAILS {
            let e = ib2.conn.call(&Request::TotpVerify { code: wrong_code(&secret) }).unwrap_err();
            assert_eq!(code_of(e), E_NOT_FOUND);
        }
        let mut ip2 = open(&pp, &kp);
        for _ in 0..2 * crate::totp::MAX_FAILS {
            let e = ip2.conn.call(&Request::TotpVerify { code: wrong_code(&secret) }).unwrap_err();
            assert_eq!(code_of(e), E_NOT_FOUND);
        }
        srv_state_clear(&env);
        assert_eq!(fails(), 0, "someone else's attempts counted against Anna");
        assert_eq!(twofa::state_of(&data, &anna_id), twofa::TwoFaState::Active);
        // A következő lépés kódja (a tűrésablakon belül) jó.
        let mut i4 = open(&pa, &ka);
        i4.conn.call(&Request::TotpVerify { code: code_at(&secret, step + 1) }).unwrap();
        i4.list().unwrap();

        // Az IP-nkénti tiltás (10 percen belül 8 hiba) külön védelem; itt a dolgozónkénti zárolást nézzük.
        let srv_state = env.srv.as_ref().unwrap().state().clone();
        srv_state.clear_throttle();
        // Zárolás (Béla, frissen beállítva): 5 hibás kód után a jó és a rossz kódra is ugyanaz a
        // válasz, a kódot a szerver meg sem nézi.
        let bela_id = staff::find_staff(&data, "Béla").unwrap().id;
        let mut jb = open(&pb, &kb);
        let info = jb.conn.call(&Request::TotpEnrollBegin {}).unwrap().totp.unwrap();
        let sb = crate::totp::base32_decode(&info.secret_b32.unwrap()).unwrap();
        let sb_step = crate::totp::step_of(now_secs());
        jb.conn.call(&Request::TotpEnrollFinish { code: code_at(&sb, sb_step) }).unwrap();
        let mut i5 = open(&pb, &kb);
        for _ in 0..crate::totp::MAX_FAILS {
            let e = i5.conn.call(&Request::TotpVerify { code: wrong_code(&sb) }).unwrap_err();
            assert_eq!(code_of(e), E_UNAUTHORIZED);
        }
        assert_eq!(twofa::state_of(&data, &bela_id), twofa::TwoFaState::Locked);
        let good = ia_code_window(&sb, sb_step);
        let mut i6 = open(&pb, &kb);
        let e_good = i6.conn.call(&Request::TotpVerify { code: good.clone() }).unwrap_err();
        let e_bad = i6.conn.call(&Request::TotpVerify { code: wrong_code(&sb) }).unwrap_err();
        assert_eq!((code_of(e_good), code_of(e_bad)), (E_RATE.to_string(), E_RATE.to_string()));
        // A zárolás alatt beküldött kódok nem számítanak, és nem „használják el” a jó kódot:
        // a zárolás lejárta után ugyanaz a kód elfogadható (vagyis tényleg jó kód volt).
        let path = data.join("totp").join(format!("{bela_id}.json"));
        let mut rec = crate::totp::TotpRecord::parse(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(rec.fails, 0);
        rec.locked_until = now_secs() - 1;
        fs::write(&path, serde_json::to_vec(&rec).unwrap()).unwrap();
        let mut i6b = open(&pb, &kb);
        i6b.conn.call(&Request::TotpVerify { code: good }).unwrap();
        i6b.list().unwrap();

        srv_state.clear_throttle();
        // Reset 2FA: a régi jegy a futó szerveren is érvénytelen, és újra beállítható.
        assert!(twofa::reset(&data, &anna_id).unwrap());
        assert!(!twofa::reset(&data, &anna_id).unwrap());
        assert_eq!(twofa::state_of(&data, &anna_id), twofa::TwoFaState::Off);
        let mut i7 = open(&pa, &ka);
        assert_eq!(code_of(i7.conn.call(&Request::AuthTicket { ticket_b64: ticket }).unwrap_err()), E_UNAUTHORIZED);
        let mut i8 = open(&pa, &ka);
        let info = i8.conn.call(&Request::TotpEnrollBegin {}).unwrap().totp.unwrap();
        let secret2 = crate::totp::base32_decode(&info.secret_b32.unwrap()).unwrap();
        assert_ne!(secret2, secret);

        // Más szerverkulccsal titkosított rekord: érthető hibakód, nem csendes hiba.
        let other = crate::totp::RecordKey::derive(b"a different server key").unwrap();
        let (rec, _) = crate::totp::TotpRecord::new(&other, &anna_id, now_secs()).unwrap();
        let mut rec = rec;
        rec.confirmed = true;
        fs::write(data.join("totp").join(format!("{anna_id}.json")), serde_json::to_vec(&rec).unwrap()).unwrap();
        let mut i9 = open(&pa, &ka);
        assert_eq!(code_of(i9.conn.call(&Request::TotpVerify { code: "123456".into() }).unwrap_err()), E_TOTP_RESET);
        // Sérült rekord: zárt hiba, és az admin nézet jelzi.
        fs::write(data.join("totp").join(format!("{anna_id}.json")), b"{ broken").unwrap();
        assert_eq!(twofa::state_of(&data, &anna_id), twofa::TwoFaState::Broken);
        let mut i10 = open(&pa, &ka);
        assert_eq!(code_of(i10.conn.call(&Request::TotpVerify { code: "123456".into() }).unwrap_err()), E_TOTP_RESET);

        // Kikapcsolva: a kapu megszűnik.
        twofa::set_required(&data, false).unwrap();
        open(&pa, &ka).list().unwrap();
    }

    /// Egy biztosan még el nem fogadott, a tűrésablakban lévő lépés kódja.
    fn ia_code_window(secret: &[u8], last: u64) -> String {
        let st = crate::totp::step_of(now_secs()).max(last + 1);
        code_at(secret, st)
    }

    #[test]
    fn totp_client_flow_session_cache_and_old_server_with_real_keystore() {
        use crate::server::{staff, twofa};
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let env = Env::new(|_| {});
        let data = env.data.clone();
        let root = tempfile::tempdir().unwrap();
        let (_, code) = staff::add_staff(&data, "Kiss Anna", 3600).unwrap();
        let (anna, _) = join(&env, root.path(), "anna", &code);
        let s = totp_status(&anna).unwrap();
        assert!(s.supported && !s.required && !s.enrolled && s.session_expires.is_none());
        twofa::set_required(&data, true).unwrap();
        assert!(is_totp_required(&format!("{:#}", Inbox::open(&anna).unwrap().list().unwrap_err())));

        // Beállítás a kliens függvényeivel; utána az Inbox::open magától beváltja a jegyet.
        let (b32, uri) = totp_enroll_begin(&anna).unwrap();
        assert!(uri.contains(b32.as_str()));
        let secret = crate::totp::base32_decode(&b32).unwrap();
        assert!(totp_enroll_finish(&anna, "12345").is_err(), "wrong length rejected locally");
        let step = crate::totp::step_of(now_secs());
        let exp = totp_enroll_finish(&anna, &code_at(&secret, step)).unwrap();
        assert!(exp <= now_secs() + crate::totp::SESSION_SECS);
        Inbox::open(&anna).unwrap().list().unwrap();
        let s = totp_status(&anna).unwrap();
        assert!(s.required && s.enrolled && s.session_expires == Some(exp));

        // A munkamenet eldobása után (pl. újraindítás) új kód kell.
        totp_forget_session(&anna);
        assert!(is_totp_required(&format!("{:#}", Inbox::open(&anna).unwrap().list().unwrap_err())));
        totp_verify(&anna, &ia_code_window(&secret, step)).unwrap();
        Inbox::open(&anna).unwrap().list().unwrap();

        // Reset 2FA után a gyorsítótárazott jegy nem ér semmit: a kliens eldobja, és kódot kér.
        let anna_id = staff::find_staff(&data, "Anna").unwrap().id;
        twofa::reset(&data, &anna_id).unwrap();
        assert!(is_totp_required(&format!("{:#}", Inbox::open(&anna).unwrap().list().unwrap_err())));
        assert!(!totp_status(&anna).unwrap().enrolled);

        // Régebbi szerver (nem jelenti a `totp-v1`-et): az állapot „nem támogatott”, a
        // beállítás érthető hibát ad, ismeretlen műveletet nem küldünk.
        twofa::set_required(&data, false).unwrap();
        let st = env.srv.as_ref().unwrap().state().clone();
        st.emulate_legacy_ping(true);
        assert_eq!(totp_status(&anna).unwrap(), TotpState::default());
        let e = format!("{:#}", totp_enroll_begin(&anna).unwrap_err());
        assert!(e.contains("older version"), "{e}");
        st.emulate_legacy_ping(false);
    }

    /// 3d-1: a távoli admin kapu és az olvasó műveletek; 3d-2: a módosító műveletek.
    mod admin3d {
        include!("mailbox_admin_tests.rs");
        include!("mailbox_admin2_tests.rs");
        // 3e-2: csoportlista a szerveren (helyben és távolról), `GroupsGet`, `FetchPrekeys`.
        include!("mailbox_groups_tests.rs");
        // 3f-2a: távoli import (protokoll, szerver, kliens meghajtó felület nélkül).
        mod import {
            use super::*;
            use crate::mailbox::remote_admin::{
                import_journal_path, ImportCodeReason, RemoteAdmin,
            };
            include!("mailbox_import_tests.rs");
            // 3f-2b: a távoli panel importja végponttól végpontig.
            #[cfg(feature = "gui")]
            include!("mailbox_import_panel_tests.rs");
        }

        /// 3d-3: a távoli admin panel végponttól végpontig.
        #[cfg(feature = "gui")]
        mod remote_panel {
            include!("mailbox_admin3_tests.rs");
        }
    }
}
