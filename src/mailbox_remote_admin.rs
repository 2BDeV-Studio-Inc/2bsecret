//! 3d-3: távoli admin, kliensoldal (a `twobsecret-admin --server` panel használja). A `mailbox.rs`
//! gyermekmodulja (`#[path = "mailbox_remote_admin.rs"] pub mod remote_admin;`).
//!
//! * A kapcsolat az eszköz saját profiljával megy: a szerver **rögzített kulcsát** (`pins`) a TLS
//!   kézfogás ellenőrzi, eltérésnél semmi nem megy el (`Conn::open`).
//! * Minden művelet új kapcsolat: MAK-belépés, majd a memóriában tartott TOTP-jegy beváltása. Így a
//!   panel tétlensége nem szakít meg semmit, és az 5 perces ablak (`fresh_until`) a jeggyel jön.
//! * Aláírás csak az admin gépén, a kiexportált cégkulccsal, és csak akkor, ha a kulcs ujjlenyomata
//!   egyezik az eszközön rögzített cégkulcséval. A szerver minden `Admin*` kérésnél maga is ellenőrzi,
//!   hogy a cégkulcs nincs nála (különben `admin_disabled`).
//! * A módosító kérések `request_id`-t visznek: hálózati hibánál egyszer ugyanazzal az azonosítóval
//!   újrapróbál (a szerver a kész választ adja vissza, kétszer nem hajtja végre).

use super::*;
use crate::org::{OrgKeyFile, OrgSigner, TrustAnchor};
use crate::server::org as sorg;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::Arc;

/// Ennyi ideig nyitott az alacsony kockázatú (S) műveletek ablaka egy kód után (a szerverrel egyezik).
pub const FRESH_WINDOW_SECS: u64 = crate::server::twofa::FRESH_CODE_SECS;

type Connector = Arc<dyn Fn() -> Result<Inbox> + Send + Sync>;

/// Távoli admin munkamenet egy szerverhez (az eszköz saját postaládájával).
#[derive(Clone)]
pub struct RemoteAdmin {
    connect: Connector,
    pub profile: ServerProfile,
    /// Az eszközön rögzített cégkulcs-ujjlenyomat (a csatlakozási kódból vagy a lepecsételt `org.json`-ból).
    pub org_fp: String,
    /// Honnan jön a rögzítés: [`PIN_FROM_CODE`] (a csatlakozási kódból) vagy [`PIN_FROM_SERVER`]
    /// (a szervertől átvett, TOFU). Az utóbbinál a panel minden indításkor megerősítést kér, mielőtt
    /// bármi a hálózatra menne; a panel ezt soha nem írja vissza.
    pub pin_source: String,
    /// A horgony gyökerei (ezekkel ír alá a cégkulcs; első szinkron előtt csak a rögzített ujjlenyomat).
    pub org_roots: Vec<String>,
    /// Hány kapcsolatot nyitott eddig (a tesztek ellenőrzik, hogy megerősítés előtt egyet sem).
    connections: Arc<AtomicUsize>,
    /// A szervezet azonosítója az eszköz lepecsételt horgonyából (az első könyvtár-szinkron után).
    pub org_id: Option<String>,
    /// Tesztekhez: horgok az importhoz (a klónok is ezt látják, a panel háttérszálán is).
    #[cfg(test)]
    pub(crate) hooks: Arc<ImportHooks>,
}

/// A szerver hibakódja egy elutasításból (`[kód]` a `check_ok` üzenetében), ha az az.
pub fn refusal_code(e: &anyhow::Error) -> Option<String> {
    let r = e.chain().find_map(|c| c.downcast_ref::<ServerRefused>())?;
    let s = r.0.rsplit_once('[')?.1.strip_suffix(']')?;
    Some(s.to_string())
}

/// Új, véletlen kérésazonosító (32 hex) egy módosító művelethez.
pub fn new_request_id() -> String {
    random_hex_id()
}

impl RemoteAdmin {
    /// Az eszköz profiljából. Vállalati mód kell (rögzített cégkulcs); a profil a szerver kulcsát is rögzíti.
    pub fn for_device(device_dir: &Path) -> Result<RemoteAdmin> {
        let profile = load_server_profile(device_dir)?
            .ok_or_else(|| anyhow!("This device is not connected to a server yet."))?;
        // A lepecsételt org.json elsőbbséget kap (az átvett, `server` forrású horgony is ott van).
        let state = load_org_state(device_dir)?;
        let org_id = state.as_ref().and_then(|s| s.anchor.org_id.clone());
        let pin_source = state.as_ref().map(|s| s.pin_source.clone()).unwrap_or_else(|| PIN_FROM_CODE.to_string());
        let org_fp = match &state {
            Some(s) => Some(s.org_fp().to_string()),
            None => profile.org_fp.clone(),
        }
        .ok_or_else(|| {
            anyhow!("This device is not in company mode (no organisation key pinned); remote administration is not available.")
        })?;
        let org_roots = match &state {
            Some(s) if !s.anchor.roots.is_empty() => s.anchor.roots.clone(),
            _ => vec![org_fp.clone()],
        };
        let dir = device_dir.to_path_buf();
        Ok(RemoteAdmin {
            connect: Arc::new(move || Inbox::open(&dir)),
            profile,
            org_roots,
            org_fp,
            org_id,
            pin_source,
            connections: Arc::new(AtomicUsize::new(0)),
            #[cfg(test)]
            hooks: Arc::default(),
        })
    }

    /// Tesztekhez: kész profil és postaláda-kulcs (kulcstár nélkül).
    #[cfg(test)]
    pub(crate) fn with_key(profile: ServerProfile, mak: EdSigningKey, org_fp: String) -> RemoteAdmin {
        let p = profile.clone();
        let mak = Arc::new(mak);
        RemoteAdmin {
            connect: Arc::new(move || Inbox::open_with(p.clone(), &mak)),
            profile,
            org_roots: vec![org_fp.clone()],
            org_fp,
            org_id: None,
            pin_source: PIN_FROM_CODE.into(),
            connections: Arc::new(AtomicUsize::new(0)),
            hooks: Arc::default(),
        }
    }

    fn open(&self) -> Result<Inbox> {
        self.connections.fetch_add(1, AtomicOrdering::SeqCst);
        (self.connect)()
    }

    /// Hány kapcsolatot nyitott eddig ez a munkamenet (a klónokkal együtt).
    pub fn connections(&self) -> usize {
        self.connections.load(AtomicOrdering::SeqCst)
    }

    /// A rögzítés a szervertől jött (TOFU): a panel megerősítést kér, mielőtt kapcsolódna.
    pub fn needs_pin_confirmation(&self) -> bool {
        self.pin_source != PIN_FROM_CODE
    }

    /// A kulcs ujjlenyomata a horgony egyik gyökere-e.
    fn is_own_root(&self, fp: &str) -> bool {
        self.org_roots.iter().any(|r| r == fp)
    }

    /// A szerver tud-e távoli admint (és TOTP-t, cégkönyvtárat). Régebbi szervernek ismeretlen
    /// műveletet nem küldünk.
    pub fn check_server(&self) -> Result<()> {
        let caps = self.open()?.conn.server_caps()?;
        for (cap, what) in [(CAP_ORG, "the company directory"), (CAP_TOTP, "two-factor login"), (CAP_ADMIN, "remote administration")] {
            if !caps.iter().any(|c| c == cap) {
                return Err(anyhow!(
                    "This server does not support {what} (it runs an older version). Use the local panel on the server \
                     (twobsecret-admin --dir), or update twobsecret-server."
                ));
            }
        }
        Ok(())
    }

    /// Kód a munkamenethez: elindítja (vagy megújítja) a TOTP-munkamenetet, és megnyitja az 5 perces
    /// ablakot az alacsony kockázatú műveletekhez. Vissza: a munkamenet lejárata.
    pub fn verify_code(&self, code: &str) -> Result<u64> {
        let code = crate::totp::normalize_code(code)
            .ok_or_else(|| anyhow!("The code must be exactly {} digits.", crate::totp::DIGITS))?;
        let mut inbox = self.open()?;
        let info = inbox.conn.call(&Request::TotpVerify { code })?.totp.unwrap_or_default();
        let (Some(ticket), Some(exp)) = (info.ticket_b64, info.expires_unix) else {
            return Err(anyhow!("The server did not start a two-factor session"));
        };
        let exp = exp.min(now_secs() + crate::totp::SESSION_SECS);
        store_ticket(ticket_key(&self.profile), ticket, exp);
        Ok(exp)
    }

    /// A memóriában tartott munkamenet eldobása (kilépés, zárolás).
    pub fn forget_session(&self) {
        forget_ticket(&ticket_key(&self.profile));
    }

    /// Van-e munkamenet-jegy a memóriában (nem azt jelenti, hogy a szerver még elfogadja).
    pub fn has_session(&self) -> bool {
        cached_ticket(&ticket_key(&self.profile)).is_some()
    }

    /// Egy `Admin*` kérés: siker esetén a JSON test, legfeljebb `max` bájt.
    /// A válasz teste kódot is tartalmazhat (`AdminStaffAdd`, `AdminStaffCode`, `AdminStaffImport`):
    /// a nyers bájtok a feldolgozás után nullázódnak.
    fn call_once(&self, req: &Request, body: &[u8], max: u64) -> Result<Zeroizing<Vec<u8>>> {
        let mut inbox = self.open()?;
        let (resp, len) = inbox.conn.call_raw(req, body)?;
        check_ok(resp)?;
        read_body(&mut inbox.conn.tls, len, max).map(Zeroizing::new)
    }

    fn call<T: serde::de::DeserializeOwned>(&self, req: Request, body: &[u8], max: u64) -> Result<T> {
        let b = self.call_once(&req, body, max)?;
        serde_json::from_slice(&b).map_err(|_| anyhow!("Invalid answer from the server"))
    }

    /// Módosító kérés: hálózati hibánál egyszer újra, ugyanazzal a `request_id`-vel (idempotens).
    fn mutate<T: serde::de::DeserializeOwned>(&self, req: Request, body: &[u8], max: u64) -> Result<T> {
        match self.call(req.clone(), body, max) {
            Err(e) if !is_server_refusal(&e) => self.call(req, body, max),
            r => r,
        }
    }

    /// Módosító kérés, amelynek nincs érdemi válasza.
    fn mutate_unit(&self, req: Request) -> Result<()> {
        let once = |req: &Request| -> Result<()> {
            let mut inbox = self.open()?;
            let (resp, len) = inbox.conn.call_raw(req, &[])?;
            check_ok(resp)?;
            if len > 0 {
                read_body(&mut inbox.conn.tls, len, MAX_ADMIN_BODY)?;
            }
            Ok(())
        };
        match once(&req) {
            Err(e) if !is_server_refusal(&e) => once(&req),
            r => r,
        }
    }

    // ── olvasó műveletek (J) ──

    pub fn staff(&self) -> Result<Vec<AdminStaff>> {
        Ok(self.call::<AdminStaffBody>(Request::AdminStaffList {}, &[], MAX_ADMIN_BODY)?.staff)
    }

    pub fn devices(&self) -> Result<AdminDevicesBody> {
        self.call(Request::AdminDevices {}, &[], MAX_ADMIN_BODY)
    }

    pub fn policy(&self) -> Result<AdminPolicyBody> {
        self.call(Request::AdminPolicyGet {}, &[], MAX_ADMIN_BODY)
    }

    pub fn retention_preview(&self, retention_days: u32) -> Result<AdminRetentionBody> {
        self.call(Request::AdminRetentionPreview { retention_days }, &[], MAX_ADMIN_BODY)
    }

    pub fn publish_inputs(&self) -> Result<AdminPublishInputs> {
        self.call(Request::AdminPublishInputs {}, &[], MAX_ADMIN_INPUTS_BODY)
    }

    /// A kiadott házirend a saját horgonnyal ellenőrizve (a szerver adata nem megbízható).
    /// `None`: nincs házirend. Hiba: a szerver által adott házirend nem ellenőrizhető.
    pub fn verified_policy(&self, body: &AdminPolicyBody) -> Result<Option<crate::org::policy::VerifiedPolicy>> {
        let Some(json) = &body.policy_json else { return Ok(None) };
        // A szervezet: a lepecsételt horgonyé, ha van; különben a házirendben megnevezett. Ez utóbbi is
        // biztonságos: a `verify_policy` a rögzített gyökér aláírását követeli meg, a név csak párosít.
        let org_id = self
            .org_id
            .clone()
            .or_else(|| crate::org::policy::peek_policy_org_id(json.as_bytes()))
            .ok_or_else(|| anyhow!("The organisation policy is damaged"))?;
        let anchor = TrustAnchor { org_id: Some(org_id), roots: self.org_roots.clone() };
        crate::org::policy::verify_policy(json.as_bytes(), &anchor, now_secs()).map(Some)
    }

    /// 3e-2: a szerveren lévő csoportlista a saját horgonnyal ellenőrizve (a szerver adata nem
    /// megbízható). `None`: nincs lista. Hiba: a lista nem ellenőrizhető (sérült vagy hamis).
    pub fn verified_groups(&self, inputs: &AdminPublishInputs) -> Result<Option<crate::org::groups::VerifiedGroups>> {
        let Some(b64) = &inputs.groups_b64 else { return Ok(None) };
        let bytes = crate::proto::decode_b64url(b64, crate::org::groups::MAX_GROUPS_BYTES)
            .map_err(|_| anyhow!("The group list from the server is damaged"))?;
        let org_id = self
            .org_id
            .clone()
            .or_else(|| {
                // a könyvtár szervezete (a könyvtárat is a saját gyökerünkkel ellenőrizzük)
                let dir = crate::proto::decode_b64url(inputs.directory_b64.as_deref()?, crate::org::MAX_DIRECTORY_BYTES).ok()?;
                let anchor = TrustAnchor { org_id: None, roots: self.org_roots.clone() };
                crate::org::verify_snapshot(&dir, &anchor, now_secs()).ok().map(|v| v.body.org_id)
            })
            .unwrap_or_else(|| self.org_fp.clone());
        let anchor = TrustAnchor { org_id: Some(org_id), roots: self.org_roots.clone() };
        crate::org::groups::verify_groups(&bytes, &anchor, now_secs()).map(Some)
    }

    // ── alacsony kockázat (S: 5 percen belüli kód a munkamenetben) ──

    pub fn staff_add(&self, request_id: &str, name: &str, hours: u32) -> Result<AdminCodeBody> {
        self.mutate(
            Request::AdminStaffAdd { request_id: request_id.into(), name: name.into(), hours },
            &[],
            MAX_ADMIN_BODY,
        )
    }

    pub fn staff_code(&self, request_id: &str, staff_id: &str, hours: u32) -> Result<AdminCodeBody> {
        self.mutate(
            Request::AdminStaffCode { request_id: request_id.into(), staff_id: staff_id.into(), hours },
            &[],
            MAX_ADMIN_BODY,
        )
    }

    pub fn approve(&self, request_id: &str, mailbox_id: &str, fingerprint: &str) -> Result<()> {
        self.mutate_unit(Request::AdminApprove {
            request_id: request_id.into(),
            mailbox_id: mailbox_id.into(),
            fingerprint: fingerprint.into(),
        })
    }

    // ── magas kockázat (Ú: új kód a kérésben) ──

    pub fn set_disabled(&self, request_id: &str, staff_id: &str, disabled: bool, code: &str) -> Result<()> {
        self.mutate_unit(Request::AdminStaffSetDisabled {
            request_id: request_id.into(),
            staff_id: staff_id.into(),
            disabled,
            totp_code: norm_code(code)?,
        })
    }

    pub fn remove(&self, request_id: &str, staff_id: &str, code: &str) -> Result<()> {
        self.mutate_unit(Request::AdminStaffRemove {
            request_id: request_id.into(),
            staff_id: staff_id.into(),
            totp_code: norm_code(code)?,
        })
    }

    pub fn set_role(&self, request_id: &str, staff_id: &str, admin: bool, code: &str) -> Result<()> {
        self.mutate_unit(Request::AdminStaffSetRole {
            request_id: request_id.into(),
            staff_id: staff_id.into(),
            role: if admin { "admin" } else { "member" }.into(),
            totp_code: norm_code(code)?,
        })
    }

    pub fn reset_2fa(&self, request_id: &str, staff_id: &str, code: &str) -> Result<()> {
        self.mutate_unit(Request::Admin2faReset {
            request_id: request_id.into(),
            staff_id: staff_id.into(),
            totp_code: norm_code(code)?,
        })
    }

    // ── aláírás az admin gépén és közzététel (Ú) ──

    /// A kiexportált cégkulcs feloldása. Csak ennek a szervezetnek a kulcsa fogadható el (az eszközön
    /// rögzített ujjlenyomat), különben hiba, mielőtt bármi aláíródna.
    pub fn unlock_key(&self, path: &Path, password: &[u8]) -> Result<OrgSigner> {
        if password.is_empty() {
            return Err(anyhow!("Enter the admin password of the organisation key."));
        }
        let meta = fs::metadata(path).with_context(|| format!("Cannot read {}", path.display()))?;
        if !meta.is_file() || meta.len() > 64 * 1024 {
            return Err(anyhow!("{} is not an organisation key file", path.display()));
        }
        let data = fs::read(path).with_context(|| format!("Cannot read {}", path.display()))?;
        let f: OrgKeyFile = serde_json::from_slice(&data)
            .map_err(|_| anyhow!("{} is not an organisation key file", path.display()))?;
        let fp = f.public.fingerprint()?;
        if !self.is_own_root(&fp) {
            return Err(anyhow!(
                "This key file belongs to another organisation ({}…), not to this server's ({}…).",
                &fp[..16.min(fp.len())],
                &self.org_fp[..16.min(self.org_fp.len())]
            ));
        }
        let signer = crate::org::unlock_org_key(&f, password)?;
        if !self.is_own_root(&signer.fingerprint) {
            return Err(anyhow!("The organisation key does not match the pinned organisation"));
        }
        Ok(signer)
    }

    /// A közzététel tervezése és aláírása (helyben; semmi nem megy el). `new_policy`: új házirend,
    /// különben a könyvtár (és a meglévő házirend újraaláírása).
    pub fn plan(&self, signer: &OrgSigner, new_policy: Option<crate::org::policy::PolicySettings>) -> Result<sorg::Publication> {
        if !self.is_own_root(&signer.fingerprint) {
            return Err(anyhow!("The organisation key does not match the pinned organisation"));
        }
        let inputs = self.publish_inputs()?;
        let mode = if new_policy.is_some() { sorg::DirectoryMode::IfPublished } else { sorg::DirectoryMode::Always };
        sorg::build_publication(signer, &inputs, now_secs(), mode, new_policy, true)
    }

    /// 3e-2: az új csoportlista aláírása helyben (semmi nem megy el). A tagoknak a szerver mostani
    /// dolgozói közül kell lenniük (a szerver is ellenőrzi).
    pub fn plan_groups(&self, signer: &OrgSigner, inputs: &AdminPublishInputs, groups: Vec<crate::org::groups::OrgGroup>) -> Result<sorg::Publication> {
        if !self.is_own_root(&signer.fingerprint) {
            return Err(anyhow!("The organisation key does not match the pinned organisation"));
        }
        sorg::build_groups_publication(signer, inputs, now_secs(), groups)
    }

    /// 3e-2: az aláírt csoportlista közzététele. Ú: új kód kell (csoportmódosítás = magas kockázat).
    pub fn publish_groups(&self, request_id: &str, p: &sorg::Publication, code: &str) -> Result<AdminPublishedBody> {
        if p.groups.is_none() || p.directory.is_some() || p.policy.is_some() {
            return Err(anyhow!("Internal error: a group publication carries only the group list"));
        }
        let body = serde_json::to_vec(&p.signed_docs())?;
        if body.len() as u64 > MAX_ADMIN_DOCS_BODY {
            return Err(anyhow!("The signed documents are too large"));
        }
        let totp_code = norm_code(code)?;
        self.mutate(Request::AdminPublishGroups { request_id: request_id.into(), totp_code }, &body, MAX_ADMIN_BODY)
    }

    /// Az aláírt könyvtár (vagy házirend) közzététele. Ú: új kód kell.
    pub fn publish(
        &self,
        request_id: &str,
        p: &sorg::Publication,
        policy: bool,
        delete_expired: bool,
        code: &str,
    ) -> Result<AdminPublishedBody> {
        let body = serde_json::to_vec(&p.signed_docs())?;
        if body.len() as u64 > MAX_ADMIN_DOCS_BODY {
            return Err(anyhow!("The signed documents are too large"));
        }
        let totp_code = norm_code(code)?;
        let req = if policy {
            Request::AdminPublishPolicy { request_id: request_id.into(), delete_expired, totp_code }
        } else {
            Request::AdminPublishDirectory { request_id: request_id.into(), totp_code }
        };
        self.mutate(req, &body, MAX_ADMIN_BODY)
    }
}

// ───────────────────────── 3f-2a: távoli import (kliens, felület nélkül) ─────────────────────────

/// A távoli import naplója a kódfájl mellett: `<out>.import-journal` (0600). **Kód nincs benne**, csak kötegenként
/// a kérés azonosítója, a nevek és az állapot; ebből tudja a folytatás, mi történt egy megszakadt kötegnél.
pub fn import_journal_path(out: &Path) -> PathBuf {
    let mut s = out.as_os_str().to_os_string();
    s.push(".import-journal");
    PathBuf::from(s)
}

/// Miért kér a távoli import TOTP-kódot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportCodeReason {
    /// A futás indítása (egy kód a teljes futásra, 5 perces ablakkal).
    Start,
    /// Lejárt a futás ablaka: a következő köteg új kóddal megy (az eddigiek megmaradnak).
    WindowExpired,
    /// A beírt kód ebben a 30 másodperces lépésben már elhasználódott: meg kell várni a következőt.
    CodeUsed,
}

/// A napló egy sora (JSON soronként).
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum JournalLine {
    Start { run_id: String, batches: usize, hours: u32 },
    /// A köteg elküldése ELŐTT (fsync), hogy egy megszakadásnál tudjuk, mit kell újrakérni.
    Pending { batch: usize, request_id: String, names: Vec<String>, sent_unix: u64 },
    /// A kódok a kódfájlban vannak.
    Done { batch: usize },
    /// A szerver elutasította: semmi nem jött létre belőle.
    Refused { batch: usize },
    /// A folytatás lezárta (név szerinti jelentés után).
    Resolved { batch: usize },
}

/// Egy sikeres távoli import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteImportOutcome {
    pub added: usize,
    pub with_code: usize,
    pub codes_file: PathBuf,
    /// `skip_existing`: a kihagyott, már meglévő dolgozók (a hívó kiírja őket).
    pub skipped: Vec<crate::server::staff::csv_import::SkippedRow>,
}

/// Egy megszakadt távoli import folytatásának eredménye, név szerint.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportResumeReport {
    /// A kódjuk most került a kódfájlba (a szerver 10 percig tárolt válaszából, ugyanazzal a `request_id`-vel).
    pub recovered: Vec<String>,
    /// Létrejöttek, de a kódjuk elveszett: új kódot kell adni nekik (`AdminStaffCode` / `staff code`).
    pub need_new_code: Vec<String>,
    /// Nem jöttek létre: újra importálni kell őket.
    pub not_created: Vec<String>,
    /// Minden köteg kódja a kódfájlban van (nincs több teendő). Ha `false`, a maradék a `skip_existing`
    /// kapcsolóval importálható (a meglévők kihagyva, kiírva).
    pub complete: bool,
    /// A kódfájl a végleges nevén (a folytatás mindig lezárja a naplót és kiteszi a kódfájlt).
    pub codes_file: PathBuf,
}

/// Tesztekhez: horgok a távoli importhoz. A `RemoteAdmin`-ban vannak (nem szálhoz kötve), mert a panel
/// háttérszálon futtatja az importot.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct ImportHooks {
    /// Ennél a kötegnél (0-tól) a kódfájl írása elbukik (az újrapróbálás is).
    pub(crate) fail_codes_write_at: std::sync::Mutex<Option<usize>>,
    /// Minden köteg elküldése előtt hívódik (pl. a futás ablakának lezárására).
    #[allow(clippy::type_complexity)]
    pub(crate) before_batch: std::sync::Mutex<Option<Box<dyn Fn(usize) + Send>>>,
}

/// A kódok nullázása a fájlba írás után (a név és a „van-e kódja” megmarad).
fn wipe_codes(rows: &mut [AdminImportRow]) {
    use zeroize::Zeroize;
    for r in rows {
        if let Some(c) = r.code.as_mut() {
            c.zeroize();
        }
    }
}

/// A kódfájl helye a távoli importhoz: a helyi szabály ([`csv_import::codes_out_problem`]), és egy előző,
/// be nem fejezett távoli import naplója (azt előbb folytatni kell). `None`: a hely jó.
///
/// [`csv_import::codes_out_problem`]: crate::server::staff::csv_import::codes_out_problem
pub fn remote_codes_out_problem(out: &Path) -> Option<String> {
    let journal = import_journal_path(out);
    if fs::symlink_metadata(&journal).is_ok() {
        return Some(format!(
            "An earlier remote import into {} did not finish ({} exists). Resume it first.",
            out.display(),
            journal.display()
        ));
    }
    crate::server::staff::csv_import::codes_out_problem(out)
}

/// Van-e be nem fejezett távoli import ehhez a kódfájlhoz (a napló megvan).
pub fn import_unfinished(out: &Path) -> bool {
    fs::symlink_metadata(import_journal_path(out)).is_ok()
}

/// A napló legkorábbi le nem zárt kötegének elküldési ideje + 10 perc: eddig kérhető vissza a válasz
/// ugyanazzal a `request_id`-vel (utána a folytatás név szerint jelent). `None`: nincs ilyen köteg.
pub fn import_resend_deadline(out: &Path) -> Option<u64> {
    let lines = read_journal(&import_journal_path(out)).ok()?;
    let closed: std::collections::HashSet<usize> = lines
        .iter()
        .filter_map(|l| match l {
            JournalLine::Done { batch } | JournalLine::Refused { batch } | JournalLine::Resolved { batch } => Some(*batch),
            _ => None,
        })
        .collect();
    lines
        .iter()
        .filter_map(|l| match l {
            JournalLine::Pending { batch, sent_unix, .. } if !closed.contains(batch) => Some(*sent_unix),
            _ => None,
        })
        .min()
        .map(|t| t + crate::server::admin::IDEMPOTENCY_SECS)
}

/// A dolgozó állapota a távoli listából (ugyanazok a szavak, mint a `StaffView::status`).
fn remote_status(s: &AdminStaff) -> &'static str {
    if s.disabled {
        "disabled"
    } else if s.devices > 0 {
        "active"
    } else if s.pending_until.is_some() {
        "waiting for enrolment"
    } else {
        "no valid code"
    }
}

fn journal_append(f: &mut fs::File, line: &JournalLine) -> Result<()> {
    let mut t = serde_json::to_string(line)?;
    t.push('\n');
    crate::server::staff::csv_import::append_synced(f, &t)
}

fn read_journal(path: &Path) -> Result<Vec<JournalLine>> {
    let text = fs::read_to_string(path).with_context(|| format!("Cannot read {}", path.display()))?;
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).map_err(|_| anyhow!("{} is damaged", path.display())))
        .collect()
}

/// A kódfájl sorai egy válaszból (a hívó `Zeroizing`-be teszi).
fn import_codes_lines(rows: &[AdminImportRow]) -> String {
    use crate::server::staff::csv_import::{csv_out_line, utc_string, NO_CODE_NOTE};
    let mut text = String::new();
    for r in rows {
        match (&r.code, r.expires_unix) {
            (Some(c), Some(exp)) => text.push_str(&csv_out_line(&[&r.name, c, &utc_string(exp), ""])),
            _ => text.push_str(&csv_out_line(&[&r.name, "", "", NO_CODE_NOTE])),
        }
    }
    text
}

impl RemoteAdmin {
    /// A szerver ismeri-e a távoli importot (`staff-import-v1`). A régebbi szerver az ismeretlen műveletre
    /// bontja a kapcsolatot, ezért ezt előbb nézzük meg, és érthető hibát adunk.
    pub fn require_import(&self) -> Result<()> {
        let caps = self.open()?.conn.server_caps()?;
        if !caps.iter().any(|c| c == CAP_STAFF_IMPORT) {
            return Err(anyhow!(
                "This server cannot import employees remotely (it runs an older version). Use the command line on the \
                 server (twobsecret-server staff import FILE.csv), or update twobsecret-server."
            ));
        }
        Ok(())
    }

    /// Egy importköteg (legfeljebb 50 név). A futás első kötege (és a lejárt ablak utáni) új kódot visz, a
    /// többi üreset. Hálózati hibánál egyszer újra, ugyanazzal a `request_id`-vel.
    pub fn import_batch(&self, request_id: &str, run_id: &str, code: &str, hours: u32, names: &[String]) -> Result<AdminImportBody> {
        let totp_code = if code.trim().is_empty() { String::new() } else { norm_code(code)? };
        self.mutate(
            Request::AdminStaffImport {
                request_id: request_id.into(),
                run_id: run_id.into(),
                totp_code,
                hours,
                names: names.to_vec(),
            },
            &[],
            MAX_ADMIN_BODY,
        )
    }

    /// Előnézet távolról: a szerver dolgozólistájával, ugyanazzal az ellenőrző kóddal, mint helyben
    /// (`parse_staff_csv`, `split_existing`, `capacity_error`). Nem küld semmit a nevekből. Ha a szerver
    /// régebbi (nincs `staff-import-v1`), érthető hiba. A fájl hibái a terv `errors` listájában vannak.
    /// A `with_code` itt becslés (a futás 256 kódja és a szerver nyitott kódjai); a pontos számot a válasz adja.
    pub fn plan_import(&self, data: &[u8], skip_existing: bool) -> Result<crate::server::staff::csv_import::ImportPlan> {
        use crate::server::staff::csv_import as imp;
        self.require_import()?;
        let staff = self.staff()?;
        let mut plan =
            imp::ImportPlan { rows: Vec::new(), errors: Vec::new(), skipped: Vec::new(), with_code: 0, existing: staff.len() };
        let rows = match imp::parse_staff_csv(data) {
            Ok(rows) => rows,
            Err(e) => {
                plan.errors = e;
                return Ok(plan);
            }
        };
        let existing: Vec<(String, &'static str)> = staff.iter().map(|s| (s.name.clone(), remote_status(s))).collect();
        (plan.rows, plan.skipped, plan.errors) = imp::split_existing(rows, &existing, skip_existing);
        plan.errors.extend(imp::capacity_error(staff.len(), plan.rows.len()));
        if plan.rows.len() > IMPORT_DAY_ROWS {
            plan.errors.push(imp::CsvError {
                line: 0,
                msg: format!(
                    "{} employees to add, but at most {IMPORT_DAY_ROWS} can be added remotely in 24 hours: split the file, \
                     or use the command line on the server (twobsecret-server staff import), which has no such limit",
                    plan.rows.len()
                ),
            });
        }
        if plan.errors.is_empty() {
            let open = staff.iter().filter(|s| s.pending_until.is_some()).count();
            let free = crate::server::staff::MAX_OPEN_STAFF_CODES.saturating_sub(open);
            plan.with_code = plan.rows.len().min(IMPORT_RUN_CODES).min(free);
        }
        Ok(plan)
    }

    /// A teljes CSV-import távolról (előnézet + futás). Hibás fájlnál semmi nem megy el.
    pub fn import_csv(
        &self,
        data: &[u8],
        hours: u32,
        out: &Path,
        skip_existing: bool,
        code: &mut dyn FnMut(ImportCodeReason) -> Option<String>,
    ) -> Result<RemoteImportOutcome> {
        let plan = self.plan_import(data, skip_existing)?;
        self.run_import(&plan, hours, out, "skip-existing", code, &mut |_| {})
    }

    /// Egy előnézett terv végrehajtása. A kódok kötegenként azonnal a `<out>.partial` fájlba kerülnek (0600),
    /// előtte a napló `pending` sort kap; írás után a kódok nullázódnak. A `code` hívás adja a TOTP-kódot
    /// (indításkor, lejárt ablaknál, és ha a beírt kód már elhasználódott); `None` = megállás. A `progress`
    /// minden sikeres köteg után hívódik. Ha a szerver elutasít, a hiba a szerver hibakódját is viszi
    /// (`refusal_code`), és név szerint megmondja, mi készült el.
    pub fn run_import(
        &self,
        plan: &crate::server::staff::csv_import::ImportPlan,
        hours: u32,
        out: &Path,
        skip_flag: &str,
        code: &mut dyn FnMut(ImportCodeReason) -> Option<String>,
        progress: &mut dyn FnMut(crate::server::staff::csv_import::ImportProgress),
    ) -> Result<RemoteImportOutcome> {
        use crate::server::staff::csv_import as imp;
        if !plan.errors.is_empty() {
            return Err(anyhow!("Nothing was sent; fix the file first:\n  {}", imp::errors_text(&plan.errors, skip_flag)));
        }
        if plan.rows.is_empty() {
            return Err(anyhow!("Nothing to import: every employee in the file already exists."));
        }
        if !(1..=720).contains(&hours) {
            return Err(anyhow!("The code validity must be 1-720 hours"));
        }
        if let Some(problem) = remote_codes_out_problem(out) {
            return Err(anyhow!("{problem}"));
        }
        let journal = import_journal_path(out);
        let partial = imp::partial_path(out);
        let mut f = imp::create_private(&partial)?;
        imp::append_synced(&mut f, &format!("{}\r\n", imp::OUT_HEADER))?;
        let mut j = imp::create_private(&journal)?;
        let run_id = new_request_id();
        let batches: Vec<&[(usize, String)]> = plan.rows.chunks(MAX_IMPORT_NAMES).collect();
        journal_append(&mut j, &JournalLine::Start { run_id: run_id.clone(), batches: batches.len(), hours })?;
        let mut step = imp::ImportProgress { batch: 0, batches: batches.len(), rows_done: 0, rows_total: plan.rows.len() };
        let ask = |code: &mut dyn FnMut(ImportCodeReason) -> Option<String>, why| code(why).map(Zeroizing::new);
        let Some(mut totp) = ask(code, ImportCodeReason::Start) else {
            drop((f, j));
            let _ = fs::remove_file(&partial);
            let _ = fs::remove_file(&journal);
            return Err(anyhow!("A two-factor code is needed to start the import. No employee was added."));
        };
        progress(step);
        let (mut added, mut with_code): (Vec<String>, usize) = (Vec::new(), 0);
        // név szerinti összefoglaló egy megálláskor (kód nincs benne)
        let stopped = |added: &[String], why: String| -> String {
            if added.is_empty() {
                // semmi nem jött létre: a két üres fájl nem kell
                let _ = fs::remove_file(&partial);
                let _ = fs::remove_file(&journal);
                format!("{why}\nNo employee was added.")
            } else {
                format!(
                    "{why}\nAdded before the stop ({} employees): {}.\nTheir codes are in {} (keep it secret). \
                     Finish with resume (it closes the journal {}), then import the rest with {skip_flag} and a new \
                     codes file.",
                    added.len(),
                    added.join(", "),
                    partial.display(),
                    journal.display()
                )
            }
        };
        for (i, batch) in batches.iter().enumerate() {
            let names: Vec<String> = batch.iter().map(|r| r.1.clone()).collect();
            let request_id = new_request_id();
            #[cfg(test)]
            if let Some(h) = self.hooks.before_batch.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                h(i)
            }
            journal_append(
                &mut j,
                &JournalLine::Pending { batch: i, request_id: request_id.clone(), names: names.clone(), sent_unix: now_secs() },
            )?;
            let mut body = loop {
                match self.import_batch(&request_id, &run_id, &totp, hours, &names) {
                    Ok(b) => break b,
                    // Lejárt az ablak, vagy a beírt kód ebben a 30 másodperces lépésben már elhasználódott (pl. az
                    // indító kód): új kódot kérünk, és ugyanazt a köteget küldjük ugyanazzal a request_id-vel.
                    // A szerver az elhasznált kódot nem számolja hibás próbának.
                    Err(e)
                        if (refusal_code(&e).as_deref() == Some(E_TOTP_REQUIRED) && totp.is_empty())
                            || (refusal_code(&e).as_deref() == Some(E_TOTP_USED) && !totp.is_empty()) =>
                    {
                        let why = if refusal_code(&e).as_deref() == Some(E_TOTP_USED) {
                            ImportCodeReason::CodeUsed
                        } else {
                            ImportCodeReason::WindowExpired
                        };
                        match ask(code, why) {
                            Some(c) => totp = c,
                            None => {
                                journal_append(&mut j, &JournalLine::Refused { batch: i })?;
                                return Err(anyhow!(
                                    "{}",
                                    stopped(&added, format!("The import stopped at line {}: no new code was given.", batch[0].0))
                                ));
                            }
                        }
                    }
                    // A szerver elutasította: a hibakód megmarad (a panel a 3d-3 szerint kezeli), a szerver szövege
                    // a végén.
                    Err(e) if is_server_refusal(&e) => {
                        journal_append(&mut j, &JournalLine::Refused { batch: i })?;
                        let summary = stopped(&added, format!("The batch starting at line {} was not added.", batch[0].0));
                        return Err(anyhow::Error::new(ServerRefused(format!("{summary}\n{e:#}"))));
                    }
                    // Hálózat: nem tudni, a szerver végrehajtotta-e. A napló `pending` marad: a folytatás 10 percen
                    // belül ugyanazzal a request_id-vel újrakéri (kétszer nem jön létre), utána név szerint jelent.
                    Err(e) => {
                        return Err(anyhow!(
                            "{e:#}\nThe answer for the batch starting at line {} did not arrive; it may or may not have \
                             been added. Resume the import within 10 minutes (it asks again with the same request id), \
                             later it lists the names that need a new code.",
                            batch[0].0
                        ))
                    }
                }
            };
            totp = Zeroizing::new(String::new());
            let text = Zeroizing::new(import_codes_lines(&body.rows));
            let codes_here = body.rows.iter().filter(|r| r.code.is_some()).count();
            wipe_codes(&mut body.rows);
            let mut write = || -> Result<()> {
                #[cfg(test)]
                if *self.hooks.fail_codes_write_at.lock().unwrap_or_else(|e| e.into_inner()) == Some(i) {
                    return Err(anyhow!("simulated write failure"));
                }
                imp::append_synced(&mut f, &text)
            };
            if write().is_err() {
                // újrapróbálás: a szerver 10 percig ugyanazt a választ adja ugyanerre a request_id-re
                let again = self.import_batch(&request_id, &run_id, "", hours, &names).map(|mut b| {
                    let t = Zeroizing::new(import_codes_lines(&b.rows));
                    wipe_codes(&mut b.rows);
                    t
                });
                let ok = matches!(again, Ok(ref t) if **t == *text) && write().is_ok();
                if !ok {
                    return Err(anyhow!(
                        "The employees of the batch starting at line {} were added, but their codes could not be written \
                         to {}. Resume the import within 10 minutes (the server gives the same answer again); after that \
                         it lists them by name for new codes.",
                        batch[0].0,
                        partial.display()
                    ));
                }
            }
            drop(text);
            journal_append(&mut j, &JournalLine::Done { batch: i })?;
            with_code += codes_here;
            added.extend(body.rows.into_iter().map(|r| r.name));
            step.batch = i + 1;
            step.rows_done = added.len();
            progress(step);
        }
        drop(f);
        drop(j);
        imp::publish_codes(&partial, out)?;
        fs::remove_file(&journal)?;
        Ok(RemoteImportOutcome { added: added.len(), with_code, codes_file: out.to_path_buf(), skipped: plan.skipped.clone() })
    }

    /// Egy megszakadt távoli import folytatása a napló alapján. A le nem zárt kötegeket 10 percen belül
    /// ugyanazzal a `request_id`-vel újrakéri (a szerver a tárolt választ adja, kétszer nem hajt végre semmit),
    /// és a kódokat a `.partial` fájlba írja. Később, vagy ha ez nem megy, a dolgozólistából név szerint
    /// megmondja, ki jött létre kód nélkül (új kód kell) és ki nem (újra kell importálni). Kódot nem kér.
    pub fn resume_import(&self, out: &Path) -> Result<ImportResumeReport> {
        use crate::server::staff::csv_import as imp;
        let journal = import_journal_path(out);
        let lines = read_journal(&journal)?;
        let Some(JournalLine::Start { run_id, batches, hours }) = lines.first().cloned() else {
            return Err(anyhow!("{} is damaged (no start line)", journal.display()));
        };
        let mut pending: Vec<(usize, String, Vec<String>, u64)> = Vec::new();
        let (mut closed, mut done) = (std::collections::HashSet::new(), std::collections::HashSet::new());
        for l in &lines[1..] {
            match l {
                JournalLine::Pending { batch, request_id, names, sent_unix } => {
                    pending.push((*batch, request_id.clone(), names.clone(), *sent_unix))
                }
                JournalLine::Done { batch } => {
                    closed.insert(*batch);
                    done.insert(*batch);
                }
                JournalLine::Refused { batch } | JournalLine::Resolved { batch } => {
                    closed.insert(*batch);
                }
                JournalLine::Start { .. } => return Err(anyhow!("{} is damaged", journal.display())),
            }
        }
        pending.retain(|p| !closed.contains(&p.0));
        let partial = imp::partial_path(out);
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&partial)
            .with_context(|| format!("Cannot open {}", partial.display()))?;
        let mut j = fs::OpenOptions::new().append(true).open(&journal)?;
        let mut report = ImportResumeReport::default();
        let mut staff_names: Option<std::collections::HashSet<String>> = None;
        for (batch, request_id, names, sent) in pending {
            if now_secs().saturating_sub(sent) <= crate::server::admin::IDEMPOTENCY_SECS {
                if let Ok(mut body) = self.import_batch(&request_id, &run_id, "", hours, &names) {
                    let text = Zeroizing::new(import_codes_lines(&body.rows));
                    wipe_codes(&mut body.rows);
                    imp::append_synced(&mut f, &text)?;
                    journal_append(&mut j, &JournalLine::Done { batch })?;
                    done.insert(batch);
                    report.recovered.extend(body.rows.into_iter().map(|r| r.name));
                    continue;
                }
            }
            // név szerint a dolgozólistából (a kódjuk nem állítható vissza)
            if staff_names.is_none() {
                staff_names = Some(self.staff()?.into_iter().map(|s| s.name.to_lowercase()).collect());
            }
            let have = staff_names.as_ref().ok_or_else(|| anyhow!("no staff list"))?;
            for n in names {
                if have.contains(&n.to_lowercase()) {
                    report.need_new_code.push(n);
                } else {
                    report.not_created.push(n);
                }
            }
            journal_append(&mut j, &JournalLine::Resolved { batch })?;
        }
        report.complete = (0..batches).all(|b| done.contains(&b));
        drop(f);
        drop(j);
        // Minden bizonytalan köteg eldőlt: a kódfájl a végleges nevére kerül, a napló törlődik. A soha el
        // nem küldött kötegek nevei nincsenek a naplóban: azokat a `skip_existing` import veszi fel.
        imp::publish_codes(&partial, out)?;
        fs::remove_file(&journal)?;
        report.codes_file = out.to_path_buf();
        Ok(report)
    }
}

fn norm_code(code: &str) -> Result<String> {
    crate::totp::normalize_code(code).ok_or_else(|| {
        anyhow!(
            "Enter a NEW {}-digit code from your authenticator app (high-risk actions need a fresh code each time).",
            crate::totp::DIGITS
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A kapu hibái érthető szöveget kapnak; a sebességkorlát a tömeges kilépés útját is megmondja.
    #[test]
    fn admin_errors_have_clear_texts() {
        let text = |code: &str| format!("{:#}", check_ok(Response::err(code)).unwrap_err());
        let rate = text(E_ADMIN_RATE);
        assert!(rate.contains("mass exit") && rate.contains("twobsecret-admin --dir") && rate.contains("staff disable"), "{rate}");
        assert!(rate.contains("5 per hour") && rate.contains("10 per 24 hours"), "{rate}");
        assert!(text(E_ADMIN_SELF).contains("your own account"));
        assert!(text(E_ADMIN_LAST).contains("last active administrator"));
        assert!(text(E_ADMIN_DISABLED).contains("organisation key is still stored"));
        for code in [
            E_ADMIN_DISABLED, E_ADMIN_RATE, E_ADMIN_SELF, E_ADMIN_LAST, E_ADMIN_NOT_DISABLED, E_ADMIN_CONFIRM,
            E_ADMIN_DOC, E_ADMIN_REUSED, E_ADMIN_TARGET_DISABLED, E_ADMIN_EXISTS, E_ADMIN_STALE, E_ADMIN_IMPORT_LIMIT,
        ] {
            let e = check_ok(Response::err(code)).unwrap_err();
            assert!(!format!("{e:#}").starts_with("The server reported an error"), "{code}");
            assert_eq!(refusal_code(&e).as_deref(), Some(code));
        }
        assert_eq!(refusal_code(&anyhow!("network down")), None);
    }
}
