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
    fn call_once(&self, req: &Request, body: &[u8], max: u64) -> Result<Vec<u8>> {
        let mut inbox = self.open()?;
        let (resp, len) = inbox.conn.call_raw(req, body)?;
        check_ok(resp)?;
        read_body(&mut inbox.conn.tls, len, max)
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
            E_ADMIN_DOC, E_ADMIN_REUSED, E_ADMIN_TARGET_DISABLED, E_ADMIN_EXISTS, E_ADMIN_STALE,
        ] {
            let e = check_ok(Response::err(code)).unwrap_err();
            assert!(!format!("{e:#}").starts_with("The server reported an error"), "{code}");
            assert_eq!(refusal_code(&e).as_deref(), Some(code));
        }
        assert_eq!(refusal_code(&anyhow!("network down")), None);
    }
}
