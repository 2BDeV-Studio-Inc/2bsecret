//! 2. fázis: a postaláda-protokoll közös részei (kliens és szerver).
//!
//! A protokoll szándékosan NEM HTTP: egy szűk, saját, hosszelőtagos keretezés
//! TLS 1.3 fölött. Nincs kérés-értelmező, fejléc-kezelés, átirányítás vagy
//! chunked kódolás, amiben hiba lehetne; minden keret szigorúan korlátozott.
//!
//! Keret: `json_hossz u32 BE ‖ JSON ‖ test_hossz u64 BE ‖ test`.
//!
//! A tartalom (a `.2brecip` fájl) a szerver számára átlátszatlan bájt: a
//! szerver nem lát fájlnevet, feladót, címzettet vagy tartalmat. A TLS csak
//! mélységi védelem (és a hitelesítés kötése), a titkosság E2E.

use super::*;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::sync::Arc;

pub const ALPN: &[u8] = b"2bsp/1";
/// A JSON-rész legnagyobb mérete.
pub const MAX_JSON: usize = 16 * 1024;
/// Egy feltöltött/letöltött darab mérete (az utolsó rövidebb lehet).
pub const PART_SIZE: u64 = 4 * 1024 * 1024;
/// Legfeljebb ennyi darabból állhat egy fájl.
pub const MAX_PARTS: u64 = 4096;
pub const AUTH_DOMAIN: &[u8] = b"2BSP auth v1\0";
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-2BSP-auth-v1";
pub const SERVER_CODE_PREFIX: &str = "2bsrv1:";
pub const MAX_PINS: usize = 4;

// ───────────────────────── Üzenetek ─────────────────────────

/// Kérések. A `deny_unknown_fields` miatt egy ismeretlen mező hiba.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Ping {},
    /// Új postaláda egyszer használatos beléptető tokennel.
    Enroll { token_b64: String, mak_pub_b64: String },
    /// Tulajdonosi belépés, 1. lépés: kihívás kérése.
    AuthBegin { mailbox_id: String },
    /// Tulajdonosi belépés, 2. lépés: az exporter-hez kötött aláírás.
    AuthFinish { sig_b64: String },
    // ── tulajdonosi műveletek (hitelesített kapcsolat) ──
    List {},
    Download { fid: String, part: u64 },
    Delete { fid: String },
    AddToken { token_hash_b64: String },
    RevokeToken { token_hash_b64: String },
    ListTokens {},
    /// A postaládában lévő prekey-ek száma.
    PrekeyCount {},
    /// Prekey-ek feltöltése (a test: JSON-tömb `PrekeyPublic`-okkal).
    PutPrekeys {},
    /// Az összes (nem használt) prekey törlése.
    ClearPrekeys {},
    // ── feltöltői műveletek (feltöltő-token) ──
    /// Egy prekey kikérése (a szerver atomikusan kiadja és törli); a válasz teste a prekey JSON.
    FetchPrekey { mailbox_id: String, token_b64: String },
    UploadBegin { mailbox_id: String, token_b64: String, total_len: u64 },
    UploadPart { mailbox_id: String, token_b64: String, fid: String, index: u64 },
    UploadStatus { mailbox_id: String, token_b64: String, fid: String },
    UploadCommit { mailbox_id: String, token_b64: String, fid: String },
    // ── vállalati mód (tulajdonosi belépés kell) ──
    /// Identitás-igénylés beküldése a cégkönyvtárhoz (a test: `org::IdentityClaim` JSON).
    SubmitIdentity {},
    /// Az aláírt pillanatkép lekérése. Ha a kiadott változat nem nagyobb, mint `since`,
    /// a válasz test nélküli (`dir_version` = a kiadott változat): nincs változás.
    DirSnapshot { since: u64 },
    /// Egy dolgozó tanúsítványai (a test: `Vec<org::SignedCert>` JSON); a kliens ellenőrzi.
    DirGet { staff_id: String },
    /// A gyökérkulcs publikus fele (a test: `org::OrgPublicKey` JSON). Csak az 1. fázisú
    /// (ujjlenyomat nélküli kóddal csatlakozott) eszközök átállásához; ellenőrzendő.
    OrgInfo {},
    // ── 3a: TOTP a szerver felé (tulajdonosi belépés kell; képesség: `totp-v1`) ──
    /// A dolgozó TOTP-állapota (`Response::totp`).
    TotpStatus {},
    /// Beállítás kezdete: új titok (`Response::totp`: base32 és `otpauth://`).
    TotpEnrollBegin {},
    /// Az első kód: megerősíti a titkot; siker esetén munkamenet-jegy.
    TotpEnrollFinish { code: String },
    /// Kód a munkamenethez; siker esetén munkamenet-jegy.
    TotpVerify { code: String },
    /// Korábban kapott munkamenet-jegy beváltása egy új kapcsolaton.
    AuthTicket { ticket_b64: String },
    // ── 3c: aláírt házirend (tulajdonosi belépés kell; képesség: `policy-v1`) ──
    /// Az aláírt házirend (`org::policy`). Ha a kiadott változat nem nagyobb, mint `since`, a
    /// válasz test nélküli (`policy_version` = a kiadott változat): nincs változás.
    PolicyGet { since: u64 },
    // ── 3d: távoli admin (képesség: `admin-v1`). Minden `Admin*` kérés a közös kapun megy át:
    // MAK-belépés, aktív dolgozó, admin a `staff.json`-ban ÉS a tanúsítványban, TOTP-munkamenet,
    // bekapcsolt távoli mód (a cégkulcs nincs a szerveren). Lásd docs/PHASE3D-PERMISSIONS.md. A
    // válasz teste JSON (`Admin*Body`), a hossza legfeljebb `MAX_ADMIN_BODY`.
    /// A dolgozók listája (`AdminStaffBody`).
    AdminStaffList {},
    /// Az eszközök, a beküldött ujjlenyomatok, a tanúsítványok és a könyvtár állapota (`AdminDevicesBody`).
    AdminDevices {},
    /// Az aktuális aláírt házirend és a legnagyobb kiadott változat (`AdminPolicyBody`).
    AdminPolicyGet {},
    /// Hány kézbesített üzenet törlődne ilyen megőrzési idő mellett (`AdminRetentionBody`).
    AdminRetentionPreview { retention_days: u32 },
    // ── 3d-2: módosító műveletek. Mindegyik visz egy `request_id`-t (32 hex, a panel választja): ugyanaz
    // az azonosító ugyanazzal a kéréssel újraküldve a már kész választ kapja (idempotencia, 10 percig),
    // mással `admin_request_reused`. TOTP-szint: **S** = 5 percen belül megadott kód a munkamenetben,
    // **Ú** = a kérés maga visz egy új, még fel nem használt kódot (`totp_code`).
    /// A cég aláírásához kellő adatok (`AdminPublishInputs`): a kiadott könyvtár és házirend, az
    /// eszközök igénylései. Olvasó művelet (J); a panel ebből helyben tervez és ír alá.
    AdminPublishInputs {},
    /// Új dolgozó és az első kódja (`AdminCodeBody`). S.
    AdminStaffAdd { request_id: String, name: String, hours: u32 },
    /// Új kód egy dolgozónak; a régi, fel nem használt kódja érvénytelen (`AdminCodeBody`). S.
    AdminStaffCode { request_id: String, staff_id: String, hours: u32 },
    /// Egy eszköz jóváhagyásának rögzítése (a tanúsítvány a következő aláírt közzététellel jön). S.
    AdminApprove { request_id: String, mailbox_id: String, fingerprint: String },
    /// Letiltás / visszaengedés. Ú; önmagát és az utolsó admint nem; a letiltás sebességkorlátos.
    AdminStaffSetDisabled { request_id: String, staff_id: String, disabled: bool, totp_code: String },
    /// Végleges törlés (előtte le kell tiltani). Ú; önmagát és az utolsó admint nem; sebességkorlátos.
    AdminStaffRemove { request_id: String, staff_id: String, totp_code: String },
    /// Szerepkör (`member` / `admin`). Ú; önmagát nem; az utolsó admint nem fokozza le.
    AdminStaffSetRole { request_id: String, staff_id: String, role: String, totp_code: String },
    /// A dolgozó TOTP-titkának törlése (elveszett telefon); a munkamenetei megszűnnek. Ú; önmagáét nem.
    Admin2faReset { request_id: String, staff_id: String, totp_code: String },
    /// Az admin gépén aláírt könyvtár (és a vele újraaláírt házirend) közzététele. A test:
    /// `AdminSignedDocs` JSON. Ú. A szerver ugyanúgy ellenőrzi, mint a kliens, és a saját állapotával.
    AdminPublishDirectory { request_id: String, totp_code: String },
    /// Az admin gépén aláírt új házirend (és a vele újraaláírt könyvtár) közzététele. A test:
    /// `AdminSignedDocs` JSON. Ú. Ha üzenet törlődne miatta, `delete_expired = true` kell.
    AdminPublishPolicy { request_id: String, delete_expired: bool, totp_code: String },
    // ── 3e-2: csoportok (képesség: `groups-v1`) ──
    /// Az aláírt csoportlista (`org::groups`), mint a `PolicyGet`: ha a kiadott változat nem nagyobb,
    /// mint `since`, a válasz test nélküli (`groups_version` = a kiadott változat). Tulajdonosi belépés,
    /// aktív dolgozó.
    GroupsGet { since: u64 },
    /// Kötegelt előkulcs-kérés kollégák postaládáiból egy kapcsolaton (legfeljebb
    /// [`MAX_FETCH_PREKEYS`]). Csak tagsági (a belépett aktív dolgozó küld aktív dolgozóknak); a test
    /// `FetchPrekeysBody` JSON, a hiányzókat külön listában adja vissza. Új szerveroldali állapot nincs.
    FetchPrekeys { mailbox_ids: Vec<String> },
    /// Az admin gépén aláírt új csoportlista közzététele (a test: `AdminSignedDocs` JSON, csak
    /// `groups_b64`). Ú: azt változtatja meg, ki kap adatot egy csoportos küldésben.
    AdminPublishGroups { request_id: String, totp_code: String },
    // ── 3f-2a: távoli import (képesség: `staff-import-v1`) ──
    /// Dolgozók felvétele egy legfeljebb [`MAX_IMPORT_NAMES`] nevű kötegben, kötegen belül mindent vagy semmit
    /// (`AdminImportBody`, a kódokkal). Mindenki `member`. A futás (`run_id`, 32 hex, a panel választja) első
    /// kötegének egy új TOTP-kódot kell vinnie (`totp_code`, mint az Ú szintnél: elhasználódik); ez nyitja meg a
    /// futás 5 perces ablakát, amin belül a további kötegek kód nélkül mennek. Lejárt ablaknál `totp_required`:
    /// a következő köteg egy új kóddal megy, és újra megnyitja az ablakot (a futás számlálói maradnak). A
    /// munkamenet 5 perces „friss kód” ablaka (S szint) ehhez NEM elég. Korlátok a szerveren: futásonként
    /// legfeljebb [`IMPORT_RUN_CODES`] kód, a szerveren 24 óra alatt legfeljebb [`IMPORT_DAY_ROWS`] sor
    /// (`admin_import_limit`), a `MAX_STAFF` (`quota_exceeded`), létező név (`admin_exists`), hibás név
    /// (`bad_request`).
    AdminStaffImport { request_id: String, run_id: String, totp_code: String, hours: u32, names: Vec<String> },
}

/// Tagsági feltöltés jelzése: üres token a feltöltői kérésekben. Ilyenkor a szerver a
/// kapcsolat tulajdonosi belépését nézi (mindkét postaláda egy aktív dolgozóé legyen).
pub const MEMBER_TOKEN: &str = "";

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FileInfo {
    pub fid: String,
    pub size: u64,
    pub parts: u64,
    pub received_unix: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TokenInfo {
    pub token_hash_b64: String,
    pub files_today: u32,
    pub bytes_today: u64,
}

/// Válasz. Hiba esetén `ok = false`, és csak egy rövid, általános `error` kód
/// van benne (nem árul el belső állapotot).
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<FileInfo>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parts_present: Option<Vec<u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<Vec<TokenInfo>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prekey_count: Option<u32>,
    /// `DirSnapshot`: a kiadott pillanatkép változatszáma.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir_version: Option<u64>,
    /// `Ping`: a szerver képességei (additív mező; a régebbi szerver nem küldi, ilyenkor üres).
    /// Csak a `Ping` válaszában van: a kiadott (0.8.5-ös) kliensek nem küldenek `Ping`-et, így a
    /// `deny_unknown_fields` miatt sem törnek el.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caps: Option<Vec<String>>,
    /// A TOTP-műveletek válasza (csak azokban; a régi kliensek nem hívják őket).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<TotpInfo>,
    /// `PolicyGet`: a kiadott házirend változatszáma (csak abban a válaszban; a régi kliensek nem hívják).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<u64>,
    /// 3e-2 `GroupsGet`: a kiadott csoportlista változatszáma (csak abban a válaszban).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups_version: Option<u64>,
}

/// TOTP-állapot és -eredmény. A titok csak a `TotpEnrollBegin` válaszában van.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TotpInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled: Option<bool>,
    /// Ezen a kapcsolaton megvan-e már a TOTP-munkamenet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_b32: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_unix: Option<u64>,
}

impl Response {
    pub fn ok() -> Self {
        Self {
            ok: true,
            ..Self::default()
        }
    }
    pub fn err(code: &str) -> Self {
        Self {
            ok: false,
            error: Some(code.to_string()),
            ..Self::default()
        }
    }
}

/// Képesség: cégkönyvtár (2. fázis: `OrgInfo`, `SubmitIdentity`, `DirSnapshot`, `DirGet`, tagsági feltöltés).
pub const CAP_ORG: &str = "org-v1";
/// Képesség: TOTP a szerver felé (3a: `TotpStatus`, `TotpEnrollBegin`, `TotpEnrollFinish`, `TotpVerify`, `AuthTicket`).
pub const CAP_TOTP: &str = "totp-v1";
/// Képesség: aláírt házirend (3c: `PolicyGet`).
pub const CAP_POLICY: &str = "policy-v1";
/// Képesség: távoli admin (3d: `Admin*` műveletek).
pub const CAP_ADMIN: &str = "admin-v1";
/// Képesség: csoportok (3e-2: `GroupsGet`, `FetchPrekeys`, `AdminPublishGroups`).
pub const CAP_GROUPS: &str = "groups-v1";
/// Képesség: távoli import (3f-2a: `AdminStaffImport`). A régebbi szerver az ismeretlen műveletre a kapcsolatot
/// bontja, ezért a kliens előbb ezt nézi meg.
pub const CAP_STAFF_IMPORT: &str = "staff-import-v1";
/// Amit ez a szerver a `Ping` válaszában bejelent. Új műveletcsoport = új képesség (a meglévők nem változnak).
pub const SERVER_CAPS: &[&str] = &[CAP_ORG, CAP_TOTP, CAP_POLICY, CAP_ADMIN, CAP_GROUPS, CAP_STAFF_IMPORT];

/// 3f-2a: egy importköteg legfeljebb ennyi név (a helyi import kötegmérete is ennyi).
pub const MAX_IMPORT_NAMES: usize = 50;
/// 3f-2a: egy importfutás legfeljebb ennyi kódot kap (f1 = (i); a 256 nyitott kód korlátja mellett).
pub const IMPORT_RUN_CODES: usize = 256;
/// 3f-2a: a szerveren 24 óra alatt távolról legfeljebb ennyi sor vehető fel (f2 = (i); memóriában).
pub const IMPORT_DAY_ROWS: usize = 500;

// Hibakódok (a válaszban és a kliens hibaüzeneteiben).
pub const E_UNAUTHORIZED: &str = "unauthorized";
pub const E_BAD_REQUEST: &str = "bad_request";
pub const E_NOT_FOUND: &str = "not_found";
pub const E_QUOTA: &str = "quota_exceeded";
pub const E_TOO_LARGE: &str = "too_large";
pub const E_RATE: &str = "rate_limited";
pub const E_BUSY: &str = "busy";
pub const E_INTERNAL: &str = "internal";
/// A művelethez TOTP-munkamenet kell (3a). A régebbi kliens általános hibát lát.
pub const E_TOTP_REQUIRED: &str = "totp_required";
/// A TOTP már be van állítva (újra csak „Reset 2FA” után).
pub const E_TOTP_ENROLLED: &str = "totp_enrolled";
/// A TOTP-rekord nem használható (sérült, vagy megváltozott a szerverkulcs): „Reset 2FA” kell.
pub const E_TOTP_RESET: &str = "totp_reset_needed";
/// A kód jó, de már felhasználták (ugyanabban a 30 mp-es lépésben): a következőt kell beírni.
/// Nem számít hibás próbának.
pub const E_TOTP_USED: &str = "totp_code_used";
/// A cég aláírt házirendje tiltja (3c; pl. `allow_guests = false` mellett a tokenes feltöltés).
/// A régebbi kliens általános hibát lát.
pub const E_POLICY: &str = "policy_denied";
/// 3d: a hívó admin, de a távoli mód ki van kapcsolva, vagy a cégkulcs a szerveren van. Csak a
/// sikeres admin-azonosítás után jön (nem-admin ezt sem tudja meg).
pub const E_ADMIN_DISABLED: &str = "admin_disabled";
/// 3d: a letiltás / törlés sebességkorlátja (a kvótán felül).
pub const E_ADMIN_RATE: &str = "admin_rate_limited";
/// 3d-2: a művelet az admin saját magára nem megy távolról (helyben igen).
pub const E_ADMIN_SELF: &str = "admin_self";
/// 3d-2: az utolsó aktív admint nem lehet távolról letiltani, törölni vagy lefokozni.
pub const E_ADMIN_LAST: &str = "admin_last";
/// 3d-2: törölni csak letiltott dolgozót lehet.
pub const E_ADMIN_NOT_DISABLED: &str = "admin_not_disabled";
/// 3d-2: a házirend miatt tárolt üzenetek törlődnének: `delete_expired = true` kell.
pub const E_ADMIN_CONFIRM: &str = "admin_confirm_required";
/// 3d-2: a feltöltött aláírt dokumentum nem fogadható el (aláírás, változat, tartalom). A szerver
/// fájljai nem változnak.
pub const E_ADMIN_DOC: &str = "admin_document_rejected";
/// 3d-2: ez a `request_id` már egy másik (vagy még futó) kéréshez tartozik.
pub const E_ADMIN_REUSED: &str = "admin_request_reused";
/// 3d-2: a cél dolgozó le van tiltva (kódot nem kaphat; előbb vissza kell engedni).
pub const E_ADMIN_TARGET_DISABLED: &str = "admin_target_disabled";
/// 3d-2: ilyen nevű dolgozó már van.
pub const E_ADMIN_EXISTS: &str = "admin_exists";
/// 3f-2a: a távoli import 24 órás korlátja (`IMPORT_DAY_ROWS` sor) betelt; helyben (`staff import`) nincs ilyen.
pub const E_ADMIN_IMPORT_LIMIT: &str = "admin_import_limit";
/// 3d-2: a szerver állapota a panel utolsó frissítése óta megváltozott (pl. az eszköz más
/// identitást küldött, mint amit az admin látott); frissíteni és újra ellenőrizni kell.
pub const E_ADMIN_STALE: &str = "admin_stale";

// ───────────────────────── 3d: távoli admin, válasz-testek ─────────────────────────

/// Az `Admin*` válaszok testének felső korlátja.
pub const MAX_ADMIN_BODY: u64 = 8 * 1024 * 1024;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminStaff {
    pub id: String,
    pub name: String,
    pub created_unix: u64,
    pub disabled: bool,
    /// Admin a `staff.json`-ban (a tanúsítvány szerepköre az `AdminDevices`-ben látszik).
    pub admin: bool,
    pub devices: u32,
    pub pending_until: Option<u64>,
    /// A kétlépcsős belépés állapota: `off`, `pending`, `active`, `locked`, `broken`.
    pub totp: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminStaffBody {
    pub staff: Vec<AdminStaff>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminDevice {
    pub staff_id: String,
    pub name: String,
    pub mailbox_id: String,
    /// A beküldött identitás ujjlenyomata (ezt kell a dolgozóval összevetni).
    pub fingerprint: Option<String>,
    pub submitted_unix: Option<u64>,
    pub approved_unix: Option<u64>,
    /// `disabled`, `no-identity`, `pending`, `approved`, `key-changed`.
    pub state: String,
    pub cert_serial: Option<u64>,
    pub cert_not_after: Option<u64>,
    pub cert_role: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminPending {
    pub name: String,
    pub device: String,
    pub kind: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminDirectory {
    pub version: u64,
    pub issued_unix: u64,
    pub max_age_secs: u64,
    pub entries: u64,
    pub revocations: u64,
    pub pending: Vec<AdminPending>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminDevicesBody {
    pub devices: Vec<AdminDevice>,
    /// A kiadott könyvtár állapota (`None`: még nincs kiadva, vagy érvénytelen: `directory_error`).
    pub directory: Option<AdminDirectory>,
    pub directory_error: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminPolicyBody {
    /// Az aláírt `policy.json` szövege (a panel a saját horgonyával ellenőrzi), ha van.
    pub policy_json: Option<String>,
    /// A valaha kiadott legnagyobb változat: az új aláírásnak ennél nagyobbnak kell lennie.
    pub high_water: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminRetentionBody {
    pub files: u64,
    pub bytes: u64,
}

/// 3d-2: az `AdminPublishInputs` válaszának (`AdminPublishInputs`) és a feltöltött dokumentumoknak a
/// felső korlátja. A könyvtár legfeljebb 16 MiB, base64-ben 4/3-szoros, az igénylések hasonlóan.
pub const MAX_ADMIN_INPUTS_BODY: u64 = 64 * 1024 * 1024;
/// 3d-2: az `AdminSignedDocs` test felső korlátja.
pub const MAX_ADMIN_DOCS_BODY: u64 = 24 * 1024 * 1024;

/// 3d-2: egy eszköz a cég aláírásához (a helyi és a távoli panel ugyanebből tervez).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminInputDevice {
    pub staff_id: String,
    pub name: String,
    /// A `staff.json` szerepköre (`member` / `admin`).
    pub role: String,
    pub mailbox_id: String,
    /// A dolgozó vagy a postaláda le van tiltva.
    pub disabled: bool,
    /// A jóváhagyott identitás ujjlenyomata.
    pub approved_fp: Option<String>,
    /// A beküldött igénylés (`org::IdentityClaim` JSON), base64url; a panel maga ellenőrzi.
    pub claim_b64: Option<String>,
}

/// 3d-2: minden, ami egy aláíráshoz kell. Semmi titok nincs benne (nyilvános kulcsok, nevek).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct AdminPublishInputs {
    /// A kiadott, aláírt könyvtár (base64url), ha van.
    pub directory_b64: Option<String>,
    /// A kiadott, aláírt házirend (base64url), ha van.
    pub policy_b64: Option<String>,
    /// A valaha kiadott legnagyobb házirend-változat.
    pub policy_high_water: u64,
    pub devices: Vec<AdminInputDevice>,
    /// 3e-2: a kiadott, aláírt csoportlista (base64url), ha van.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups_b64: Option<String>,
    /// 3e-2: a valaha kiadott legnagyobb csoportlista-változat.
    #[serde(default)]
    pub groups_high_water: u64,
    /// 3e-2: a `staff.json` minden dolgozója (azonosító, név, letiltva), az eszköz nélküliek is: a
    /// csoporttagok ezek közül valók, és a törölt dolgozó az újraaláíráskor kimarad a csoportokból.
    #[serde(default)]
    pub staff: Vec<AdminInputStaff>,
}

/// 3e-2: egy dolgozó a csoportokhoz.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminInputStaff {
    pub id: String,
    pub name: String,
    pub disabled: bool,
}

/// 3d-2: az admin gépén aláírt dokumentumok (`AdminPublishDirectory` / `AdminPublishPolicy` teste).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct AdminSignedDocs {
    pub directory_b64: Option<String>,
    pub policy_b64: Option<String>,
    /// 3e-2: csoportlista (a könyvtár újraaláírásával együtt, vagy egyedül az `AdminPublishGroups`-ban).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups_b64: Option<String>,
}

/// 3d-2: a közzététel eredménye.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminPublishedBody {
    pub directory_version: Option<u64>,
    pub policy_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups_version: Option<u64>,
}

/// 3e-2: egy `FetchPrekeys` legfeljebb ennyi postaládát kérdez (a v8 fájl 256 bejegyzése).
pub const MAX_FETCH_PREKEYS: usize = 256;
/// 3e-2: a `FetchPrekeys` válasz testének felső korlátja (256 × 16 KiB).
pub const MAX_FETCH_PREKEYS_BODY: u64 = (MAX_FETCH_PREKEYS as u64) * 16 * 1024;

/// 3e-2: egy kiadott előkulcs (a kliens a címzett identitásával ellenőrzi az aláírását).
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct FetchedPrekey {
    pub mailbox_id: String,
    pub prekey: PrekeyPublic,
}

/// 3e-2: egy postaláda, ahonnan nem jött előkulcs. `reason`: `none` (elfogyott), `quota` (a napi
/// korlát), `unknown` (nem aktív dolgozó postaládája).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MissingPrekey {
    pub mailbox_id: String,
    pub reason: String,
}

/// 3e-2: a `FetchPrekeys` választeste.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct FetchPrekeysBody {
    pub prekeys: Vec<FetchedPrekey>,
    pub missing: Vec<MissingPrekey>,
}

/// 3d-2: egy kiadott csatlakozási kód (`AdminStaffAdd`, `AdminStaffCode`). A kód csak ebben a
/// válaszban látszik, a szerver nem tárolja olvashatóan.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminCodeBody {
    pub staff_id: String,
    pub name: String,
    pub code: String,
    pub expires_unix: u64,
}

/// 3f-2a: egy felvett dolgozó az importkötegből. A kód csak ebben a válaszban látszik; ha a futás kódkorlátja
/// vagy a 256 nyitott kód betelt, `code` üres (később `AdminStaffCode`-dal kap).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminImportRow {
    pub staff_id: String,
    pub name: String,
    pub code: Option<String>,
    pub expires_unix: Option<u64>,
}

/// 3f-2a: az `AdminStaffImport` választeste.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminImportBody {
    /// A felvett dolgozók, a kérés sorrendjében.
    pub rows: Vec<AdminImportRow>,
    /// A futás eddigi sorai és kódjai (ezzel a köteggel).
    pub run_rows: u64,
    pub run_codes: u64,
    /// A futás ablakának vége (ezután a következő köteg új kódot kér).
    pub window_until: u64,
    /// Ennyi sor mehet még ma (24 óra) távolról.
    pub day_rows_left: u64,
}

// ───────────────────────── Keretezés ─────────────────────────

pub fn write_msg<W: Write, T: Serialize>(w: &mut W, msg: &T, body: &[u8]) -> Result<()> {
    let json = serde_json::to_vec(msg)?;
    if json.len() > MAX_JSON {
        return Err(anyhow!("Message too large"));
    }
    w.write_all(&(json.len() as u32).to_be_bytes())?;
    w.write_all(&json)?;
    w.write_all(&(body.len() as u64).to_be_bytes())?;
    w.write_all(body)?;
    w.flush()?;
    Ok(())
}

/// A JSON-rész beolvasása (hossz-korláttal). A test hossza külön olvasandó.
pub fn read_json<R: Read, T: serde::de::DeserializeOwned>(r: &mut R) -> Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_JSON {
        return Err(anyhow!("Invalid message size"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    serde_json::from_slice(&buf).map_err(|_| anyhow!("Malformed message"))
}

pub fn read_body_len<R: Read>(r: &mut R) -> Result<u64> {
    let mut len = [0u8; 8];
    r.read_exact(&mut len)?;
    Ok(u64::from_be_bytes(len))
}

/// Test beolvasása a memóriába, a megadott korláttal.
pub fn read_body<R: Read>(r: &mut R, len: u64, max: u64) -> Result<Vec<u8>> {
    if len > max {
        return Err(anyhow!("Body too large"));
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

// ───────────────────────── Azonosítók, tokenek ─────────────────────────

pub fn hex_encode(bytes: &[u8]) -> String {
    hex_prefix(bytes, bytes.len() * 2)
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// 128 bites azonosító (postaláda, fájl): pontosan 32 kisbetűs hex karakter.
pub fn is_hex_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn random_hex_id() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    hex_encode(&b)
}

/// A feltöltő-token és a beléptető token hash-e (a szerver csak ezt tárolja).
pub fn token_hash(token: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"2BSP token v1\0");
    h.update(token);
    h.finalize().into()
}

pub fn new_token() -> [u8; 32] {
    let mut t = [0u8; 32];
    OsRng.fill_bytes(&mut t);
    t
}

pub fn encode_b64url(bytes: &[u8]) -> String {
    B64URL.encode(bytes)
}

/// 3d-2: base64url-dekódolás hosszkorláttal (a korlát a dekódolt bájtokra; a szöveget előbb méri).
pub fn decode_b64url(s: &str, max: u64) -> Result<Vec<u8>> {
    if s.len() as u64 > max.saturating_mul(4) / 3 + 4 {
        return Err(anyhow!("Encoded data too large"));
    }
    let v = B64URL.decode(s).map_err(|_| anyhow!("Invalid encoding"))?;
    if v.len() as u64 > max {
        return Err(anyhow!("Encoded data too large"));
    }
    Ok(v)
}

pub fn decode_token_b64url(s: &str) -> Result<[u8; 32]> {
    let v = B64URL
        .decode(s)
        .map_err(|_| anyhow!("Invalid token encoding"))?;
    v.as_slice()
        .try_into()
        .map_err(|_| anyhow!("Invalid token length"))
}

pub fn decode_hash_b64(s: &str) -> Option<[u8; 32]> {
    B64.decode(s).ok()?.as_slice().try_into().ok()
}

/// A tulajdonosi belépés aláírt üzenete: a kihívás ÉS a TLS-kapcsolat
/// exporter-értéke. Utóbbi miatt az aláírás csak EZEN a TLS-kapcsolaton
/// érvényes, egy közbeékelődő (vagy hamis szerver) nem tudja továbbítani.
pub fn auth_message(mailbox_id: &str, nonce: &[u8; 32], exporter: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(AUTH_DOMAIN.len() + 32 + 64);
    m.extend_from_slice(AUTH_DOMAIN);
    m.extend_from_slice(mailbox_id.as_bytes());
    m.extend_from_slice(nonce);
    m.extend_from_slice(exporter);
    m
}

// ───────────────────────── Prekey (3. fázis) ─────────────────────────

pub const PREKEY_X25519_LEN: usize = 32;
pub const PREKEY_ML_KEM_EK_LEN: usize = 1184;
pub const PREKEY_ED_SIG_LEN: usize = 64;
pub const PREKEY_ML_DSA_SIG_LEN: usize = 3309;
/// Egy `PutPrekeys` kérés testének legnagyobb mérete.
pub const MAX_PREKEY_BODY: u64 = 2 * 1024 * 1024;
/// Egy kérésben feltölthető prekey-ek legnagyobb száma.
pub const MAX_PREKEYS_PER_PUT: usize = 100;

/// Egy egyszer használatos, a tulajdonos identitása által aláírt publikus prekey.
/// A szerver ezt átlátszatlanul tárolja és osztja ki; az aláírást a FELADÓ
/// ellenőrzi a névjegy identitásával, ezért a szerver nem hamisíthat prekey-t.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct PrekeyPublic {
    pub id: String,
    pub x25519_b64: String,
    pub ml_kem_b64: String,
    pub created_unix: u64,
    pub sig_ed25519_b64: String,
    pub sig_ml_dsa_b64: String,
}

impl PrekeyPublic {
    /// Szerkezeti ellenőrzés (hossz, azonosító). A kriptográfiai ellenőrzés a
    /// feladó dolga (`verify_prekey`), a szerver csak a szerkezetet nézi.
    pub fn check_shape(&self) -> Result<()> {
        let len = |b64: &str| B64.decode(b64).ok().map(|v| v.len());
        if !is_hex_id(&self.id)
            || len(&self.x25519_b64) != Some(PREKEY_X25519_LEN)
            || len(&self.ml_kem_b64) != Some(PREKEY_ML_KEM_EK_LEN)
            || len(&self.sig_ed25519_b64) != Some(PREKEY_ED_SIG_LEN)
            || len(&self.sig_ml_dsa_b64) != Some(PREKEY_ML_DSA_SIG_LEN)
        {
            return Err(anyhow!("Malformed prekey"));
        }
        Ok(())
    }
}

// ───────────────────────── Postaláda-hivatkozás, szerver-kód ─────────────────────────

/// Egy postaláda elérése: ez kerül a meghívóba, és ez alapján küld a feladó.
/// A `upload_token_b64` titok (feltöltési jog), ezért a meghívót bizalmasan kell
/// átadni.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct MailboxRef {
    pub addr: String,
    pub pins: Vec<String>,
    pub mailbox_id: String,
    pub upload_token_b64: String,
    /// Tagsági postaláda (cégkönyvtárból): token helyett a saját belépésünkkel töltünk fel
    /// ugyanarra a szerverre. Ilyenkor a token üres.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub member: bool,
}

pub fn validate_addr(addr: &str) -> Result<(String, u16)> {
    if addr.is_empty() || addr.len() > 255 || !addr.is_ascii() {
        return Err(anyhow!("Invalid server address"));
    }
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("The server address must look like host:port"))?;
    let port: u16 = port.parse().map_err(|_| anyhow!("Invalid server port"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if port == 0
        || host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err(anyhow!("Invalid server address"));
    }
    Ok((host.to_string(), port))
}

pub fn validate_pins(pins: &[String]) -> Result<Vec<[u8; 32]>> {
    if pins.is_empty() || pins.len() > MAX_PINS {
        return Err(anyhow!("Invalid number of server key pins"));
    }
    pins.iter()
        .map(|p| {
            hex_decode(p)
                .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
                .ok_or_else(|| anyhow!("Invalid server key pin"))
        })
        .collect()
}

impl MailboxRef {
    pub fn validate(&self) -> Result<()> {
        validate_addr(&self.addr)?;
        validate_pins(&self.pins)?;
        if !is_hex_id(&self.mailbox_id) {
            return Err(anyhow!("Invalid mailbox id"));
        }
        if self.member {
            if self.upload_token_b64 != MEMBER_TOKEN {
                return Err(anyhow!("A member mailbox must not carry an upload token"));
            }
        } else {
            decode_token_b64url(&self.upload_token_b64)?;
        }
        Ok(())
    }
}

/// A szerver által kiadott, egyszer használatos csatlakozási kód tartalma.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct ServerCode {
    pub v: u32,
    pub addr: String,
    pub pins: Vec<String>,
    pub enroll_token_b64: String,
    pub expires_unix: u64,
    /// Vállalati szerver: a cégkulcs ujjlenyomata (2-es kód). A kliens ezt rögzíti, és csak
    /// az ezzel aláírt cégkönyvtárat fogadja el.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_fp: Option<String>,
}

impl ServerCode {
    pub fn encode(&self) -> Result<String> {
        Ok(format!(
            "{}{}",
            SERVER_CODE_PREFIX,
            B64URL.encode(serde_json::to_vec(self)?)
        ))
    }

    pub fn decode(code: &str) -> Result<Self> {
        let body = code
            .trim()
            .strip_prefix(SERVER_CODE_PREFIX)
            .ok_or_else(|| anyhow!("This is not a 2BSecret server code"))?;
        if body.len() > 4096 {
            return Err(anyhow!("The server code is too long"));
        }
        let bytes = B64URL
            .decode(body)
            .map_err(|_| anyhow!("The server code is damaged"))?;
        let c: ServerCode =
            serde_json::from_slice(&bytes).map_err(|_| anyhow!("The server code is damaged"))?;
        match (c.v, &c.org_fp) {
            (1, None) => {}
            (2, Some(fp)) => crate::org::validate_org_fp(fp)?,
            _ => return Err(anyhow!("Unsupported server code version")),
        }
        validate_addr(&c.addr)?;
        validate_pins(&c.pins)?;
        decode_token_b64url(&c.enroll_token_b64)?;
        Ok(c)
    }
}

// ───────────────────────── TLS ─────────────────────────

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A tanúsítvány SubjectPublicKeyInfo-jának SHA-256 hash-e (a „pin”). A pin a
/// KULCSRA vonatkozik, nem a tanúsítványra, így a tanúsítvány megújítható,
/// ha a kulcs ugyanaz marad.
pub fn spki_sha256(cert_der: &[u8]) -> Result<[u8; 32]> {
    let (rest, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|_| anyhow!("Invalid server certificate"))?;
    if !rest.is_empty() {
        return Err(anyhow!("Invalid server certificate"));
    }
    Ok(Sha256::digest(cert.tbs_certificate.subject_pki.raw).into())
}

/// Szerverkulcs-rögzítéses ellenőrző: a CA-kat és a hostnevet NEM nézi, csak azt,
/// hogy a bemutatott kulcs pinelt-e, és hogy a kézfogás aláírását ez a kulcs
/// készítette (birtoklás-bizonyítás).
#[derive(Debug)]
struct PinVerifier {
    pins: Vec<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let spki = spki_sha256(end_entity.as_ref())
            .map_err(|_| rustls::Error::General("unreadable server certificate".into()))?;
        if self.pins.iter().any(|p| *p == spki) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "the server key does not match the pinned key".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn client_tls_config(pins: &[[u8; 32]]) -> Result<Arc<rustls::ClientConfig>> {
    let p = provider();
    let mut cfg = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow!("TLS setup failed: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier {
            pins: pins.to_vec(),
            provider: p,
        }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(cfg))
}

/// A kapcsolódáshoz használt névmező: IP-cím vagy DNS-név (SNI). A hostnevet a
/// pin-ellenőrzés nem használja, de a TLS megköveteli.
pub fn server_name_for(host: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(host.to_string()).map_err(|_| anyhow!("Invalid server host name"))
}

/// Szerveroldali TLS-beállítás PEM tanúsítványból és kulcsból.
pub fn server_tls_config(cert_pem: &Path, key_pem: &Path) -> Result<Arc<rustls::ServerConfig>> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::PrivateKeyDer;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_pem)
        .map_err(|e| anyhow!("Cannot read the certificate {}: {e}", cert_pem.display()))?
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| anyhow!("Invalid certificate {}: {e}", cert_pem.display()))?;
    if certs.is_empty() {
        return Err(anyhow!("No certificate found in {}", cert_pem.display()));
    }
    let key = PrivateKeyDer::from_pem_file(key_pem)
        .map_err(|e| anyhow!("Cannot read the private key {}: {e}", key_pem.display()))?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow!("TLS setup failed: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| anyhow!("The certificate and the key do not match: {e}"))?;
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(cfg))
}

/// A tanúsítványfájl első (levél) tanúsítványának pinje.
pub fn pin_of_cert_file(cert_pem: &Path) -> Result<String> {
    use rustls::pki_types::pem::PemObject;
    let first = CertificateDer::pem_file_iter(cert_pem)
        .map_err(|e| anyhow!("Cannot read the certificate {}: {e}", cert_pem.display()))?
        .next()
        .ok_or_else(|| anyhow!("No certificate found in {}", cert_pem.display()))?
        .map_err(|e| anyhow!("Invalid certificate: {e}"))?;
    Ok(hex_encode(&spki_sha256(first.as_ref())?))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn framing_roundtrip_and_limits() {
        let mut buf = Vec::new();
        write_msg(&mut buf, &Request::List {}, b"body!").unwrap();
        let mut r = &buf[..];
        let req: Request = read_json(&mut r).unwrap();
        assert!(matches!(req, Request::List {}));
        let len = read_body_len(&mut r).unwrap();
        assert_eq!(read_body(&mut r, len, 10).unwrap(), b"body!");

        // túl nagy JSON-hossz
        let mut bad = Vec::new();
        bad.extend_from_slice(&((MAX_JSON as u32) + 1).to_be_bytes());
        bad.extend_from_slice(&vec![b' '; MAX_JSON + 1]);
        assert!(read_json::<_, Request>(&mut &bad[..]).is_err());
        // nulla hossz
        assert!(read_json::<_, Request>(&mut &[0u8, 0, 0, 0][..]).is_err());
        // túl nagy test
        assert!(read_body(&mut &[0u8; 8][..], 9, 8).is_err());
        // csonka test
        assert!(read_body(&mut &[0u8; 3][..], 8, 8).is_err());
    }

    #[test]
    fn ping_caps_are_additive() {
        // Régebbi szerver válasza: nincs `caps`, a kliens üres listának veszi.
        let old: Response = serde_json::from_str(r#"{"ok":true}"#).unwrap();
        assert!(old.caps.is_none());
        // Új szerver: a képességek oda-vissza; más válaszokban a mező nem jelenik meg.
        let new = Response { caps: Some(SERVER_CAPS.iter().map(|c| c.to_string()).collect()), ..Response::ok() };
        let json = serde_json::to_string(&new).unwrap();
        let back: Response = serde_json::from_str(&json).unwrap();
        assert!(back.caps.unwrap().iter().any(|c| c == CAP_ORG));
        assert!(!serde_json::to_string(&Response::ok()).unwrap().contains("caps"));
    }

    #[test]
    fn requests_reject_unknown_ops_and_fields() {
        assert!(serde_json::from_str::<Request>(r#"{"op":"list"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"op":"nope"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"op":"list","extra":1}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"op":"delete"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"op":"delete","fid":"x","extra":1}"#).is_err());
    }

    #[test]
    fn ids_addresses_and_codes_are_validated() {
        assert!(is_hex_id(&random_hex_id()));
        assert!(!is_hex_id("../../etc/passwd"));
        assert!(!is_hex_id(&"A".repeat(32)));
        assert!(!is_hex_id(&"a".repeat(31)));
        assert!(validate_addr("example.com:7443").is_ok());
        assert!(validate_addr("192.168.1.5:7443").is_ok());
        assert!(validate_addr("[::1]:7443").is_ok());
        for bad in ["", "nohost", "host:0", "host:99999", ":7443", "ho st:1", "host:1;rm", "é.com:1"] {
            assert!(validate_addr(bad).is_err(), "{bad}");
        }
        assert!(validate_pins(&[]).is_err());
        assert!(validate_pins(&["zz".into()]).is_err());
        assert!(validate_pins(&[hex_encode(&[1u8; 32])]).is_ok());
        assert!(validate_pins(&vec![hex_encode(&[1u8; 32]); MAX_PINS + 1]).is_err());

        let code = ServerCode {
            v: 1,
            addr: "localhost:7443".into(),
            pins: vec![hex_encode(&[7u8; 32])],
            enroll_token_b64: encode_b64url(&[9u8; 32]),
            expires_unix: 123,
            org_fp: None,
        };
        let enc = code.encode().unwrap();
        assert!(enc.starts_with("2bsrv1:"));
        let dec = ServerCode::decode(&format!("  {enc}\n")).unwrap();
        assert_eq!(dec.addr, code.addr);
        assert!(ServerCode::decode("2bsrv1:!!!").is_err());
        assert!(ServerCode::decode("hello").is_err());
        assert!(ServerCode::decode(&format!("2bsrv1:{}", "A".repeat(5000))).is_err());
    }

    #[test]
    fn token_hash_is_domain_separated_and_stable() {
        let t = [5u8; 32];
        assert_eq!(token_hash(&t), token_hash(&t));
        assert_ne!(token_hash(&t), <[u8; 32]>::from(Sha256::digest(t)));
        assert_eq!(decode_token_b64url(&encode_b64url(&t)).unwrap(), t);
        assert!(decode_token_b64url("short").is_err());
    }

    #[test]
    fn auth_message_binds_every_input() {
        let id = random_hex_id();
        let n = [1u8; 32];
        let e = [2u8; 32];
        let base = auth_message(&id, &n, &e);
        assert_ne!(base, auth_message(&random_hex_id(), &n, &e));
        assert_ne!(base, auth_message(&id, &[3u8; 32], &e));
        assert_ne!(base, auth_message(&id, &n, &[4u8; 32]));
    }

    // ── fuzz: az elemzők a hálózatról/fájlból érkező adatra soha nem pánikolhatnak ──

    /// Determinisztikus álvéletlen (a hibák reprodukálhatók).
    pub(crate) struct Xorshift(pub u64);
    impl Xorshift {
        pub(crate) fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        pub(crate) fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
        pub(crate) fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.next() as u8).collect()
        }
        /// A bemenet néhány véletlen módosítása: bájtcsere, törlés, beszúrás, csonkolás.
        pub(crate) fn mutate(&mut self, input: &[u8]) -> Vec<u8> {
            let mut v = input.to_vec();
            for _ in 0..1 + self.below(4) {
                if v.is_empty() {
                    v.push(self.next() as u8);
                    continue;
                }
                let i = self.below(v.len());
                match self.below(5) {
                    0 => v[i] = self.next() as u8,
                    1 => v[i] ^= 1 << self.below(8),
                    2 => {
                        v.remove(i);
                    }
                    3 => v.insert(i, self.next() as u8),
                    _ => v.truncate(i),
                }
            }
            v
        }
    }

    fn sample_prekey() -> PrekeyPublic {
        PrekeyPublic {
            id: random_hex_id(),
            x25519_b64: B64.encode([7u8; PREKEY_X25519_LEN]),
            ml_kem_b64: B64.encode(vec![9u8; PREKEY_ML_KEM_EK_LEN]),
            created_unix: 1_700_000_000,
            sig_ed25519_b64: B64.encode([1u8; PREKEY_ED_SIG_LEN]),
            sig_ml_dsa_b64: B64.encode(vec![2u8; PREKEY_ML_DSA_SIG_LEN]),
        }
    }

    #[test]
    fn fuzz_json_parsers_never_panic() {
        let mut rng = Xorshift(0x2B5EC0DE_u64);
        let mid = random_hex_id();
        let tok = encode_b64url(&[5u8; 32]);
        let samples: Vec<Vec<u8>> = vec![
            serde_json::to_vec(&Request::List {}).unwrap(),
            serde_json::to_vec(&Request::Delete { fid: mid.clone() }).unwrap(),
            serde_json::to_vec(&Request::FetchPrekey {
                mailbox_id: mid.clone(),
                token_b64: tok.clone(),
            })
            .unwrap(),
            serde_json::to_vec(&Request::UploadPart {
                mailbox_id: mid.clone(),
                token_b64: tok.clone(),
                fid: mid.clone(),
                index: 3,
            })
            .unwrap(),
            serde_json::to_vec(&Response::ok()).unwrap(),
            serde_json::to_vec(&sample_prekey()).unwrap(),
            serde_json::to_vec(&vec![sample_prekey(), sample_prekey()]).unwrap(),
            serde_json::to_vec(&MailboxRef {
                addr: "example.org:7443".into(),
                pins: vec!["ab".repeat(32)],
                mailbox_id: mid.clone(),
                upload_token_b64: tok.clone(),
                member: false,
            })
            .unwrap(),
            serde_json::to_vec(&ServerCode {
                v: 1,
                addr: "127.0.0.1:7443".into(),
                pins: vec!["cd".repeat(32)],
                enroll_token_b64: tok.clone(),
                expires_unix: 1,
                org_fp: None,
            })
            .unwrap(),
        ];
        for _ in 0..20_000 {
            let base = &samples[rng.below(samples.len())];
            let m = rng.mutate(base);
            let _ = serde_json::from_slice::<Request>(&m);
            let _ = serde_json::from_slice::<Response>(&m);
            if let Ok(p) = serde_json::from_slice::<PrekeyPublic>(&m) {
                let _ = p.check_shape();
            }
            let _ = serde_json::from_slice::<Vec<PrekeyPublic>>(&m);
            if let Ok(r) = serde_json::from_slice::<MailboxRef>(&m) {
                let _ = r.validate();
            }
            if let Ok(c) = serde_json::from_slice::<ServerCode>(&m) {
                let _ = validate_addr(&c.addr);
                let _ = validate_pins(&c.pins);
            }
        }
    }

    #[test]
    fn fuzz_framing_and_string_validators_never_panic() {
        let mut rng = Xorshift(0xC0FFEE_u64);
        for _ in 0..20_000 {
            // nyers keret: véletlen hossz-előtag, véletlen tartalom
            let n = rng.below(64);
            let mut data = rng.bytes(n);
            if rng.below(2) == 0 && data.len() >= 4 {
                let l = (rng.below(40) as u32).to_be_bytes();
                data[..4].copy_from_slice(&l);
            }
            let mut r = &data[..];
            let _ = read_json::<_, Request>(&mut r);
            let mut r = &data[..];
            let _ = read_json::<_, Response>(&mut r);
            let mut r = &data[..];
            if let Ok(len) = read_body_len(&mut r) {
                let _ = read_body(&mut r, len, 16);
            }
            // szöveges ellenőrzők: véletlen bájtokból (UTF-8-ra kényszerítve) és
            // az elfogadott alakot módosítva
            let txt = String::from_utf8_lossy(&data).to_string();
            let _ = validate_addr(&txt);
            let _ = validate_pins(&[txt.clone()]);
            let _ = decode_token_b64url(&txt);
            let _ = decode_hash_b64(&txt);
            let _ = hex_decode(&txt);
            let _ = is_hex_id(&txt);
            let _ = ServerCode::decode(&txt);
            let _ = ServerCode::decode(&format!("{SERVER_CODE_PREFIX}{txt}"));
            let good = "host.example:7443".to_string();
            let m = rng.mutate(good.as_bytes());
            let _ = validate_addr(&String::from_utf8_lossy(&m));
        }
        // a hex-dekódoló nem fogad el előjelet
        assert!(hex_decode("+f").is_none());
        assert!(hex_decode("-1").is_none());
        assert_eq!(hex_decode("0aFf"), Some(vec![0x0a, 0xff]));
    }
}

