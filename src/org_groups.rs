//! Vállalati mód, 3e-2: aláírt csoportlista (`OrgGroups v1`). Lásd `docs/PHASE3E-V8-PLAN.md`, 6.
//!
//! A `crate::org` gyermekmodulja (`#[path = "org_groups.rs"] pub mod groups;`), a házirend
//! (`org::policy`) mintájára:
//!
//! * **Külön aláírt dokumentum** (`groups.json` a szerveren), saját tartomány
//!   (`2BSecret-OrgGroups-v1`), saját, szigorúan növekvő változatszám (visszajátszás ellen).
//! * Az aláíró gyökér publikus kulcsa az aláírás mellett utazik; elfogadni csak akkor lehet, ha az
//!   ujjlenyomata a horgonyban szerepel. Hibás aláírás bárhol: hiba. Ismeretlen mező: hiba.
//! * A `v` az aláírás után olvasódik; ismeretlen `v`: [`UnsupportedGroupsVersion`], és a hívó az
//!   utolsó érvényes listát tartja meg.
//! * A tagok `staff_id`-k; a kliens a cégkönyvtárral oldja fel őket (eszközök, tanúsítványok). A lista
//!   azt mondja meg, kinek szól egy csoportos küldés; titkot nem tartalmaz.

use super::*;
use sha2::{Digest, Sha256};

const GROUPS_FORMAT: &str = "2bsecret-org-groups";
const GROUPS_VERSION: u32 = 1;
const GROUPS_DOMAIN: &[u8] = b"2BSecret-OrgGroups-v1\0";

/// Egy aláírt csoportlista legnagyobb mérete. A legnagyobb érvényes lista (128 csoport × 128 tag,
/// 64 karakteres nevek) kb. 600 KB.
pub const MAX_GROUPS_BYTES: u64 = 1024 * 1024;
/// Csoportok száma egy listában.
pub const MAX_GROUPS: usize = 128;
/// Tagok száma egy csoportban (4d: 128 tag; a korlát a fájl 256 bejegyzése, ezt a küldés ellenőrzi).
pub const MAX_GROUP_MEMBERS: usize = 128;
/// A csoportnév hossza (karakter), mint a dolgozónévé.
pub const MAX_GROUP_NAME_CHARS: usize = 64;
/// Közzétételkor figyelmeztetés e fölött: 256 bejegyzés mínusz a küldő legfeljebb 4 másik eszköze.
pub const GROUP_DEVICE_WARN: usize = 252;

/// Egy csoport.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OrgGroup {
    /// 32 hex karakter, a csoport létrehozásakor sorsolva (a név változhat, az azonosító nem).
    pub id: String,
    pub name: String,
    /// A tagok `staff_id`-jai, ismétlődés nélkül.
    pub members: Vec<String>,
}

/// A csoportlista aláírt tartalma.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GroupsBody {
    pub format: String,
    pub v: u32,
    pub org_id: String,
    /// Szigorúan növekvő változatszám.
    pub version: u64,
    pub issued_unix: u64,
    pub groups: Vec<OrgGroup>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct GroupsSig {
    root: OrgPublicKey,
    sig_ed25519_b64: String,
    sig_ml_dsa_b64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedGroups {
    body: String,
    sigs: Vec<GroupsSig>,
}

/// A formátum fejléce (szándékosan nem `deny_unknown_fields`, lásd `org::policy`).
#[derive(Deserialize)]
struct GroupsHeader {
    format: String,
    v: u32,
}

/// A szerver egy újabb csoportlista-formátumot (`v` > 1) küldött. Az utolsó érvényes lista marad.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedGroupsVersion(pub u32);

impl std::fmt::Display for UnsupportedGroupsVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "The company group list uses a newer format (v{}) than this app understands; update the app",
            self.0
        )
    }
}
impl std::error::Error for UnsupportedGroupsVersion {}

/// Egy ellenőrzött csoportlista.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedGroups {
    pub body: GroupsBody,
    /// Az aláírt bájtok SHA-256-ja (hex): azonos változat más tartalommal = hiba.
    pub digest: String,
}

impl VerifiedGroups {
    /// Régebbi-e, mint a megengedett kor (a házirend `max_directory_age_days`, vagy a könyvtáré).
    pub fn stale(&self, now: u64, max_age_secs: u64) -> bool {
        now.saturating_sub(self.body.issued_unix) > max_age_secs
    }
}

/// A csoportnév szabálya (mint a dolgozónévé): körülvágva 1–64 karakter, vezérlőkarakter nélkül.
pub fn clean_group_name(raw: &str) -> Result<String> {
    let name = raw.trim();
    let n = name.chars().count();
    if n == 0 || n > MAX_GROUP_NAME_CHARS {
        return Err(anyhow!("The group name must be 1-{MAX_GROUP_NAME_CHARS} characters"));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(anyhow!("The group name must not contain control characters"));
    }
    Ok(name.to_string())
}

/// A lista szabályai: legfeljebb 128 csoport, egyedi azonosító és (kis- és nagybetűre
/// érzéketlenül) egyedi név, csoportonként legfeljebb 128 tag, ismétlődés nélkül.
pub fn validate_groups(groups: &[OrgGroup]) -> Result<()> {
    if groups.len() > MAX_GROUPS {
        return Err(anyhow!("Too many groups: {} (limit {MAX_GROUPS})", groups.len()));
    }
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    for g in groups {
        if !is_hex_id(&g.id) {
            return Err(anyhow!("Invalid group id"));
        }
        if !ids.insert(g.id.as_str()) {
            return Err(anyhow!("Duplicate group id"));
        }
        if clean_group_name(&g.name).ok().as_deref() != Some(g.name.as_str()) {
            return Err(anyhow!("Invalid group name"));
        }
        if !names.insert(g.name.to_lowercase()) {
            return Err(anyhow!("Two groups are named \"{}\"", g.name));
        }
        if g.members.len() > MAX_GROUP_MEMBERS {
            return Err(anyhow!(
                "The group \"{}\" has {} members (limit {MAX_GROUP_MEMBERS})",
                g.name,
                g.members.len()
            ));
        }
        let mut seen = HashSet::new();
        for m in &g.members {
            if !is_hex_id(m) {
                return Err(anyhow!("Invalid member id in the group \"{}\"", g.name));
            }
            if !seen.insert(m.as_str()) {
                return Err(anyhow!("The group \"{}\" lists a member twice", g.name));
            }
        }
    }
    Ok(())
}

/// Új csoportlista-törzs.
pub fn new_groups_body(org_id: &str, version: u64, issued_unix: u64, groups: Vec<OrgGroup>) -> GroupsBody {
    GroupsBody {
        format: GROUPS_FORMAT.into(),
        v: GROUPS_VERSION,
        org_id: org_id.to_string(),
        version,
        issued_unix,
        groups,
    }
}

/// Csoportlista aláírása a gyökérrel, kör-ellenőrzéssel.
pub fn sign_groups(signer: &OrgSigner, body: &GroupsBody) -> Result<Vec<u8>> {
    validate_groups(&body.groups)?;
    let json = serde_json::to_string(body)?;
    let (ed, dsa) = signer.sign(&domain_msg(GROUPS_DOMAIN, &json))?;
    let out = serde_json::to_vec(&SignedGroups {
        body: json,
        sigs: vec![GroupsSig { root: signer.public.clone(), sig_ed25519_b64: ed, sig_ml_dsa_b64: dsa }],
    })?;
    if out.len() as u64 > MAX_GROUPS_BYTES {
        return Err(anyhow!("The company group list is too large"));
    }
    let anchor = TrustAnchor { org_id: Some(body.org_id.clone()), roots: vec![signer.fingerprint.clone()] };
    verify_groups(&out, &anchor, body.issued_unix).context("Self-check of the new group list failed")?;
    Ok(out)
}

fn peek_body(bytes: &[u8]) -> Option<GroupsBody> {
    if bytes.len() as u64 > MAX_GROUPS_BYTES {
        return None;
    }
    let signed: SignedGroups = serde_json::from_slice(bytes).ok()?;
    serde_json::from_str::<GroupsBody>(&signed.body).ok()
}

/// A változatszám ellenőrzés nélkül (a szerver így veti össze a `since`-szel; a kliens SOHA ne ezt használja).
pub fn peek_groups_version(bytes: &[u8]) -> Option<u64> {
    peek_body(bytes).map(|b| b.version)
}

/// Az aláírt bájtok lenyomata (hex).
pub fn groups_digest(bytes: &[u8]) -> String {
    crate::proto::hex_encode(&Sha256::digest(bytes))
}

/// Egy aláírt csoportlista teljes ellenőrzése a rögzített horgonnyal (mint a `verify_policy`):
/// szervezet rögzítve és egyező, minden aláírás hibátlan és legalább egy a horgonyé, formátum,
/// változat, a lista szabályai, kiadás nem a jövőben. A változat növekedését a hívó nézi.
pub fn verify_groups(bytes: &[u8], anchor: &TrustAnchor, now: u64) -> Result<VerifiedGroups> {
    if bytes.len() as u64 > MAX_GROUPS_BYTES {
        return Err(anyhow!("The company group list is too large"));
    }
    let org_id = anchor
        .org_id
        .as_deref()
        .ok_or_else(|| anyhow!("Sync the company directory before the group list"))?;
    let signed: SignedGroups =
        serde_json::from_slice(bytes).map_err(|_| anyhow!("The company group list is damaged"))?;
    if signed.sigs.is_empty() || signed.sigs.len() > MAX_ROOTS {
        return Err(anyhow!("The company group list has an invalid set of signatures"));
    }
    let msg = domain_msg(GROUPS_DOMAIN, &signed.body);
    let mut seen = Vec::new();
    let mut trusted_ok = false;
    for s in &signed.sigs {
        let fp = s.root.fingerprint()?;
        if seen.contains(&fp) {
            return Err(anyhow!("The company group list is signed twice by the same key"));
        }
        s.root
            .verify(&msg, &s.sig_ed25519_b64, &s.sig_ml_dsa_b64)
            .map_err(|_| anyhow!("The company group list signature is invalid"))?;
        if anchor.roots.contains(&fp) {
            trusted_ok = true;
        }
        seen.push(fp);
    }
    if !trusted_ok {
        return Err(anyhow!(
            "The company group list is not signed by your organisation's key. Do not trust it; ask \
             your administrator."
        ));
    }
    let header: GroupsHeader =
        serde_json::from_str(&signed.body).map_err(|_| anyhow!("The company group list is damaged"))?;
    if header.format != GROUPS_FORMAT {
        return Err(anyhow!("This is not a company group list"));
    }
    if header.v != GROUPS_VERSION {
        return Err(UnsupportedGroupsVersion(header.v).into());
    }
    let body: GroupsBody =
        serde_json::from_str(&signed.body).map_err(|_| anyhow!("The company group list is damaged"))?;
    if body.org_id != org_id {
        return Err(anyhow!("The company group list belongs to a different organisation"));
    }
    if body.version == 0 {
        return Err(anyhow!("The company group list has an invalid version"));
    }
    if body.issued_unix > now + CLOCK_SKEW_SECS {
        return Err(anyhow!("The company group list is dated in the future (check the clock)"));
    }
    validate_groups(&body.groups)?;
    Ok(VerifiedGroups { body, digest: groups_digest(bytes) })
}

// ───────────────────────── Szerkesztés (CLI, helyi és távoli panel) ─────────────────────────

/// Egy csoport megkeresése azonosító vagy (kis- és nagybetűre érzéketlenül) név szerint.
pub fn find_group<'a>(groups: &'a [OrgGroup], key: &str) -> Option<&'a OrgGroup> {
    let k = key.trim();
    groups
        .iter()
        .find(|g| g.id == k)
        .or_else(|| groups.iter().find(|g| g.name.to_lowercase() == k.to_lowercase()))
}

fn group_index(groups: &[OrgGroup], key: &str) -> Result<usize> {
    let g = find_group(groups, key).ok_or_else(|| anyhow!("No group \"{}\"", key.trim()))?;
    Ok(groups.iter().position(|x| x.id == g.id).unwrap_or(0))
}

/// Egy szerkesztési lépés. A tagok `staff_id`-k (a név feloldása a hívóé).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupEdit {
    Add { name: String },
    Rename { group: String, name: String },
    Remove { group: String },
    AddMembers { group: String, members: Vec<String> },
    RemoveMembers { group: String, members: Vec<String> },
}

/// Egy szerkesztési lépés alkalmazása; a lista szabályai után is érvényes marad, különben hiba és
/// a lista változatlan. Új csoportnál az azonosító a visszatérési érték.
pub fn apply_group_edit(groups: &mut Vec<OrgGroup>, edit: &GroupEdit) -> Result<Option<String>> {
    let mut next = groups.clone();
    let mut new_id = None;
    match edit {
        GroupEdit::Add { name } => {
            let id = crate::proto::random_hex_id();
            next.push(OrgGroup { id: id.clone(), name: clean_group_name(name)?, members: Vec::new() });
            new_id = Some(id);
        }
        GroupEdit::Rename { group, name } => {
            let i = group_index(&next, group)?;
            next[i].name = clean_group_name(name)?;
        }
        GroupEdit::Remove { group } => {
            let i = group_index(&next, group)?;
            next.remove(i);
        }
        GroupEdit::AddMembers { group, members } => {
            let i = group_index(&next, group)?;
            for m in members {
                if !next[i].members.contains(m) {
                    next[i].members.push(m.clone());
                }
            }
        }
        GroupEdit::RemoveMembers { group, members } => {
            let i = group_index(&next, group)?;
            next[i].members.retain(|m| !members.contains(m));
        }
    }
    validate_groups(&next)?;
    *groups = next;
    Ok(new_id)
}

/// Azok a tagok, akik már nincsenek a dolgozók között (törölték őket), kimaradnak. A könyvtár
/// újraaláírása így nem akad el egy régi csoporttagon.
pub fn prune_members(groups: &[OrgGroup], staff_ids: &HashSet<String>) -> Vec<OrgGroup> {
    groups
        .iter()
        .map(|g| OrgGroup {
            id: g.id.clone(),
            name: g.name.clone(),
            members: g.members.iter().filter(|m| staff_ids.contains(*m)).cloned().collect(),
        })
        .collect()
}

/// Mi változik `old` → `new` (az admin aláírás előtt ezt látja). A tagok nevét a `name_of` adja.
pub fn describe_changes(old: &[OrgGroup], new: &[OrgGroup], name_of: &dyn Fn(&str) -> String) -> Vec<String> {
    let mut out = Vec::new();
    for g in new {
        match old.iter().find(|o| o.id == g.id) {
            None if g.members.is_empty() => out.push(format!("new group \"{}\" (no members)", g.name)),
            None => out.push(format!(
                "new group \"{}\" ({} members): {}",
                g.name,
                g.members.len(),
                g.members.iter().map(|m| name_of(m)).collect::<Vec<_>>().join(", ")
            )),
            Some(o) => {
                if o.name != g.name {
                    out.push(format!("group \"{}\" renamed to \"{}\"", o.name, g.name));
                }
                let added: Vec<String> =
                    g.members.iter().filter(|m| !o.members.contains(m)).map(|m| name_of(m)).collect();
                let removed: Vec<String> =
                    o.members.iter().filter(|m| !g.members.contains(m)).map(|m| name_of(m)).collect();
                if !added.is_empty() {
                    out.push(format!("\"{}\": added {}", g.name, added.join(", ")));
                }
                if !removed.is_empty() {
                    out.push(format!("\"{}\": removed {}", g.name, removed.join(", ")));
                }
            }
        }
    }
    for o in old {
        if !new.iter().any(|g| g.id == o.id) {
            out.push(format!("group \"{}\" deleted", o.name));
        }
    }
    out
}

/// Fuzz-segéd: a hálózatról jövő csoportlista ellenőrzése egy ismeretlen gyökérrel. Igaz, ha
/// (helytelenül) elfogadta.
pub fn fuzz_verify_groups(data: &[u8]) -> bool {
    let anchor = TrustAnchor { org_id: Some("0".repeat(64)), roots: vec!["0".repeat(64)] };
    let _ = peek_groups_version(data);
    if let Ok(g) = serde_json::from_slice::<Vec<OrgGroup>>(data) {
        let _ = validate_groups(&g);
        let _ = describe_changes(&g, &[], &|s| s.to_string());
        let mut copy = g.clone();
        let _ = apply_group_edit(&mut copy, &GroupEdit::Remove { group: "x".into() });
    }
    verify_groups(data, &anchor, 1_800_000_000).is_ok()
}

#[cfg(test)]
#[path = "org_groups_tests.rs"]
mod tests;
