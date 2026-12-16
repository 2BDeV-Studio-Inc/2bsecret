//! 3e-2: a csoportlista formátumának tesztjei (terv 7.3, „Csoportok”).

use super::*;

const PW: &[u8] = b"org admin password for tests 7";

fn signer() -> OrgSigner {
    unlock_org_key(&create_org_key(PW).unwrap(), PW).unwrap()
}

fn anchor(s: &OrgSigner) -> TrustAnchor {
    TrustAnchor { org_id: Some(s.fingerprint.clone()), roots: vec![s.fingerprint.clone()] }
}

fn hex(i: usize) -> String {
    format!("{i:032x}")
}

fn group(i: usize, name: &str, members: usize) -> OrgGroup {
    OrgGroup { id: hex(1_000_000 + i), name: name.to_string(), members: (0..members).map(hex).collect() }
}

fn signed(s: &OrgSigner, version: u64, now: u64, groups: Vec<OrgGroup>) -> Vec<u8> {
    sign_groups(s, &new_groups_body(&s.fingerprint, version, now, groups)).unwrap()
}

/// Tetszőleges (akár érvénytelen) törzs aláírása a gyökérrel: egy rosszindulatú, de a cégkulcsot
/// birtokló fél, vagy egy újabb formátum.
fn sign_raw(s: &OrgSigner, body: &str) -> Vec<u8> {
    let (ed, dsa) = s.sign(&domain_msg(GROUPS_DOMAIN, body)).unwrap();
    serde_json::to_vec(&SignedGroups {
        body: body.to_string(),
        sigs: vec![GroupsSig { root: s.public.clone(), sig_ed25519_b64: ed, sig_ml_dsa_b64: dsa }],
    })
    .unwrap()
}

fn edit(bytes: &[u8], f: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let mut v: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    f(&mut v);
    serde_json::to_vec(&v).unwrap()
}

fn body_json(s: &OrgSigner, version: u64, now: u64, groups: Vec<OrgGroup>) -> serde_json::Value {
    serde_json::to_value(new_groups_body(&s.fingerprint, version, now, groups)).unwrap()
}

#[test]
fn groups_roundtrip_signature_root_and_org() {
    let s = signer();
    let now = 1_800_000_000;
    let gs = vec![group(1, "Pénzügy", 3), group(2, "Jog", 0)];
    let bytes = signed(&s, 5, now, gs.clone());
    let v = verify_groups(&bytes, &anchor(&s), now).unwrap();
    assert_eq!((v.body.version, &v.body.groups), (5, &gs));
    assert_eq!(v.digest, groups_digest(&bytes));
    assert_eq!(peek_groups_version(&bytes), Some(5));
    assert!(!v.stale(now + 7 * 86400, 7 * 86400));
    assert!(v.stale(now + 7 * 86400 + 1, 7 * 86400));

    // módosított törzs (tag hozzáadva): az aláírás nem stimmel
    let tampered = edit(&bytes, |j| {
        let b = j["body"].as_str().unwrap().replace("\"members\":[]", &format!("\"members\":[\"{}\"]", hex(9)));
        j["body"] = b.into();
    });
    assert!(verify_groups(&tampered, &anchor(&s), now).is_err());
    // idegen gyökér (a szerver saját kulccsal írta alá, a mi szervezetünk nevében)
    let evil = signer();
    let foreign = sign_groups(&evil, &new_groups_body(&s.fingerprint, 6, now, gs.clone())).unwrap();
    let e = verify_groups(&foreign, &anchor(&s), now).unwrap_err();
    assert!(format!("{e:#}").contains("not signed by your organisation"), "{e:#}");
    // idegen org_id (a saját gyökerünk írta alá, de más szervezetnek)
    let other_org = sign_groups(&s, &new_groups_body(&"1".repeat(64), 6, now, gs.clone())).unwrap_or_else(|_| {
        // a kör-ellenőrzés a saját org_id-jével fut, ezért kézzel
        sign_raw(&s, &serde_json::to_string(&new_groups_body(&"1".repeat(64), 6, now, gs.clone())).unwrap())
    });
    let e = verify_groups(&other_org, &anchor(&s), now).unwrap_err();
    assert!(format!("{e:#}").contains("different organisation"), "{e:#}");
    // szervezet még nincs rögzítve
    assert!(verify_groups(&bytes, &TrustAnchor { org_id: None, roots: vec![s.fingerprint.clone()] }, now).is_err());
    // aláírás nélkül, ugyanazzal a kulccsal kétszer, félig érvényes aláírás
    assert!(verify_groups(&edit(&bytes, |j| j["sigs"] = serde_json::json!([])), &anchor(&s), now).is_err());
    let twice = edit(&bytes, |j| {
        let one = j["sigs"][0].clone();
        j["sigs"] = serde_json::json!([one.clone(), one]);
    });
    assert!(format!("{:#}", verify_groups(&twice, &anchor(&s), now).unwrap_err()).contains("twice"));
    let other_sig = signed(&s, 9, now, gs.clone());
    let half = edit(&bytes, |j| {
        let o: serde_json::Value = serde_json::from_slice(&other_sig).unwrap();
        j["sigs"][0]["sig_ml_dsa_b64"] = o["sigs"][0]["sig_ml_dsa_b64"].clone();
    });
    assert!(verify_groups(&half, &anchor(&s), now).is_err());
    // egy horgonyzott jó aláírás mellett egy idegen gyökér HIBÁS aláírása: elutasítva
    let extra = edit(&bytes, |j| {
        let mut bad = j["sigs"][0].clone();
        bad["root"] = serde_json::to_value(&evil.public).unwrap();
        j["sigs"].as_array_mut().unwrap().push(bad);
    });
    assert!(verify_groups(&extra, &anchor(&s), now).is_err());
    // jövőbeli dátum, nulla változat
    let future = signed(&s, 7, now + 2 * 86400, gs.clone());
    assert!(format!("{:#}", verify_groups(&future, &anchor(&s), now).unwrap_err()).contains("future"));
    let mut j = body_json(&s, 0, now, gs.clone());
    let zero = sign_raw(&s, &j.to_string());
    assert!(verify_groups(&zero, &anchor(&s), now).is_err());
    // nem csoportlista (más formátum, például egy házirend aláírása ugyanazzal a kulccsal)
    j["version"] = 3.into();
    j["format"] = "2bsecret-org-policy".into();
    assert!(format!("{:#}", verify_groups(&sign_raw(&s, &j.to_string()), &anchor(&s), now).unwrap_err())
        .contains("not a company group list"));
    // egy házirend-aláírás (más tartomány) nem érvényes csoportlista-aláírás
    let pol = crate::org::policy::sign_policy(
        &s,
        &crate::org::policy::new_policy_body(&s.fingerprint, 3, now, crate::org::policy::PolicySettings::initial()),
    )
    .unwrap();
    assert!(verify_groups(&pol, &anchor(&s), now).is_err());
    // sérült JSON
    assert!(verify_groups(b"{", &anchor(&s), now).is_err());
}

#[test]
fn groups_unknown_field_and_newer_format() {
    let s = signer();
    let now = 1_800_000_000;
    // ismeretlen mező a törzsben és egy csoportban: elutasítva (az aláírás érvényes)
    let mut j = body_json(&s, 2, now, vec![group(1, "A", 1)]);
    j["extra"] = true.into();
    assert!(format!("{:#}", verify_groups(&sign_raw(&s, &j.to_string()), &anchor(&s), now).unwrap_err())
        .contains("damaged"));
    let mut j = body_json(&s, 2, now, vec![group(1, "A", 1)]);
    j["groups"][0]["admins"] = serde_json::json!([]);
    assert!(verify_groups(&sign_raw(&s, &j.to_string()), &anchor(&s), now).is_err());
    // ismeretlen mező a burokban
    let ok = signed(&s, 2, now, vec![group(1, "A", 1)]);
    assert!(verify_groups(&edit(&ok, |j| j["x"] = 1.into()), &anchor(&s), now).is_err());
    // újabb formátum: külön hibatípus, hogy a kliens az utolsó érvényeset tartsa meg
    let mut j = body_json(&s, 2, now, vec![group(1, "A", 1)]);
    j["v"] = 2.into();
    j["something_new"] = "x".into();
    let e = verify_groups(&sign_raw(&s, &j.to_string()), &anchor(&s), now).unwrap_err();
    assert_eq!(e.downcast_ref::<UnsupportedGroupsVersion>(), Some(&UnsupportedGroupsVersion(2)));
    assert!(e.to_string().contains("update the app"));
}

#[test]
fn groups_limits_duplicates_and_size() {
    let s = signer();
    let now = 1_800_000_000;
    let a = anchor(&s);
    // 128 csoport elfogadva, 129 nem (aláíráskor sem, és egy kézzel aláírt 129-es sem)
    let many: Vec<OrgGroup> = (0..MAX_GROUPS).map(|i| group(i, &format!("G{i}"), 1)).collect();
    assert!(verify_groups(&signed(&s, 2, now, many.clone()), &a, now).is_ok());
    let mut over = many.clone();
    over.push(group(999, "G999", 1));
    assert!(sign_groups(&s, &new_groups_body(&s.fingerprint, 2, now, over.clone())).is_err());
    let e = verify_groups(&sign_raw(&s, &body_json(&s, 2, now, over).to_string()), &a, now).unwrap_err();
    assert!(e.to_string().contains("129"), "{e}");
    // 128 tag elfogadva, 129 nem
    assert!(verify_groups(&signed(&s, 2, now, vec![group(1, "Big", MAX_GROUP_MEMBERS)]), &a, now).is_ok());
    let e = verify_groups(&sign_raw(&s, &body_json(&s, 2, now, vec![group(1, "Big", 129)]).to_string()), &a, now)
        .unwrap_err();
    assert!(e.to_string().contains("129 members"), "{e}");
    // ismétlődő tag
    let mut dup = group(1, "Dup", 2);
    dup.members.push(hex(0));
    let e = verify_groups(&sign_raw(&s, &body_json(&s, 2, now, vec![dup]).to_string()), &a, now).unwrap_err();
    assert!(e.to_string().contains("twice"), "{e}");
    // ismétlődő név (kis- és nagybetű nem számít), ismétlődő azonosító
    let names = vec![group(1, "Pénzügy", 1), group(2, "PÉNZÜGY", 1)];
    let e = verify_groups(&sign_raw(&s, &body_json(&s, 2, now, names).to_string()), &a, now).unwrap_err();
    assert!(e.to_string().contains("Two groups"), "{e}");
    let ids = vec![group(1, "A", 1), group(1, "B", 1)];
    assert!(verify_groups(&sign_raw(&s, &body_json(&s, 2, now, ids).to_string()), &a, now).is_err());
    // érvénytelen név (üres, 65 karakter, vezérlőkarakter, körülvágatlan) és azonosító
    for bad in ["", &"x".repeat(65), "a\nb", " A"] {
        let g = vec![OrgGroup { id: hex(1), name: bad.to_string(), members: vec![] }];
        assert!(verify_groups(&sign_raw(&s, &body_json(&s, 2, now, g).to_string()), &a, now).is_err(), "{bad:?}");
    }
    for bad_id in ["ABC", &"A".repeat(32), &"0".repeat(31)] {
        let g = vec![OrgGroup { id: bad_id.to_string(), name: "A".into(), members: vec![] }];
        assert!(verify_groups(&sign_raw(&s, &body_json(&s, 2, now, g).to_string()), &a, now).is_err());
        let g = vec![OrgGroup { id: hex(1), name: "A".into(), members: vec![bad_id.to_string()] }];
        assert!(verify_groups(&sign_raw(&s, &body_json(&s, 2, now, g).to_string()), &a, now).is_err());
    }
    // 64 karakteres név jó
    let long = vec![group(1, &"é".repeat(64), 0)];
    assert!(verify_groups(&signed(&s, 2, now, long), &a, now).is_ok());
    // 1 MiB fölött: elutasítva, mielőtt bármit értelmezne (a JSON végére tett szóköz is számít)
    let mut big = signed(&s, 2, now, vec![group(1, "A", 1)]);
    big.resize(MAX_GROUPS_BYTES as usize + 1, b' ');
    assert!(verify_groups(&big, &a, now).unwrap_err().to_string().contains("too large"));
    assert_eq!(peek_groups_version(&big), None);
    // a legnagyobb érvényes lista belefér a korlátba
    let max: Vec<OrgGroup> = (0..MAX_GROUPS)
        .map(|i| OrgGroup {
            id: hex(1_000_000 + i),
            name: format!("{i:03}{}", "ő".repeat(61)),
            members: (0..MAX_GROUP_MEMBERS).map(|m| hex(m * 1000 + i)).collect(),
        })
        .collect();
    let bytes = signed(&s, 2, now, max);
    assert!((bytes.len() as u64) < MAX_GROUPS_BYTES, "{}", bytes.len());
    assert!(verify_groups(&bytes, &a, now).is_ok());
}

#[test]
fn group_edits_keep_the_list_valid() {
    let mut gs: Vec<OrgGroup> = Vec::new();
    let id = apply_group_edit(&mut gs, &GroupEdit::Add { name: "  Pénzügy ".into() }).unwrap().unwrap();
    assert_eq!((gs[0].id.as_str(), gs[0].name.as_str()), (id.as_str(), "Pénzügy"));
    // azonos név más írásmóddal: hiba, a lista változatlan
    assert!(apply_group_edit(&mut gs, &GroupEdit::Add { name: "pénzügy".into() }).is_err());
    assert_eq!(gs.len(), 1);
    apply_group_edit(&mut gs, &GroupEdit::AddMembers { group: "PÉNZÜGY".into(), members: vec![hex(1), hex(2), hex(1)] })
        .unwrap();
    assert_eq!(gs[0].members, vec![hex(1), hex(2)]);
    apply_group_edit(&mut gs, &GroupEdit::RemoveMembers { group: id.clone(), members: vec![hex(1)] }).unwrap();
    assert_eq!(gs[0].members, vec![hex(2)]);
    apply_group_edit(&mut gs, &GroupEdit::Rename { group: id.clone(), name: "Finance".into() }).unwrap();
    assert_eq!(find_group(&gs, "finance").map(|g| g.id.clone()), Some(id.clone()));
    assert!(apply_group_edit(&mut gs, &GroupEdit::Rename { group: "nincs".into(), name: "X".into() }).is_err());
    // 129. tag: hiba, változatlan
    let many: Vec<String> = (10..10 + MAX_GROUP_MEMBERS).map(hex).collect();
    assert!(apply_group_edit(&mut gs, &GroupEdit::AddMembers { group: id.clone(), members: many }).is_err());
    assert_eq!(gs[0].members, vec![hex(2)]);
    // érvénytelen tagazonosító
    assert!(apply_group_edit(&mut gs, &GroupEdit::AddMembers { group: id.clone(), members: vec!["x".into()] }).is_err());
    // a változások leírása
    let old = gs.clone();
    apply_group_edit(&mut gs, &GroupEdit::AddMembers { group: id.clone(), members: vec![hex(3)] }).unwrap();
    apply_group_edit(&mut gs, &GroupEdit::Add { name: "Jog".into() }).unwrap();
    let name_of = |m: &str| if m == hex(3) { "Cili".to_string() } else { m.to_string() };
    let ch = describe_changes(&old, &gs, &name_of);
    assert_eq!(ch, vec!["\"Finance\": added Cili".to_string(), "new group \"Jog\" (no members)".to_string()]);
    let jog = gs.iter().find(|g| g.name == "Jog").unwrap().id.clone();
    let before = gs.clone();
    apply_group_edit(&mut gs, &GroupEdit::Remove { group: jog }).unwrap();
    apply_group_edit(&mut gs, &GroupEdit::Add { name: "Jog".into() }).unwrap();
    let jog = gs.iter().find(|g| g.name == "Jog").unwrap().id.clone();
    apply_group_edit(&mut gs, &GroupEdit::AddMembers { group: jog, members: vec![hex(3), hex(2)] }).unwrap();
    let ch = describe_changes(&before, &gs, &name_of);
    assert!(ch.contains(&format!("new group \"Jog\" (2 members): Cili, {}", hex(2))), "{ch:?}");
    assert!(ch.contains(&"group \"Jog\" deleted".to_string()), "the old Jog is a different group: {ch:?}");
    apply_group_edit(&mut gs, &GroupEdit::Remove { group: "finance".into() }).unwrap();
    assert!(describe_changes(&old, &gs, &name_of).contains(&"group \"Finance\" deleted".to_string()));
    // a törölt dolgozó kimarad az újraaláírásnál
    let g = vec![group(1, "A", 3)];
    let keep: HashSet<String> = [hex(0), hex(2)].into_iter().collect();
    assert_eq!(prune_members(&g, &keep)[0].members, vec![hex(0), hex(2)]);
    // a fuzz-segéd semmit nem fogad el
    assert!(!fuzz_verify_groups(&signed(&signer(), 2, 1_800_000_000, vec![group(1, "A", 1)])));
}
