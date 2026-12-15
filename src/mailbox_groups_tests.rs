// 3e-2 tesztek, szerveroldal: az aláírt csoportlista helyi és távoli közzététele (tagok a
// `staff.json`-ból, szigorúan növekvő változat, felső vízjel, újraaláírás a könyvtárral, a törölt
// dolgozó kimarad), a `GroupsGet` és a kötegelt `FetchPrekeys`.
//
// A `mailbox::phase2_tests::admin3d` modul tartalma (`include!`), az ottani segédfüggvényekkel.
// Kulcstár nem kell.

use crate::org::groups::{self as gr, OrgGroup};

/// A szerver csoportlista-állapota (`groups.json`, `groups.version`), az elutasítások utáni összevetéshez.
fn groups_state(data: &Path) -> [Option<Vec<u8>>; 2] {
    ["groups.json", "groups.version"].map(|f| fs::read(data.join(f)).ok())
}

fn grp(name: &str, members: &[&String]) -> OrgGroup {
    OrgGroup { id: random_hex_id(), name: name.to_string(), members: members.iter().map(|m| (*m).clone()).collect() }
}

/// `GroupsGet` egy belépett kapcsolaton: (válasz, test).
fn groups_get(conn: &mut Conn, since: u64) -> (Response, Vec<u8>) {
    let (resp, len) = conn.call_raw(&Request::GroupsGet { since }, &[]).unwrap();
    let body = read_body(&mut conn.tls, len, gr::MAX_GROUPS_BYTES).unwrap();
    (resp, body)
}

#[test]
fn groups_local_publish_resign_prune_and_groups_get() {
    let env = Env::new(|s| s.max_connections_per_ip = 64);
    let data = env.data.clone();
    let org_fp = sorg::init_org(&data, ORG_PW).unwrap();
    let (anna, pa, mak_a) = approved_member(&env, &data, "Kiss Anna");
    let (bela, pb, mak_b) = approved_member(&env, &data, "Nagy Béla");
    let (cili, _pc, _) = approved_member(&env, &data, "Szabó Cili");
    sorg::publish_directory(&data, ORG_PW).unwrap();
    assert!(Conn::open(&env.addr(), &env.pins()).unwrap().server_caps().unwrap().iter().any(|c| c == CAP_GROUPS));
    assert_eq!(sorg::groups_info(&data).unwrap(), None);
    let mut ia = Inbox::open_with(pa.clone(), &mak_a).unwrap();
    assert_eq!(groups_get(&mut ia.conn, 0).0.error.as_deref(), Some(E_NOT_FOUND));

    // ── nem létező tag: semmi nem íródik ki ──
    let ghost = random_hex_id();
    let e = sorg::publish_groups_with(&data, sorg::OrgKeySource::Server, ORG_PW, vec![grp("Pénzügy", &[&anna, &ghost])])
        .unwrap_err();
    assert!(format!("{e:#}").contains("not employees"), "{e:#}");
    assert_eq!(groups_state(&data), [None, None]);
    // rossz admin jelszó
    assert!(sorg::publish_groups_with(&data, sorg::OrgKeySource::Server, b"wrong", vec![]).is_err());

    // ── kiadás ──
    let fin = grp("Pénzügy", &[&anna, &bela]);
    let jog = grp("Jog", &[&cili]);
    let info = sorg::publish_groups_with(&data, sorg::OrgKeySource::Server, ORG_PW, vec![fin.clone(), jog.clone()]).unwrap();
    let v1 = info.version;
    assert_eq!(info.groups, vec![fin.clone(), jog.clone()]);
    assert!(!info.stale);
    assert_eq!(sorg::groups_high_water(&data), v1);
    assert_eq!(fs::read_to_string(data.join("groups.version")).unwrap(), v1.to_string());
    let inputs = sorg::publish_inputs(&data).unwrap();
    assert_eq!(sorg::group_device_count(&inputs, &fin), 2);
    assert_eq!(inputs.staff.len(), 3);

    // ── GroupsGet: aktív dolgozónak, `since` szerint ──
    let (r, body) = groups_get(&mut ia.conn, 0);
    assert_eq!(r.groups_version, Some(v1));
    let anchor = crate::org::TrustAnchor { org_id: Some(org_fp.clone()), roots: vec![org_fp.clone()] };
    assert_eq!(gr::verify_groups(&body, &anchor, now_secs()).unwrap().body.groups, vec![fin.clone(), jog.clone()]);
    let (r, body) = groups_get(&mut ia.conn, v1);
    assert!(r.ok && body.is_empty() && r.groups_version == Some(v1), "no change: no body");
    let (po, mak_o) = env.mailbox(); // személyes postaláda
    assert_eq!(groups_get(&mut Inbox::open_with(po, &mak_o).unwrap().conn, 0).0.error.as_deref(), Some(E_UNAUTHORIZED));
    let mut anon = Conn::open(&env.addr(), &env.pins()).unwrap();
    assert!(anon.call(&Request::GroupsGet { since: 0 }).is_err());
    // letiltott dolgozó: már belépni sem tud, a már nyitott kapcsolatán a lista nem jön
    let mut ib = Inbox::open_with(pb.clone(), &mak_b).unwrap();
    staff::set_disabled(&data, &bela, true).unwrap();
    assert_eq!(groups_get(&mut ib.conn, 0).0.error.as_deref(), Some(E_UNAUTHORIZED));
    assert!(Inbox::open_with(pb.clone(), &mak_b).is_err());

    // ── a könyvtár újraaláírása a csoportlistát is újraaláírja; a törölt dolgozó kimarad, a letiltott marad ──
    staff::set_disabled(&data, &cili, true).unwrap();
    staff::remove_staff(&data, &cili).unwrap();
    sorg::publish_directory(&data, ORG_PW).unwrap();
    let info2 = sorg::groups_info(&data).unwrap().unwrap();
    assert!(info2.version > v1);
    assert_eq!(gr::find_group(&info2.groups, "jog").unwrap().members, Vec::<String>::new());
    assert_eq!(gr::find_group(&info2.groups, "pénzügy").unwrap().members, vec![anna.clone(), bela.clone()]);
    assert_eq!(sorg::groups_high_water(&data), info2.version);
    // a házirend kiadása (kiadott könyvtár mellett) is újraaláírja
    sorg::publish_policy(&data, ORG_PW, crate::org::policy::PolicySettings::initial()).unwrap();
    let v3 = sorg::groups_info(&data).unwrap().unwrap().version;
    assert!(v3 > info2.version);

    // ── visszagörgetés: egy régebbi (érvényesen aláírt, `v1` változatú) fájl visszaírva sem viszi
    // lejjebb a változatot ──
    let signer = signer_from(&data.join("org.key.json"), ORG_PW);
    let old = gr::sign_groups(&signer, &gr::new_groups_body(&org_fp, v1, now_secs(), vec![])).unwrap();
    fs::write(data.join("groups.json"), &old).unwrap();
    assert_eq!(sorg::groups_high_water(&data), v3);
    let info4 = sorg::publish_groups_with(&data, sorg::OrgKeySource::Server, ORG_PW, vec![fin.clone()]).unwrap();
    assert!(info4.version > v3);

    // ── sérült csoportlista: a könyvtár kiadását nem akasztja meg, és nem írja felül csendben ──
    fs::write(data.join("groups.json"), b"{broken").unwrap();
    assert!(sorg::groups_info(&data).is_err());
    sorg::publish_directory(&data, ORG_PW).unwrap();
    assert_eq!(fs::read(data.join("groups.json")).unwrap(), b"{broken");
    // új lista a sérült helyett, a felső vízjel fölött
    let info5 = sorg::publish_groups_with(&data, sorg::OrgKeySource::Server, ORG_PW, vec![fin]).unwrap();
    assert!(info5.version > info4.version);
}

#[test]
fn fetch_prekeys_batch_members_missing_quota_and_rules() {
    let env = Env::new(|s| {
        s.max_connections_per_ip = 64;
        s.token_prekeys_per_day = 2;
    });
    let data = env.data.clone();
    sorg::init_org(&data, ORG_PW).unwrap();
    let (_anna, pa, mak_a) = approved_member(&env, &data, "Kiss Anna");
    let (_bela, pb, mak_b) = approved_member(&env, &data, "Nagy Béla");
    let (_cili, pc, _) = approved_member(&env, &data, "Szabó Cili");
    let (dora, pd, mak_d) = approved_member(&env, &data, "Tóth Dóra");
    let (po, mak_o) = env.mailbox();
    let bela_keys: Vec<PrekeyPublic> = (0..3).map(|_| fake_prekey()).collect();
    Inbox::open_with(pb.clone(), &mak_b).unwrap().put_prekeys(&bela_keys).unwrap();
    Inbox::open_with(pd.clone(), &mak_d).unwrap().put_prekeys(&[fake_prekey()]).unwrap();
    staff::set_disabled(&data, &dora, true).unwrap();

    let ids = vec![pb.mailbox_id.clone(), pc.mailbox_id.clone(), pd.mailbox_id.clone(), po.mailbox_id.clone()];
    let mut ia = Inbox::open_with(pa.clone(), &mak_a).unwrap();
    let out = fetch_prekeys_on(&mut ia.conn, &ids).unwrap();
    assert_eq!(out.prekeys.len(), 1);
    assert_eq!(out.prekeys[0].mailbox_id, pb.mailbox_id);
    assert!(bela_keys.iter().any(|k| k.id == out.prekeys[0].prekey.id));
    let missing: Vec<(String, String)> = out.missing.iter().map(|m| (m.mailbox_id.clone(), m.reason.clone())).collect();
    assert_eq!(
        missing,
        vec![
            (pc.mailbox_id.clone(), "none".to_string()),
            (pd.mailbox_id.clone(), "unknown".to_string()),
            (po.mailbox_id.clone(), "unknown".to_string()),
        ]
    );
    // ugyanaz a kapcsolat: második előkulcs, utána a tagsági napi kvóta (2)
    let again = fetch_prekeys_on(&mut ia.conn, &ids[..1]).unwrap();
    assert_eq!(again.prekeys.len(), 1);
    assert_ne!(again.prekeys[0].prekey.id, out.prekeys[0].prekey.id);
    let third = fetch_prekeys_on(&mut ia.conn, &ids[..1]).unwrap();
    assert_eq!((third.prekeys.len(), third.missing[0].reason.as_str()), (0, "quota"));
    assert_eq!(Inbox::open_with(pb.clone(), &mak_b).unwrap().prekey_count().unwrap(), 1);

    // ── érvénytelen kérések: üres, ismétlődő, 257, rossz azonosító ──
    let bad = |conn: &mut Conn, ids: Vec<String>| conn.call(&Request::FetchPrekeys { mailbox_ids: ids }).unwrap_err();
    for ids in [
        vec![],
        vec![pb.mailbox_id.clone(), pb.mailbox_id.clone()],
        (0..MAX_FETCH_PREKEYS + 1).map(|_| random_hex_id()).collect(),
        vec!["NOT-HEX".to_string()],
    ] {
        assert!(format!("{:#}", bad(&mut ia.conn, ids)).contains(E_BAD_REQUEST));
    }
    // 256 ismeretlen postaláda: elfogadott kérés, mind hiányzó
    let many: Vec<String> = (0..MAX_FETCH_PREKEYS).map(|_| random_hex_id()).collect();
    assert_eq!(fetch_prekeys_on(&mut ia.conn, &many).unwrap().missing.len(), MAX_FETCH_PREKEYS);
    assert!(fetch_prekeys_on(&mut ia.conn, &[]).is_err(), "the client refuses an empty request too");

    // ── nem tag: belépés nélkül, személyes postaládával, letiltott dolgozóként ──
    let mut anon = Conn::open(&env.addr(), &env.pins()).unwrap();
    assert!(format!("{:#}", fetch_prekeys_on(&mut anon, &ids[..1]).unwrap_err()).contains(E_UNAUTHORIZED));
    let mut io = Inbox::open_with(po.clone(), &mak_o).unwrap();
    assert!(format!("{:#}", fetch_prekeys_on(&mut io.conn, &ids[..1]).unwrap_err()).contains(E_UNAUTHORIZED));
    staff::set_disabled(&data, &dora, false).unwrap();
    let mut idd = Inbox::open_with(pd.clone(), &mak_d).unwrap();
    // a letiltott Dóra előkulcsát a szerver nem adta ki
    assert_eq!(idd.prekey_count().unwrap(), 1);
    staff::set_disabled(&data, &dora, true).unwrap();
    assert!(format!("{:#}", fetch_prekeys_on(&mut idd.conn, &ids[..1]).unwrap_err()).contains(E_UNAUTHORIZED));
}

#[test]
fn remote_groups_publish_needs_new_code_and_matches_server_state() {
    let env = Env::new(|s| s.max_connections_per_ip = 64);
    let data = env.data.clone();
    let keys = tempfile::tempdir().unwrap();
    sorg::init_org(&data, ORG_PW).unwrap();
    let (anna, pa, mak_a) = approved_member(&env, &data, "Kiss Anna");
    let (bela, pb, mak_b) = approved_member(&env, &data, "Nagy Béla");
    let (cili, _pc, _) = approved_member(&env, &data, "Szabó Cili");
    staff::set_role(&data, &anna, true).unwrap();
    sorg::publish_directory(&data, ORG_PW).unwrap();
    let exported = keys.path().join("org.key.json");
    sorg::export_key(&data, ORG_PW, &exported).unwrap();
    sorg::remove_key_from_server(&data, &exported, ORG_PW).unwrap();
    sadmin::set_remote(&data, true).unwrap();
    let signer = signer_from(&exported, ORG_PW);
    let mut ia = Inbox::open_with(pa.clone(), &mak_a).unwrap();
    let (sa, _) = totp_on(&mut ia);
    let a_code = || new_code(&data, &anna, &sa);
    let publish = |code: String| Request::AdminPublishGroups { request_id: rid(), totp_code: code };

    let inputs = inputs_of(&mut ia.conn);
    assert_eq!((inputs.groups_b64.as_deref(), inputs.groups_high_water, inputs.staff.len()), (None, 0, 3));
    let fin = grp("Pénzügy", &[&bela, &cili]);
    let p = sorg::build_groups_publication(&signer, &inputs, now_secs(), vec![fin.clone()]).unwrap();
    assert!(p.directory.is_none() && p.policy.is_none());
    // ismeretlen tag: a panel már aláírás előtt elutasítja
    let ghost = random_hex_id();
    assert!(sorg::build_groups_publication(&signer, &inputs, now_secs(), vec![grp("X", &[&ghost])]).is_err());

    let before = groups_state(&data);
    let reject = |ia: &mut Inbox, req: Request, docs: &[u8], want: &str| {
        assert_eq!(admin_body(&mut ia.conn, req, docs).unwrap_err(), want);
        assert_eq!(groups_state(&data), before, "nothing written");
    };
    // ── Ú szint: kód nélkül nem megy; tag (nem admin) sem ──
    reject(&mut ia, publish(String::new()), &docs_of(&p), E_TOTP_REQUIRED);
    let mut ib = Inbox::open_with(pb.clone(), &mak_b).unwrap();
    let (sb, _) = totp_on(&mut ib);
    let b_code = new_code(&data, &bela, &sb);
    assert_eq!(admin_body(&mut ib.conn, publish(b_code), &docs_of(&p)).unwrap_err(), E_UNAUTHORIZED);
    assert_eq!(groups_state(&data), before);
    // ── hamis és hibás dokumentumok ──
    let evil = crate::org::unlock_org_key(&crate::org::create_org_key(ORG_PW).unwrap(), ORG_PW).unwrap();
    let forged = sorg::build_groups_publication(&evil, &inputs, now_secs(), vec![fin.clone()]).unwrap();
    reject(&mut ia, publish(a_code()), &docs_of(&forged), E_ADMIN_DOC);
    // ismeretlen tag (kézzel aláírva): a szerver nem fogadja el
    let org_id = signer.fingerprint.clone();
    let sneaky = gr::sign_groups(&signer, &gr::new_groups_body(&org_id, now_secs(), now_secs(), vec![grp("X", &[&ghost])])).unwrap();
    let docs = |g: Vec<u8>| serde_json::to_vec(&AdminSignedDocs { directory_b64: None, policy_b64: None, groups_b64: Some(encode_b64url(&g)) }).unwrap();
    reject(&mut ia, publish(a_code()), &docs(sneaky), E_ADMIN_STALE);
    // régi (több mint egy órája aláírt) dokumentum
    let old = gr::sign_groups(&signer, &gr::new_groups_body(&org_id, now_secs(), now_secs() - 2 * 3600, vec![fin.clone()])).unwrap();
    reject(&mut ia, publish(a_code()), &docs(old), E_ADMIN_DOC);
    // könyvtár a csoportlista mellett: hibás kérés
    let full = sorg::build_publication(&signer, &inputs, now_secs(), sorg::DirectoryMode::Always, None, true).unwrap();
    let mixed = serde_json::to_vec(&AdminSignedDocs { groups_b64: p.signed_docs().groups_b64, ..full.signed_docs() }).unwrap();
    reject(&mut ia, publish(a_code()), &mixed, E_BAD_REQUEST);
    reject(&mut ia, publish(a_code()), br#"{"directory_b64":null,"policy_b64":null}"#, E_BAD_REQUEST);

    // ── a jó közzététel ──
    let out: AdminPublishedBody = parse(admin_body(&mut ia.conn, publish(a_code()), &docs_of(&p)).unwrap());
    assert_eq!(out.groups_version, p.groups_version);
    assert_eq!((out.directory_version, out.policy_version), (None, None));
    assert_eq!(sorg::groups_info(&data).unwrap().unwrap().groups, vec![fin.clone()]);
    assert_eq!(sorg::groups_high_water(&data), p.groups_version.unwrap());
    // ugyanaz még egyszer (már nem nagyobb változat)
    let before = groups_state(&data);
    let reject = |ia: &mut Inbox, req: Request, docs: &[u8], want: &str| {
        assert_eq!(admin_body(&mut ia.conn, req, docs).unwrap_err(), want);
        assert_eq!(groups_state(&data), before, "nothing written");
    };
    reject(&mut ia, publish(a_code()), &docs_of(&p), E_ADMIN_DOC);

    // ── a könyvtár távoli újraaláírása a csoportlistát is viszi, változatlanul ──
    let inputs = inputs_of(&mut ia.conn);
    let normal = sorg::build_publication(&signer, &inputs, now_secs() + 2, sorg::DirectoryMode::Always, None, true).unwrap();
    assert!(normal.groups.is_some(), "the panel re-signs the group list with the directory");
    let dir_req = |code: String| Request::AdminPublishDirectory { request_id: rid(), totp_code: code };
    let no_groups = serde_json::to_vec(&AdminSignedDocs { groups_b64: None, ..normal.signed_docs() }).unwrap();
    reject(&mut ia, dir_req(a_code()), &no_groups, E_ADMIN_DOC);
    // a könyvtárral csempészett MÁS csoportlista: elutasítva (az csak AdminPublishGroups-szal, külön kóddal mehet)
    let other = sorg::build_groups_publication(&signer, &inputs, now_secs() + 2, vec![grp("Más", &[&anna])]).unwrap();
    let smuggled = serde_json::to_vec(&AdminSignedDocs { groups_b64: other.signed_docs().groups_b64, ..normal.signed_docs() }).unwrap();
    assert_eq!(admin_body(&mut ia.conn, dir_req(a_code()), &smuggled).unwrap_err(), E_ADMIN_DOC);
    admin_body(&mut ia.conn, dir_req(a_code()), &docs_of(&normal)).unwrap();
    let after = sorg::groups_info(&data).unwrap().unwrap();
    assert_eq!((after.version, after.groups.clone()), (normal.groups_version.unwrap(), vec![fin.clone()]));

    // ── a törölt dolgozó a következő újraaláíráskor kimarad (a szerver ezt fogadja el, mást nem) ──
    staff::set_disabled(&data, &cili, true).unwrap();
    staff::remove_staff(&data, &cili).unwrap();
    let inputs = inputs_of(&mut ia.conn);
    let pruned = sorg::build_publication(&signer, &inputs, now_secs() + 4, sorg::DirectoryMode::Always, None, true).unwrap();
    admin_body(&mut ia.conn, dir_req(a_code()), &docs_of(&pruned)).unwrap();
    assert_eq!(sorg::groups_info(&data).unwrap().unwrap().groups[0].members, vec![bela.clone()]);
    // a számláló a csoport-közzétételt is mutatja
    let c = sadmin::admin_counters(&data);
    assert!(c.ops.get("publish_groups").map(|o| o.ok >= 1 && o.denied >= 5).unwrap_or(false), "{:?}", c.ops.get("publish_groups"));

    // ── a távoli panel: betöltés (ellenőrzött lista, eszközszám), szerkesztés, aláírás helyben, új kód ── (a panel csak `gui` funkcióval épül)
    #[cfg(feature = "gui")]
    {
        use crate::mailbox::remote_admin::RemoteAdmin;
        use crate::remote_admin_ui::tests::frame;
        use crate::remote_admin_ui::{Phase, RemoteAdminApp};
        use crate::staff_ui::GroupsDraft;
        use zeroize::Zeroizing;
        let org_fp = signer.fingerprint.clone();
        let mut app = RemoteAdminApp::build(RemoteAdmin::with_key(pa.clone(), mak_a.clone(), org_fp), true);
        app.session_code = Zeroizing::new(a_code());
        app.submit_session_code();
        frame(&mut app);
        assert_eq!(app.phase, Phase::Ready, "{:?}", app.status);
        assert!(app.groups_view.is_none(), "groups load on request only");
        app.load_groups();
        let current = app.groups_view.clone().unwrap().unwrap();
        assert_eq!(current, sorg::groups_info(&data).unwrap().unwrap().groups);
        frame(&mut app);
        let mut d = GroupsDraft::new(current.clone());
        d.groups.push(grp("Jog", &[&anna, &bela]));
        app.groups_draft = Some(d);
        frame(&mut app);
        // kulcs nélkül nincs aláírás
        app.plan_groups();
        assert!(app.planned.is_none());
        app.signer = Some((std::sync::Arc::new(signer_from(&exported, ORG_PW)), std::time::Instant::now()));
        app.plan_groups();
        let planned = app.planned.as_ref().expect("signed on this machine");
        assert!(planned.groups && planned.policy.is_none());
        assert!(planned.changes.iter().any(|c| c.contains("new group \"Jog\" (2 members): Kiss Anna, Nagy Béla")), "{:?}", planned.changes);
        frame(&mut app);
        // a régi kód nem jó (Ú: új kód kell), semmi nem íródik
        let before = groups_state(&data);
        app.planned_code = Zeroizing::new("000000".into());
        app.publish_planned();
        assert_eq!(groups_state(&data), before);
        assert!(app.status.as_ref().map(|s| !s.0).unwrap_or(false), "{:?}", app.status);
        // a hibás kód a munkamenetet is lezárja (mint a 3d-3 többi Ú műveleténél): új munkamenet-kód kell
        assert_eq!(app.phase, Phase::NeedCode);
        app.session_code = Zeroizing::new(a_code());
        app.submit_session_code();
        assert_eq!(app.phase, Phase::Ready, "{:?}", app.status);
        app.plan_groups();
        app.planned_code = Zeroizing::new(a_code());
        app.publish_planned();
        assert!(app.status.as_ref().map(|s| s.0 && s.1.contains("group list version")).unwrap_or(false), "{:?}", app.status);
        assert!(app.groups_draft.is_none() && app.groups_view.is_none());
        let now_groups = sorg::groups_info(&data).unwrap().unwrap().groups;
        assert_eq!(now_groups.len(), 2);
        assert!(now_groups.iter().any(|g| g.name == "Jog" && g.members.len() == 2));
        app.load_groups();
        assert_eq!(app.groups_view.clone().unwrap().unwrap(), now_groups);
        frame(&mut app);
    }
}
