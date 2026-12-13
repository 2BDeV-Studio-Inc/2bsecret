// 3d-2 tesztek: módosító távoli műveletek. TOTP-szintek (S: 5 percen belüli kód, Ú: új kód a
// kérésben), idempotencia, önmaga és a feltételek védelme, sebességkorlát, a cégkulccsal az admin
// gépén aláírt könyvtár és házirend fogadása (hamis, régi, a szerver állapotával ütköző elutasítva).
//
// Ugyanabba a modulba kerül, mint a `mailbox_admin_tests.rs` (`include!`), annak segédfüggvényeivel.

/// `Admin*` kérés testtel; a válasz teste a nagyobb (`AdminPublishInputs`) korláttal.
fn admin_body(conn: &mut Conn, req: Request, body: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let (resp, len) = conn.call_raw(&req, body).map_err(|e| format!("{e:#}"))?;
    if !resp.ok {
        assert_eq!(len, 0, "an error carries no body");
        return Err(resp.error.unwrap_or_default());
    }
    read_body(&mut conn.tls, len, MAX_ADMIN_INPUTS_BODY).map_err(|e| format!("{e:#}"))
}

fn parse<T: serde::de::DeserializeOwned>(b: Vec<u8>) -> T {
    serde_json::from_slice(&b).unwrap()
}

fn rid() -> String {
    random_hex_id()
}

/// A dolgozó TOTP-rekordjában az utolsó elfogadott lépés nullázása, hogy a teszt egy 30 másodperces
/// lépésen belül több „új” kódot is beírhasson (élesben minden Ú művelethez új lépés kell).
fn rewind_totp(data: &Path, staff_id: &str) {
    let p = data.join("totp").join(format!("{staff_id}.json"));
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    v["last_step"] = 0.into();
    fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
}

/// Egy friss, még fel nem használt kód (a lépés visszatekerésével).
fn new_code(data: &Path, staff_id: &str, secret: &[u8]) -> String {
    rewind_totp(data, staff_id);
    code_at(secret, crate::totp::step_of(now_secs()))
}

/// Dolgozó eszközzel, beküldött és (a szerveren lévő kulccsal) jóváhagyott identitással.
fn approved_member(env: &Env, data: &Path, name: &str) -> (String, ServerProfile, EdSigningKey) {
    let (_, code) = staff::add_staff(data, name, 3600).unwrap();
    let id = staff::find_staff(data, name).unwrap().id;
    let (p, mak) = env.enroll_code(&code);
    let (b, s) = fake_identity();
    submit(&p, &mak, &claim_for(&p.mailbox_id, &b, &s)).unwrap();
    sorg::approve_device(data, ORG_PW, &p.mailbox_id, &b.fingerprint().unwrap()).unwrap();
    (id, p, mak)
}

fn signer_from(path: &Path, pw: &[u8]) -> crate::org::OrgSigner {
    let f: crate::org::OrgKeyFile = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    crate::org::unlock_org_key(&f, pw).unwrap()
}

fn inputs_of(conn: &mut Conn) -> AdminPublishInputs {
    parse(admin_body(conn, Request::AdminPublishInputs {}, &[]).unwrap())
}

fn docs_of(p: &sorg::Publication) -> Vec<u8> {
    serde_json::to_vec(&p.signed_docs()).unwrap()
}

/// A szerver aláírt állapota: `directory.json`, `policy.json`, `policy.version` bájtjai.
type SignedState = [Option<Vec<u8>>; 3];

/// A szerver aláírt állapota (a fájlok bájtjai), hogy egy elutasítás után összevethető legyen.
fn signed_state(data: &Path) -> SignedState {
    ["directory.json", "policy.json", "policy.version"].map(|f| fs::read(data.join(f)).ok())
}

#[test]
fn admin_mutations_levels_idempotency_protection_rate_and_signed_docs() {
    let env = Env::new(|s| {
        s.max_connections_per_ip = 64;
        s.retention_secs = 30 * 24 * 3600;
    });
    let data = env.data.clone();
    let keys = tempfile::tempdir().unwrap();
    let org_fp = sorg::init_org(&data, ORG_PW).unwrap();
    let (anna, pa, mak_a) = approved_member(&env, &data, "Kiss Anna");
    let (bela, pb, mak_b) = approved_member(&env, &data, "Nagy Béla");
    let (cili, pc, mak_c) = approved_member(&env, &data, "Szabó Cili");
    let (dani, pd, mak_d) = approved_member(&env, &data, "Tóth Dani");
    for id in [&anna, &cili, &dani] {
        staff::set_role(&data, id, true).unwrap();
    }
    sorg::publish_directory(&data, ORG_PW).unwrap();
    let exported = keys.path().join("org.key.json");
    sorg::export_key(&data, ORG_PW, &exported).unwrap();
    sorg::remove_key_from_server(&data, &exported, ORG_PW).unwrap();
    sadmin::set_remote(&data, true).unwrap();
    // kötelező TOTP: így a 2FA-visszaállítás a dolgozó nyitott kapcsolatát is lezárja
    twofa::set_required(&data, true).unwrap();
    let signer = signer_from(&exported, ORG_PW);
    assert_eq!(signer.fingerprint, org_fp);

    let mut ia = Inbox::open_with(pa.clone(), &mak_a).unwrap();
    let (sa, ta) = totp_on(&mut ia);
    let mut ib = Inbox::open_with(pb.clone(), &mak_b).unwrap();
    let (_, tb) = totp_on(&mut ib);
    let mut ic = Inbox::open_with(pc.clone(), &mak_c).unwrap();
    let (sc, _) = totp_on(&mut ic);
    let mut id = Inbox::open_with(pd.clone(), &mak_d).unwrap();
    let (sd, _) = totp_on(&mut id);
    let a_code = || new_code(&data, &anna, &sa);

    // ── member (Béla, TOTP-vel) semmit nem módosíthat; a fájlok nem változnak ──
    let before = (fs::read(data.join("staff.json")).unwrap(), signed_state(&data));
    let mutations = |code: String| {
        vec![
            (Request::AdminPublishInputs {}, false),
            (Request::AdminStaffAdd { request_id: rid(), name: "Valaki".into(), hours: 24 }, false),
            (Request::AdminStaffCode { request_id: rid(), staff_id: cili.clone(), hours: 24 }, false),
            (Request::AdminApprove { request_id: rid(), mailbox_id: pc.mailbox_id.clone(), fingerprint: org_fp.clone() }, false),
            (Request::AdminStaffSetDisabled { request_id: rid(), staff_id: anna.clone(), disabled: true, totp_code: code.clone() }, false),
            (Request::AdminStaffRemove { request_id: rid(), staff_id: anna.clone(), totp_code: code.clone() }, false),
            (Request::AdminStaffSetRole { request_id: rid(), staff_id: bela.clone(), role: "admin".into(), totp_code: code.clone() }, false),
            (Request::Admin2faReset { request_id: rid(), staff_id: anna.clone(), totp_code: code.clone() }, false),
            (Request::AdminPublishDirectory { request_id: rid(), totp_code: code.clone() }, true),
            (Request::AdminPublishPolicy { request_id: rid(), delete_expired: true, totp_code: code }, true),
        ]
    };
    for (r, with_body) in mutations("123456".into()) {
        let name = format!("{r:?}");
        let body: &[u8] = if with_body { b"{}" } else { b"" };
        assert_eq!(admin_body(&mut ib.conn, r, body).unwrap_err(), E_UNAUTHORIZED, "{name}");
        srv_state_clear(&env);
    }
    assert_eq!((fs::read(data.join("staff.json")).unwrap(), signed_state(&data)), before);
    // belépés nélkül a testet sem olvassa: protokollhiba, a kapcsolat zár
    let mut anon = Conn::open(&env.addr(), &env.pins()).unwrap();
    let r = anon.call_raw(&Request::AdminPublishDirectory { request_id: rid(), totp_code: String::new() }, b"{}");
    assert!(r.is_err() || !r.unwrap().0.ok);
    srv_state_clear(&env);

    // ── S szint: friss kód (az imént beállított TOTP) → új dolgozó; idempotencia ──
    let add = Request::AdminStaffAdd { request_id: rid(), name: "Kovács Erik".into(), hours: 24 };
    let c1: AdminCodeBody = parse(admin_body(&mut ia.conn, add.clone(), &[]).unwrap());
    assert!(c1.name == "Kovács Erik" && c1.code.starts_with("2bsrv1:") && c1.expires_unix > now_secs());
    let erik = c1.staff_id.clone();
    // ugyanaz a kérés újra (pl. megszakadt kapcsolat után, másik kapcsolaton is): ugyanaz a válasz, egy Erik
    assert_eq!(parse::<AdminCodeBody>(admin_body(&mut ia.conn, add.clone(), &[]).unwrap()), c1);
    let mut ia2 = with_ticket(&pa, &mak_a, &ta);
    assert_eq!(parse::<AdminCodeBody>(admin_body(&mut ia2.conn, add.clone(), &[]).unwrap()), c1);
    assert_eq!(staff::list_staff(&data).unwrap().iter().filter(|s| s.name == "Kovács Erik").count(), 1);
    let Request::AdminStaffAdd { request_id: add_id, .. } = &add else { unreachable!() };
    let reused = Request::AdminStaffAdd { request_id: add_id.clone(), name: "Más Név".into(), hours: 24 };
    assert_eq!(admin_body(&mut ia.conn, reused, &[]).unwrap_err(), E_ADMIN_REUSED);
    // Béla nem éri el Anna tárolt válaszát ugyanazzal az azonosítóval
    assert_eq!(admin_body(&mut ib.conn, add.clone(), &[]).unwrap_err(), E_UNAUTHORIZED);
    srv_state_clear(&env);
    for (bad, want) in [
        (Request::AdminStaffAdd { request_id: rid(), name: "kovács ERIK".into(), hours: 24 }, E_ADMIN_EXISTS),
        (Request::AdminStaffAdd { request_id: rid(), name: "  ".into(), hours: 24 }, E_BAD_REQUEST),
        (Request::AdminStaffAdd { request_id: rid(), name: "Új Ember".into(), hours: 0 }, E_BAD_REQUEST),
        (Request::AdminStaffAdd { request_id: rid(), name: "Új Ember".into(), hours: 721 }, E_BAD_REQUEST),
        (Request::AdminStaffAdd { request_id: "not-hex".into(), name: "Új Ember".into(), hours: 24 }, E_BAD_REQUEST),
        (Request::AdminStaffCode { request_id: rid(), staff_id: "f".repeat(32), hours: 24 }, E_NOT_FOUND),
        (Request::AdminApprove { request_id: rid(), mailbox_id: pc.mailbox_id.clone(), fingerprint: "zz".into() }, E_BAD_REQUEST),
    ] {
        let name = format!("{bad:?}");
        assert_eq!(admin_body(&mut ia.conn, bad, &[]).unwrap_err(), want, "{name}");
    }
    // új kód: a régi, fel nem használt érvénytelen lesz
    let c2: AdminCodeBody =
        parse(admin_body(&mut ia.conn, Request::AdminStaffCode { request_id: rid(), staff_id: erik.clone(), hours: 24 }, &[]).unwrap());
    assert_ne!(c2.code, c1.code);
    let old = ServerCode::decode(&c1.code).unwrap();
    let probe = EdSigningKey::from_bytes(&[7u8; 32]);
    let r = Conn::open(&env.addr(), &env.pins())
        .unwrap()
        .call(&Request::Enroll { token_b64: old.enroll_token_b64, mak_pub_b64: B64.encode(probe.verifying_key().to_bytes()) });
    assert!(r.is_err(), "the replaced code must not enrol");
    srv_state_clear(&env);
    let (pe, mak_e) = env.enroll_code(&c2.code);

    // ── S szint lejárata: a jegy 5 percnél régebbi kódja nem elég; olvasni lehet; új kód frissít ──
    env.srv.as_ref().unwrap().state().age_ticket_freshness(3600);
    let mut ia3 = with_ticket(&pa, &mak_a, &ta);
    let code_req = || Request::AdminStaffCode { request_id: rid(), staff_id: erik.clone(), hours: 24 };
    assert_eq!(admin_body(&mut ia3.conn, code_req(), &[]).unwrap_err(), E_TOTP_REQUIRED);
    admin_body(&mut ia3.conn, Request::AdminStaffList {}, &[]).unwrap();
    let enable_erik = Request::AdminStaffSetDisabled { request_id: rid(), staff_id: erik.clone(), disabled: false, totp_code: a_code() };
    admin_body(&mut ia3.conn, enable_erik, &[]).unwrap();
    admin_body(&mut ia3.conn, code_req(), &[]).unwrap();

    // ── Ú szint: kód nélkül, rossz kóddal, elhasznált kóddal nem; jó kóddal igen; idempotens ismétlés ──
    let dis_bela = |code: String| Request::AdminStaffSetDisabled { request_id: rid(), staff_id: bela.clone(), disabled: true, totp_code: code };
    assert_eq!(admin_body(&mut ia.conn, dis_bela(String::new()), &[]).unwrap_err(), E_TOTP_REQUIRED);
    let wrong = code_at(&sa, crate::totp::step_of(now_secs()) + 40);
    assert_eq!(admin_body(&mut ia.conn, dis_bela(wrong), &[]).unwrap_err(), E_UNAUTHORIZED);
    srv_state_clear(&env);
    assert!(!staff::find_staff(&data, &bela).unwrap().disabled);
    let code = a_code();
    admin_body(&mut ia.conn, dis_bela(code.clone()), &[]).unwrap();
    let mut anna_destructive = 1;
    assert!(staff::find_staff(&data, &bela).unwrap().disabled);
    let enable_bela = Request::AdminStaffSetDisabled { request_id: rid(), staff_id: bela.clone(), disabled: false, totp_code: code };
    assert_eq!(admin_body(&mut ia.conn, enable_bela.clone(), &[]).unwrap_err(), E_TOTP_USED);
    let Request::AdminStaffSetDisabled { request_id: en_id, .. } = &enable_bela else { unreachable!() };
    let enable_bela = Request::AdminStaffSetDisabled { request_id: en_id.clone(), staff_id: bela.clone(), disabled: false, totp_code: a_code() };
    admin_body(&mut ia.conn, enable_bela.clone(), &[]).unwrap();
    // ugyanaz a kérés az (immár elhasznált) kóddal: a kész válasz, a kód nem kell újra
    admin_body(&mut ia.conn, enable_bela, &[]).unwrap();
    assert!(!staff::find_staff(&data, &bela).unwrap().disabled);

    // ── önmagán nem; törlés csak letiltás után; hibás szerep; letiltott célnak nincs kód ──
    let on_self: [&dyn Fn(String) -> Request; 4] = [
        &|c| Request::AdminStaffSetDisabled { request_id: rid(), staff_id: anna.clone(), disabled: true, totp_code: c },
        &|c| Request::AdminStaffRemove { request_id: rid(), staff_id: anna.clone(), totp_code: c },
        &|c| Request::AdminStaffSetRole { request_id: rid(), staff_id: anna.clone(), role: "member".into(), totp_code: c },
        &|c| Request::Admin2faReset { request_id: rid(), staff_id: anna.clone(), totp_code: c },
    ];
    for make in on_self {
        let r = make(a_code()); // a kód közvetlenül a küldés előtt (egy lépésben egy kód)
        let name = format!("{r:?}");
        assert_eq!(admin_body(&mut ia.conn, r, &[]).unwrap_err(), E_ADMIN_SELF, "{name}");
    }
    let r = Request::AdminStaffRemove { request_id: rid(), staff_id: bela.clone(), totp_code: a_code() };
    assert_eq!(admin_body(&mut ia.conn, r, &[]).unwrap_err(), E_ADMIN_NOT_DISABLED);
    let r = Request::AdminStaffSetRole { request_id: rid(), staff_id: bela.clone(), role: "boss".into(), totp_code: a_code() };
    assert_eq!(admin_body(&mut ia.conn, r, &[]).unwrap_err(), E_BAD_REQUEST);
    assert!(staff::find_staff(&data, &anna).unwrap().admin && !staff::find_staff(&data, &anna).unwrap().disabled);

    // ── szerepkör: a lefokozás azonnal hat (Cili admin kérése elutasítva), a visszaléptetés is ──
    admin_body(&mut ic.conn, Request::AdminStaffList {}, &[]).unwrap();
    let r = Request::AdminStaffSetRole { request_id: rid(), staff_id: cili.clone(), role: "member".into(), totp_code: a_code() };
    admin_body(&mut ia.conn, r, &[]).unwrap();
    assert_eq!(admin_body(&mut ic.conn, Request::AdminStaffList {}, &[]).unwrap_err(), E_UNAUTHORIZED);
    srv_state_clear(&env);
    let r = Request::AdminStaffSetRole { request_id: rid(), staff_id: cili.clone(), role: "admin".into(), totp_code: a_code() };
    admin_body(&mut ia.conn, r, &[]).unwrap();
    admin_body(&mut ic.conn, Request::AdminStaffList {}, &[]).unwrap(); // a tanúsítványa még admin

    // ── 2FA-visszaállítás: Béla nyitott kapcsolata és jegye is megszűnik (kötelező TOTP mellett) ──
    ib.conn.call(&Request::List {}).unwrap();
    let r = Request::Admin2faReset { request_id: rid(), staff_id: bela.clone(), totp_code: a_code() };
    admin_body(&mut ia.conn, r, &[]).unwrap();
    assert_eq!(code_of(ib.conn.call(&Request::List {}).unwrap_err()), E_TOTP_REQUIRED);
    let _ = with_ticket_or_none(&pb, &mak_b, &tb);
    srv_state_clear(&env);

    // ── jóváhagyás távolról (S): elavult ujjlenyomattal nem, a látottal igen ──
    let (be, se) = fake_identity();
    // (Eriknek nincs TOTP-je: a beküldéshez a kötelezést helyben, egy pillanatra kikapcsoljuk.)
    twofa::set_required(&data, false).unwrap();
    submit(&pe, &mak_e, &claim_for(&pe.mailbox_id, &be, &se)).unwrap();
    twofa::set_required(&data, true).unwrap();
    let efp = be.fingerprint().unwrap();
    let (other, _) = fake_identity();
    let r = Request::AdminApprove { request_id: rid(), mailbox_id: pe.mailbox_id.clone(), fingerprint: other.fingerprint().unwrap() };
    assert_eq!(admin_body(&mut ia.conn, r, &[]).unwrap_err(), E_ADMIN_STALE);
    let r = Request::AdminApprove { request_id: rid(), mailbox_id: pe.mailbox_id.clone(), fingerprint: efp.clone() };
    admin_body(&mut ia.conn, r, &[]).unwrap();
    let pending = sorg::directory_info(&data).unwrap().unwrap().pending;
    assert!(pending.iter().any(|c| c.name == "Kovács Erik" && c.kind == "add"), "{pending:?}");

    // ── közzététel: az admin gépén aláírt könyvtár (a kulcs nincs a szerveren) ──
    let before = signed_state(&data);
    let pub1 = sorg::build_publication(&signer, &inputs_of(&mut ia.conn), now_secs(), sorg::DirectoryMode::Always, None, true).unwrap();
    assert!(pub1.changes.iter().any(|c| c.name == "Kovács Erik"));
    let docs1 = docs_of(&pub1);
    let r1 = Request::AdminPublishDirectory { request_id: rid(), totp_code: a_code() };
    let out: AdminPublishedBody = parse(admin_body(&mut ia.conn, r1.clone(), &docs1).unwrap());
    assert_eq!(out.directory_version, pub1.directory_version);
    assert_ne!(signed_state(&data), before);
    let snap = crate::org::verify_snapshot(&fs::read(data.join("directory.json")).unwrap(), &anchor_for(&org_fp), now_secs()).unwrap();
    assert!(snap.certs.iter().any(|c| c.staff_id == erik && c.fingerprint == efp));
    assert!(sorg::directory_info(&data).unwrap().unwrap().pending.is_empty());
    // idempotens ismétlés: a kész válasz; új azonosítóval ugyanaz a dokumentum: nem újabb → elutasítva
    assert_eq!(parse::<AdminPublishedBody>(admin_body(&mut ia.conn, r1, &docs1).unwrap()), out);
    let after = signed_state(&data);
    let r = Request::AdminPublishDirectory { request_id: rid(), totp_code: a_code() };
    assert_eq!(admin_body(&mut ia.conn, r, &docs1).unwrap_err(), E_ADMIN_DOC);

    // Elutasított dokumentumok: a szerver fájljai nem változnak.
    let reject = |ia: &mut Inbox, req: Request, docs: &[u8], want: &str| {
        assert_eq!(admin_body(&mut ia.conn, req, docs).unwrap_err(), want);
        assert_eq!(signed_state(&data), after);
    };
    // idegen cégkulccsal aláírt
    let evil = crate::org::unlock_org_key(&crate::org::create_org_key(ORG_PW).unwrap(), ORG_PW).unwrap();
    let forged = sorg::build_publication(&evil, &inputs_of(&mut ia.conn), now_secs(), sorg::DirectoryMode::Always, None, false).unwrap();
    reject(&mut ia, Request::AdminPublishDirectory { request_id: rid(), totp_code: a_code() }, &docs_of(&forged), E_ADMIN_DOC);
    // az idegen kulccsal a panel szigorú módja már a kiadott könyvtárat sem fogadja el
    assert!(sorg::build_publication(&evil, &inputs_of(&mut ia.conn), now_secs(), sorg::DirectoryMode::Always, None, true).is_err());
    // a szerver állapotával ütközik: Béla `admin` tanúsítványt kapna, de a staff.json szerint member
    let mut tweaked = inputs_of(&mut ia.conn);
    tweaked.devices.iter_mut().filter(|d| d.staff_id == bela).for_each(|d| d.role = "admin".into());
    let p = sorg::build_publication(&signer, &tweaked, now_secs(), sorg::DirectoryMode::Always, None, true).unwrap();
    reject(&mut ia, Request::AdminPublishDirectory { request_id: rid(), totp_code: a_code() }, &docs_of(&p), E_ADMIN_STALE);
    // tiszta lap (a visszavonások és a megtartott tanúsítványok elhagyása)
    let mut clean = inputs_of(&mut ia.conn);
    clean.directory_b64 = None;
    let p = sorg::build_publication(&signer, &clean, now_secs() + 1, sorg::DirectoryMode::Always, None, true).unwrap();
    reject(&mut ia, Request::AdminPublishDirectory { request_id: rid(), totp_code: a_code() }, &docs_of(&p), E_ADMIN_DOC);
    // hiányzó / hibás test
    reject(&mut ia, Request::AdminPublishDirectory { request_id: rid(), totp_code: a_code() }, b"{}", E_BAD_REQUEST);
    reject(&mut ia, Request::AdminPublishDirectory { request_id: rid(), totp_code: a_code() }, br#"{"x":1}"#, E_BAD_REQUEST);

    // ── házirend távolról: üzenet törlődne → megerősítés kell; utána a könyvtár csak változatlan
    // beállítással írható újra alá ──
    let fid = random_hex_id();
    let fdir = data.join("mailboxes").join(&pc.mailbox_id).join("files").join(&fid);
    fs::create_dir_all(&fdir).unwrap();
    let old = now_secs() - 10 * 24 * 3600;
    fs::write(
        fdir.join("meta.json"),
        serde_json::to_vec(&serde_json::json!({
            "total_len": 10, "parts": 1, "uploader_hash_hex": "00", "created_unix": old, "committed": true, "committed_unix": old
        }))
        .unwrap(),
    )
    .unwrap();
    let mut s = crate::org::policy::PolicySettings::initial();
    s.retention_days = 7;
    s.autolock_minutes = 11;
    let pp = sorg::build_publication(&signer, &inputs_of(&mut ia.conn), now_secs(), sorg::DirectoryMode::IfPublished, Some(s.clone()), true)
        .unwrap();
    assert!(pp.policy.is_some() && pp.directory.is_some());
    let pr = |delete_expired| Request::AdminPublishPolicy { request_id: rid(), delete_expired, totp_code: a_code() };
    reject(&mut ia, pr(false), &docs_of(&pp), E_ADMIN_CONFIRM);
    // könyvtár nélkül (pedig van kiadott): hibás kérés
    let only_policy = serde_json::to_vec(&AdminSignedDocs { directory_b64: None, ..pp.signed_docs() }).unwrap();
    reject(&mut ia, pr(true), &only_policy, E_BAD_REQUEST);
    let out: AdminPublishedBody = parse(admin_body(&mut ia.conn, pr(true), &docs_of(&pp)).unwrap());
    assert_eq!(out.policy_version, pp.policy_version);
    assert_eq!(sorg::policy_info(&data).unwrap().unwrap().settings.autolock_minutes, 11);
    assert!(sorg::policy_high_water(&data) >= pp.policy_version.unwrap());
    let after = signed_state(&data);
    let reject = |ia: &mut Inbox, req: Request, docs: &[u8], want: &str| {
        assert_eq!(admin_body(&mut ia.conn, req, docs).unwrap_err(), want);
        assert_eq!(signed_state(&data), after);
    };
    // ugyanaz a házirend még egyszer (régi változat): elutasítva
    reject(&mut ia, pr(true), &docs_of(&pp), E_ADMIN_DOC);
    // könyvtár-közzététel MÁS beállítású házirenddel: elutasítva (az csak AdminPublishPolicy-vel mehet)
    let mut s2 = s.clone();
    s2.retention_days = 1;
    let sneaky = sorg::build_publication(&signer, &inputs_of(&mut ia.conn), now_secs() + 2, sorg::DirectoryMode::Always, Some(s2), true).unwrap();
    reject(&mut ia, Request::AdminPublishDirectory { request_id: rid(), totp_code: a_code() }, &docs_of(&sneaky), E_ADMIN_DOC);
    // könyvtár a házirend újraaláírása nélkül: elutasítva (a házirend nem maradhat le)
    let normal = sorg::build_publication(&signer, &inputs_of(&mut ia.conn), now_secs() + 2, sorg::DirectoryMode::Always, None, true).unwrap();
    assert!(normal.policy.is_some(), "the panel re-signs the policy with the directory");
    let no_pol = serde_json::to_vec(&AdminSignedDocs { policy_b64: None, ..normal.signed_docs() }).unwrap();
    reject(&mut ia, Request::AdminPublishDirectory { request_id: rid(), totp_code: a_code() }, &no_pol, E_ADMIN_DOC);
    // a rendes újraaláírás (változatlan házirenddel) megy
    admin_body(&mut ia.conn, Request::AdminPublishDirectory { request_id: rid(), totp_code: a_code() }, &docs_of(&normal)).unwrap();

    // ── sebességkorlát: letiltás + törlés adminonként 5 / óra, összesen 10 / 24 óra; a visszaengedés nem számít ──
    let toggle = |conn: &mut Conn, me: &str, secret: &[u8], target: &str| -> std::result::Result<(), String> {
        let r = Request::AdminStaffSetDisabled {
            request_id: rid(),
            staff_id: target.to_string(),
            disabled: true,
            totp_code: new_code(&data, me, secret),
        };
        admin_body(conn, r, &[])?;
        let r = Request::AdminStaffSetDisabled {
            request_id: rid(),
            staff_id: target.to_string(),
            disabled: false,
            totp_code: new_code(&data, me, secret),
        };
        admin_body(conn, r, &[]).map(|_| ())
    };
    // Anna: egy törlés is beleszámít (Erik: letiltás + törlés = 2)
    let r = Request::AdminStaffSetDisabled { request_id: rid(), staff_id: erik.clone(), disabled: true, totp_code: a_code() };
    admin_body(&mut ia.conn, r, &[]).unwrap();
    let r = Request::AdminStaffRemove { request_id: rid(), staff_id: erik.clone(), totp_code: a_code() };
    admin_body(&mut ia.conn, r, &[]).unwrap();
    anna_destructive += 2;
    assert!(staff::find_staff(&data, &erik).is_err());
    while anna_destructive < sadmin::DESTRUCTIVE_PER_ADMIN {
        toggle(&mut ia.conn, &anna, &sa, &bela).unwrap();
        anna_destructive += 1;
    }
    assert_eq!(toggle(&mut ia.conn, &anna, &sa, &bela).unwrap_err(), E_ADMIN_RATE);
    // a visszaengedés a korlát után is megy
    let r = Request::AdminStaffSetDisabled { request_id: rid(), staff_id: bela.clone(), disabled: false, totp_code: a_code() };
    admin_body(&mut ia.conn, r, &[]).unwrap();
    // Cili: a saját 5-je után a szerver összesített korlátja (10) is betelik
    for _ in 0..sadmin::DESTRUCTIVE_PER_ADMIN {
        toggle(&mut ic.conn, &cili, &sc, &bela).unwrap();
    }
    assert_eq!(toggle(&mut ic.conn, &cili, &sc, &bela).unwrap_err(), E_ADMIN_RATE);
    // Dani még semmit nem tiltott le, de az összesített korlát miatt ő sem
    assert_eq!(toggle(&mut id.conn, &dani, &sd, &bela).unwrap_err(), E_ADMIN_RATE);
    assert!(!staff::find_staff(&data, &bela).unwrap().disabled);

    // ── a számláló: csak darabszám a rögzített mezőkkel, név és azonosító nélkül ──
    let raw = fs::read_to_string(data.join("admin-counters.json")).unwrap();
    for secret in [anna.as_str(), bela.as_str(), cili.as_str(), erik.as_str(), pa.mailbox_id.as_str(), "Anna", "Erik", &c2.code] {
        assert!(!raw.contains(secret), "the counter file must not name {secret}");
    }
    let c = sadmin::admin_counters(&data);
    for op in ["staff_add", "staff_code", "approve", "staff_disable", "staff_enable", "staff_remove", "staff_role", "totp_reset", "publish_directory", "publish_policy", "publish_inputs"] {
        assert!(c.ops.get(op).map(|o| o.ok > 0).unwrap_or(false), "{op}: {:?}", c.ops.get(op));
    }
    assert!(c.ops["staff_disable"].rate_limited >= 3);
    assert!(c.ops["publish_directory"].denied >= 5);
    let _ = (pd, mak_d, mak_c);
}
