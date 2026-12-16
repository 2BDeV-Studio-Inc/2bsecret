// 3d-3 tesztek: a távoli admin panel (`twobsecret-admin --server`) végponttól végpontig, valódi
// szerverrel (TLS, rögzített kulcs, kapu, TOTP). A panel tesztmódban ugyanazon a szálon futtatja a
// műveleteket; minden lépés után kirajzolódik.
//
// A `mailbox::phase2_tests::admin3d::remote_panel` modul tartalma (`include!`), a 3d-1/3d-2 segédfüggvényeivel.

use super::*;
use crate::mailbox::remote_admin::RemoteAdmin;
use crate::remote_admin_ui::tests::frame;
use crate::remote_admin_ui::{Phase, RemoteAdminApp, Risky, SECRET_TTL};
use std::time::Instant;
use zeroize::Zeroizing;

fn status_of(app: &RemoteAdminApp) -> (bool, String) {
    app.status.clone().unwrap_or((false, "<no status>".into()))
}

#[track_caller]
fn assert_ok(app: &RemoteAdminApp) {
    let (ok, m) = status_of(app);
    assert!(ok, "expected success, got: {m}");
}

#[track_caller]
fn assert_err_contains(app: &RemoteAdminApp, want: &str) {
    let (ok, m) = status_of(app);
    assert!(!ok && m.contains(want), "expected an error with {want:?}, got: ({ok}) {m}");
}

fn staff_named<'a>(app: &'a RemoteAdminApp, name: &str) -> &'a AdminStaff {
    app.staff.iter().find(|s| s.name == name).unwrap_or_else(|| panic!("{name} missing"))
}

fn risky(app: &mut RemoteAdminApp, r: Risky, code: String) {
    app.risky = Some((r, crate::mailbox::remote_admin::new_request_id()));
    app.risky_code = Zeroizing::new(code);
    frame(app);
    app.confirm_risky();
    frame(app);
}

#[test]
fn remote_panel_end_to_end_with_real_server() {
    let env = Env::new(|s| s.max_connections_per_ip = 1024);
    let data = env.data.clone();
    let keys = tempfile::tempdir().unwrap();
    let org_fp = sorg::init_org(&data, ORG_PW).unwrap();
    let (anna, pa, mak_a) = approved_member(&env, &data, "Kiss Anna");
    let (bela, pb, mak_b) = approved_member(&env, &data, "Nagy Béla");
    staff::set_role(&data, &anna, true).unwrap();
    sorg::publish_directory(&data, ORG_PW).unwrap(); // Anna tanúsítványa: admin
    let exported = keys.path().join("org.key.json");
    sorg::export_key(&data, ORG_PW, &exported).unwrap();
    let mut ia = Inbox::open_with(pa.clone(), &mak_a).unwrap();
    let (sa, _) = totp_on(&mut ia);
    drop(ia);
    let a_code = || new_code(&data, &anna, &sa);

    // ── 1. rossz rögzített kulcs: a kapcsolat a kézfogásnál megszakad, semmi nem megy el ──
    let other = Env::new(|_| {});
    let mut wrong = pa.clone();
    wrong.pins = other.pins();
    let app = RemoteAdminApp::build(RemoteAdmin::with_key(wrong, mak_a.clone(), org_fp.clone()), true);
    assert!(matches!(&app.phase, Phase::Failed(m) if m.contains("could not be established")), "{:?}", app.phase);

    // ── 2. a cégkulcs még a szerveren (távoli mód ki): kód után is letiltott állapot ──
    let ra = RemoteAdmin::with_key(pa.clone(), mak_a.clone(), org_fp.clone());
    let mut app = RemoteAdminApp::build(ra.clone(), true);
    frame(&mut app);
    assert_eq!(app.phase, Phase::NeedCode, "no session yet: the panel asks for a code first");
    app.session_code = Zeroizing::new("000000".into());
    app.submit_session_code();
    assert_eq!(app.phase, Phase::NeedCode, "a wrong code keeps asking");
    assert!(app.status.as_ref().map(|s| !s.0).unwrap_or(false));
    app.session_code = Zeroizing::new(a_code());
    app.submit_session_code();
    frame(&mut app);
    assert!(matches!(&app.phase, Phase::Disabled(m) if m.contains("organisation key is still stored")), "{:?}", app.phase);

    // ── 3. a kulcs le a szerverről, távoli mód be: a panel használható ──
    sorg::remove_key_from_server(&data, &exported, ORG_PW).unwrap();
    sadmin::set_remote(&data, true).unwrap();
    app.status = None;
    app.start();
    frame(&mut app);
    assert_eq!(app.phase, Phase::Ready, "{:?}", app.status);
    assert_eq!(app.staff.len(), 2);
    assert!(app.fresh_left() > 0, "the code just entered opened the 5-minute window");

    // ── 4. új dolgozó (S) → kód → csatlakozás → beküldött identitás → jóváhagyás (S) ──
    app.new_name = "Kovács Éva".into();
    app.add_staff();
    frame(&mut app);
    let code = app.popup.clone().expect("code popup").code;
    assert!(code.starts_with("2bsrv"), "{code}");
    assert_eq!(app.staff.len(), 3);
    app.popup = None;
    let (pe, mak_e) = env.enroll_code(&code);
    let (be, se) = fake_identity();
    submit(&pe, &mak_e, &claim_for(&pe.mailbox_id, &be, &se)).unwrap();
    app.refresh();
    let dev = app.devices.as_ref().unwrap().devices.iter().find(|d| d.mailbox_id == pe.mailbox_id).cloned().unwrap();
    assert_eq!(dev.state, "pending");
    assert_eq!(dev.fingerprint.as_deref(), Some(be.fingerprint().unwrap().as_str()));
    app.approve = Some(dev.clone());
    frame(&mut app);
    app.approve_device(&dev);
    assert_ok(&app);

    // az 5 perces ablak lejárta után az S művelet kódot kér; új kóddal újra megy
    env.srv.as_ref().unwrap().state().age_ticket_freshness(3600);
    app.new_name = "Szabó Feri".into();
    app.add_staff();
    assert_err_contains(&app, "5-minute window");
    assert_eq!(app.fresh_left(), 0);
    frame(&mut app);
    app.session_code = Zeroizing::new(a_code());
    app.submit_session_code();
    assert!(app.fresh_left() > 0);
    app.new_name = "Szabó Feri".into();
    app.add_staff();
    assert!(app.popup.take().is_some());

    // ── 5. aláírás: kulcs nélkül nem; idegen kulccsal, rossz jelszóval nem; a sajáttal igen ──
    app.plan(None);
    assert_err_contains(&app, "Unlock the organisation key");
    assert!(app.planned.is_none());
    let foreign = keys.path().join("foreign.key.json");
    fs::write(&foreign, serde_json::to_vec(&crate::org::create_org_key(ORG_PW).unwrap()).unwrap()).unwrap();
    app.key_path = foreign.display().to_string();
    app.key_pw = Zeroizing::new(String::from_utf8(ORG_PW.to_vec()).unwrap());
    app.unlock_key();
    assert_err_contains(&app, "another organisation");
    assert!(app.signer.is_none() && app.key_pw.is_empty(), "the password is wiped even on failure");
    app.key_path = exported.display().to_string();
    app.key_pw = Zeroizing::new("wrong password, long enough 123".into());
    app.unlock_key();
    assert!(app.signer.is_none());
    app.key_pw = Zeroizing::new(String::from_utf8(ORG_PW.to_vec()).unwrap());
    app.unlock_key();
    assert!(app.signer.is_some() && app.key_pw.is_empty());
    frame(&mut app);

    // ── 6. könyvtár közzététele (Ú): a változások látszanak, új kód kell, a kolléga látja ──
    app.plan(None);
    let planned = app.planned.as_ref().expect("planned publication");
    assert!(planned.changes.iter().any(|c| c.contains("Kovács Éva")), "{:?}", planned.changes);
    frame(&mut app);
    let used = a_code();
    app.planned_code = Zeroizing::new(used.clone());
    app.publish_planned();
    assert_ok(&app);
    assert!(app.planned.is_none());
    let snap = crate::org::verify_snapshot(
        &call_body(&pb, &mak_b, &Request::DirSnapshot { since: 0 }).unwrap(),
        &anchor_for(&org_fp),
        now_secs(),
    )
    .unwrap();
    assert!(
        snap.certs.iter().any(|c| c.display_name == "Kovács Éva" && c.device_id == pe.mailbox_id),
        "the colleague sees the new employee in the signed directory"
    );

    // ── 7. magas kockázat: ugyanaz a kód másodszor nem megy; önmagán nem; szerepkör ──
    let id_bela = bela.clone();
    risky(&mut app, Risky::Role { id: id_bela.clone(), name: "Nagy Béla".into(), admin: true }, used);
    assert_err_contains(&app, "already used");
    risky(&mut app, Risky::Role { id: id_bela.clone(), name: "Nagy Béla".into(), admin: true }, String::new());
    assert_err_contains(&app, "NEW 6-digit code");
    risky(&mut app, Risky::Disable { id: anna.clone(), name: "Kiss Anna".into(), disabled: true }, a_code());
    assert_err_contains(&app, "your own account");
    assert_err_contains(&app, E_ADMIN_SELF);
    risky(&mut app, Risky::Role { id: id_bela.clone(), name: "Nagy Béla".into(), admin: true }, a_code());
    assert_ok(&app);
    assert!(staff_named(&app, "Nagy Béla").admin);
    risky(&mut app, Risky::Role { id: id_bela.clone(), name: "Nagy Béla".into(), admin: false }, a_code());
    assert_ok(&app);

    // ── 8. sebességkorlát: az 5. letiltás után a hatodik elutasítva, a szöveg a helyi utat mondja ──
    for _ in 0..sadmin::DESTRUCTIVE_PER_ADMIN {
        risky(&mut app, Risky::Disable { id: id_bela.clone(), name: "Nagy Béla".into(), disabled: true }, a_code());
        assert_ok(&app);
        risky(&mut app, Risky::Disable { id: id_bela.clone(), name: "Nagy Béla".into(), disabled: false }, a_code());
        assert_ok(&app);
    }
    risky(&mut app, Risky::Disable { id: id_bela.clone(), name: "Nagy Béla".into(), disabled: true }, a_code());
    assert_err_contains(&app, "mass exit");
    assert_err_contains(&app, "twobsecret-admin --dir");
    assert_err_contains(&app, E_ADMIN_RATE);
    assert!(!staff_named(&app, "Nagy Béla").disabled);

    // ── 9. házirend (Ú): helyben aláírva, közzétéve, a panel a saját horgonyával ellenőrzi ──
    let mut draft = crate::org::policy::PolicySettings::initial();
    draft.autolock_minutes = 7;
    app.policy_draft = Some(draft.clone());
    frame(&mut app);
    app.plan(Some(draft.clone()));
    assert!(app.planned.as_ref().unwrap().policy.is_some());
    assert!(!app.planned.as_ref().unwrap().changes.is_empty());
    assert!(!app.planned.as_ref().unwrap().guests_off);
    app.planned_code = Zeroizing::new(a_code());
    app.publish_planned();
    assert_ok(&app);
    assert!(app.policy_draft.is_none());
    let pv = app.policy_view.clone().unwrap().expect("verified policy");
    assert_eq!(pv.body.settings.autolock_minutes, 7);
    frame(&mut app);

    // ── 9b. vendégek ki: figyelmeztetés a régi kliensekről; tudomásulvétel nélkül nem megy el semmi ──
    draft.allow_guests = false;
    app.policy_draft = Some(draft.clone());
    app.plan(Some(draft));
    assert!(app.planned.as_ref().unwrap().guests_off);
    let text = crate::import_ui::tests::drawn_settled(|ctx| app.show(ctx));
    assert!(text.contains("Older apps (0.8.x) can then no longer send files"), "{text}");
    app.planned_code = Zeroizing::new(a_code());
    app.publish_planned();
    assert_err_contains(&app, "older apps");
    assert!(app.planned.is_some(), "nothing was sent");
    assert!(app.policy_view.clone().unwrap().unwrap().body.settings.allow_guests, "the server's policy is unchanged");
    app.guests_ack = true;
    app.publish_planned();
    assert_ok(&app);
    assert!(!app.policy_view.clone().unwrap().unwrap().body.settings.allow_guests);
    frame(&mut app);

    // ── 10. legfeljebb 5 perc: a feloldott kulcs eltűnik, aláírni újra csak feloldás után lehet ──
    let (s, _) = app.signer.clone().unwrap();
    app.signer = Some((s, Instant::now().checked_sub(SECRET_TTL).unwrap()));
    app.tick();
    assert!(app.signer.is_none());
    app.plan(None);
    assert_err_contains(&app, "Unlock the organisation key");

    // ── 11. ha a kulcs visszakerül a szerverre: a következő kérés `admin_disabled`, a panel leáll ──
    fs::copy(&exported, data.join("org.key.json")).unwrap();
    app.refresh();
    assert!(matches!(app.phase, Phase::Disabled(_)), "{:?}", app.phase);
    frame(&mut app);
    fs::remove_file(data.join("org.key.json")).unwrap();

    // ── 12. member (Béla) eszközével a panel nem enged semmit ──
    let mut ib = Inbox::open_with(pb.clone(), &mak_b).unwrap();
    let (sb, _) = totp_on(&mut ib);
    drop(ib);
    let mut member = RemoteAdminApp::build(RemoteAdmin::with_key(pb.clone(), mak_b.clone(), org_fp.clone()), true);
    assert_eq!(member.phase, Phase::NeedCode);
    member.session_code = Zeroizing::new(new_code(&data, &bela, &sb));
    member.submit_session_code();
    frame(&mut member);
    assert!(matches!(&member.phase, Phase::Failed(m) if m.contains("administrator")), "{:?}", member.phase);
}

/// Az eszköz profiljából: csak vállalati módban (rögzített cégkulcs), és a profil rögzített
/// szerverkulcsával. Hálózat nélkül.
#[test]
fn remote_admin_for_device_needs_company_mode() {
    let env = Env::new(|_| {});
    let (p, _) = env.mailbox();
    let dev = tempfile::tempdir().unwrap();
    assert!(format!("{:#}", RemoteAdmin::for_device(dev.path()).err().unwrap()).contains("not connected"));
    fs::write(dev.path().join("server.json"), serde_json::to_vec(&p).unwrap()).unwrap();
    let e = RemoteAdmin::for_device(dev.path()).err().unwrap();
    assert!(format!("{e:#}").contains("not in company mode"), "{e:#}");
    let fp = sorg::init_org(&env.data, ORG_PW).unwrap();
    let mut q = p.clone();
    q.org_fp = Some(fp.clone());
    fs::write(dev.path().join("server.json"), serde_json::to_vec(&q).unwrap()).unwrap();
    let ra = RemoteAdmin::for_device(dev.path()).unwrap();
    assert_eq!(ra.org_fp, fp);
    assert_eq!(ra.profile.pins, env.pins(), "the panel connects with the device's pinned server key");
}

/// A fájlok bájtjai egy mappában (rekurzívan), az összevetéshez.
fn dir_bytes(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push((p.clone(), fs::read(&p).unwrap()));
            }
        }
    }
    out.sort();
    out
}

/// Valódi eszközmappa, valódi kulcstárral. A szervertől rögzített cégkulcsnál a panel megerősítés
/// előtt nem kapcsolódik, a forrás nem változik, és a panel (idegen kulccsal sem) nem ír semmit az
/// eszközmappába. A kódból rögzített eszköz azonnal kapcsolódik, mint eddig.
#[test]
fn remote_panel_pin_confirmation_and_no_writes_with_real_keystore() {
    let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !keystore_available() {
        return;
    }
    let env = Env::new(|s| s.max_connections_per_ip = 64);
    let data = env.data.clone();
    let root = tempfile::tempdir().unwrap();
    // 1. fázisú dolgozó (ujjlenyomat nélküli kód), majd átállás: TOFU a szervertől
    let (_, early_code) = staff::add_staff(&data, "Early Bird", 3600).unwrap();
    let org_fp = sorg::init_org(&data, ORG_PW).unwrap();
    let (early, _) = join(&env, root.path(), "early", &early_code);
    assert_eq!(adopt_server_org(&early).unwrap().as_deref(), Some(org_fp.as_str()));
    assert_eq!(load_org_state(&early).unwrap().unwrap().pin_source, PIN_FROM_SERVER);
    let before = dir_bytes(&early);

    let ra = RemoteAdmin::for_device(&early).unwrap();
    assert_eq!(ra.pin_source, PIN_FROM_SERVER);
    assert_eq!(ra.org_fp, org_fp);
    let mut app = RemoteAdminApp::build(ra, true);
    assert_eq!(app.phase, Phase::ConfirmPin);
    frame(&mut app);
    app.refresh();
    app.confirm_pin(); // jelölés nélkül
    assert_eq!(app.ra.connections(), 0, "no network request before the confirmation");
    assert_eq!(load_org_state(&early).unwrap().unwrap().pin_source, PIN_FROM_SERVER, "source unchanged without confirmation");
    assert_eq!(dir_bytes(&early), before);

    app.pin_ack = true;
    app.confirm_pin();
    assert!(app.ra.connections() > 0);
    frame(&mut app);
    // idegen cégkulcs: elutasítva, semmi nem íródik
    let foreign = root.path().join("foreign.key.json");
    fs::write(&foreign, serde_json::to_vec(&crate::org::create_org_key(ORG_PW).unwrap()).unwrap()).unwrap();
    app.key_path = foreign.display().to_string();
    app.key_pw = Zeroizing::new(String::from_utf8(ORG_PW.to_vec()).unwrap());
    app.unlock_key();
    assert_err_contains(&app, "another organisation");
    assert!(app.signer.is_none());
    drop(app);
    assert_eq!(dir_bytes(&early), before, "the panel never writes to the device directory");
    assert_eq!(load_org_state(&early).unwrap().unwrap().pin_source, PIN_FROM_SERVER, "confirmation is not saved");

    // kódból rögzített eszköz: nincs megerősítés, azonnal kapcsolódik (az eddigi viselkedés)
    let (_, code) = staff::add_staff(&data, "Coded Carl", 3600).unwrap();
    let (coded, pc) = join(&env, root.path(), "coded", &code);
    assert_eq!(pc.org_fp.as_deref(), Some(org_fp.as_str()));
    let before = dir_bytes(&coded);
    let ra = RemoteAdmin::for_device(&coded).unwrap();
    assert_eq!(ra.pin_source, PIN_FROM_CODE);
    let mut app = RemoteAdminApp::build(ra, true);
    assert_ne!(app.phase, Phase::ConfirmPin);
    assert!(app.ra.connections() > 0);
    frame(&mut app);
    drop(app);
    assert_eq!(dir_bytes(&coded), before);
}
