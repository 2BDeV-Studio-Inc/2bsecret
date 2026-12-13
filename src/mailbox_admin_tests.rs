// 3d-1 tesztek: a közös admin kapu és az olvasó `Admin*` műveletek, a cégkulcs helye (export,
// eltávolítás, jelszócsere), a távoli mód kapcsolója és a névtelen számláló.
//
// A `mailbox::phase2_tests::admin3d` modul tartalma (`include!`), így a szerveres segédfüggvényeit használja.
// Kulcstár nem kell.

use super::*;
use crate::server::{admin as sadmin, org as sorg, staff, twofa};

/// Egy `Admin*` kérés egy már belépett kapcsolaton: siker esetén a JSON test, hibánál a hibakód.
fn admin(conn: &mut Conn, req: Request) -> std::result::Result<Vec<u8>, String> {
    let (resp, len) = conn.call_raw(&req, &[]).map_err(|e| format!("{e:#}"))?;
    if !resp.ok {
        assert_eq!(len, 0, "an error carries no body");
        return Err(resp.error.unwrap_or_default());
    }
    read_body(&mut conn.tls, len, MAX_ADMIN_BODY).map_err(|e| format!("{e:#}"))
}

fn all_reads() -> Vec<Request> {
    vec![
        Request::AdminStaffList {},
        Request::AdminDevices {},
        Request::AdminPolicyGet {},
        Request::AdminRetentionPreview { retention_days: 7 },
    ]
}

/// Minden olvasó művelet ugyanazzal a hibakóddal bukik, és a szerver fájljai nem változnak.
fn every_read_fails(env: &Env, conn: &mut Conn, want: &str) {
    for r in all_reads() {
        let name = format!("{r:?}");
        assert_eq!(admin(conn, r).unwrap_err(), want, "{name}");
        srv_state_clear(env);
    }
}

/// TOTP beállítása ezen a kapcsolaton. Vissza: a titok és a munkamenet-jegy.
fn totp_on(inbox: &mut Inbox) -> (Vec<u8>, String) {
    let info = inbox.conn.call(&Request::TotpEnrollBegin {}).unwrap().totp.unwrap();
    let secret = crate::totp::base32_decode(info.secret_b32.as_deref().unwrap()).unwrap();
    let step = crate::totp::step_of(now_secs());
    let done = inbox.conn.call(&Request::TotpEnrollFinish { code: code_at(&secret, step) }).unwrap().totp.unwrap();
    (secret, done.ticket_b64.unwrap())
}

/// Új kapcsolat a jeggyel (a TOTP-munkamenet átvitele).
fn with_ticket(p: &ServerProfile, mak: &EdSigningKey, ticket: &str) -> Inbox {
    let mut i = Inbox::open_with(p.clone(), mak).unwrap();
    i.conn.call(&Request::AuthTicket { ticket_b64: ticket.to_string() }).unwrap();
    i
}

#[test]
fn admin_gate_members_forged_role_demotion_key_location_and_reads() {
    let env = Env::new(|s| s.max_connections_per_ip = 64);
    let data = env.data.clone();
    let keys = tempfile::tempdir().unwrap();
    let org_fp = sorg::init_org(&data, ORG_PW).unwrap();
    assert!(data.join("org.pub.json").is_file(), "init writes the public half too");
    let (_, code_a) = staff::add_staff(&data, "Kiss Anna", 3600).unwrap();
    let (_, code_b) = staff::add_staff(&data, "Nagy Béla", 3600).unwrap();
    let anna = staff::find_staff(&data, "Anna").unwrap().id;
    let bela = staff::find_staff(&data, "Béla").unwrap().id;
    let (pa, mak_a) = env.enroll_code(&code_a);
    let (pb, mak_b) = env.enroll_code(&code_b);
    let (po, mak_o) = env.mailbox(); // személyes (nem dolgozói) postaláda
    for (p, mak) in [(&pa, &mak_a), (&pb, &mak_b)] {
        let (b, s) = fake_identity();
        submit(p, mak, &claim_for(&p.mailbox_id, &b, &s)).unwrap();
        sorg::approve_device(&data, ORG_PW, &p.mailbox_id, &b.fingerprint().unwrap()).unwrap();
    }
    assert!(Conn::open(&env.addr(), &env.pins()).unwrap().server_caps().unwrap().iter().any(|c| c == CAP_ADMIN));

    // ── member nem érhet el semmit: belépés nélkül, személyes postaláda, member TOTP-vel és nélküle ──
    let mut anon = Conn::open(&env.addr(), &env.pins()).unwrap();
    every_read_fails(&env, &mut anon, E_UNAUTHORIZED);
    every_read_fails(&env, &mut Inbox::open_with(po.clone(), &mak_o).unwrap().conn, E_UNAUTHORIZED);
    let mut ib = Inbox::open_with(pb.clone(), &mak_b).unwrap();
    every_read_fails(&env, &mut ib.conn, E_UNAUTHORIZED);
    let (_, ticket_b) = totp_on(&mut ib);
    every_read_fails(&env, &mut ib.conn, E_UNAUTHORIZED);
    let mut ia = Inbox::open_with(pa.clone(), &mak_a).unwrap();
    let (secret_a, ticket_a) = totp_on(&mut ia);
    every_read_fails(&env, &mut ia.conn, E_UNAUTHORIZED);

    // ── hamis staff.json-szerep tanúsítvány nélkül: admin a staff.json-ban, de member tanúsítvány ──
    staff::set_role(&data, &anna, true).unwrap();
    // ... és kézzel beírva (mintha valaki a fájlt szerkesztené)
    let sf = fs::read_to_string(data.join("staff.json")).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&sf).unwrap();
    for s in v["staff"].as_array_mut().unwrap() {
        if s["id"] == bela.as_str() {
            s["role"] = "admin".into();
        }
    }
    fs::write(data.join("staff.json"), serde_json::to_vec(&v).unwrap()).unwrap();
    assert!(staff::find_staff(&data, "Béla").unwrap().admin);
    every_read_fails(&env, &mut ia.conn, E_UNAUTHORIZED);
    every_read_fails(&env, &mut ib.conn, E_UNAUTHORIZED);
    staff::set_role(&data, &bela, false).unwrap();

    // ── a cégkulcs a szerveren van: a távoli mód nem kapcsolható be ──
    sorg::publish_directory(&data, ORG_PW).unwrap(); // Anna tanúsítványa most `admin`
    let roles: Vec<(String, String)> = sorg::list_certs(&data).unwrap().into_iter().map(|c| (c.staff_id, c.role)).collect();
    assert!(roles.contains(&(anna.clone(), "admin".into())) && roles.contains(&(bela.clone(), "member".into())));
    let e = sadmin::set_remote(&data, true).unwrap_err();
    assert!(format!("{e:#}").contains("still on this server"), "{e:#}");
    // admin + tanúsítvány + TOTP, de a távoli mód ki van kapcsolva: `admin_disabled`, nem hibás próba
    every_read_fails(&env, &mut ia.conn, E_ADMIN_DISABLED);
    // Béla (member) ugyanekkor továbbra is `unauthorized` (nem tudja meg, hogy a mód ki van kapcsolva)
    every_read_fails(&env, &mut ib.conn, E_UNAUTHORIZED);

    // ── a kulcs helye: export (meglévő fájlt nem ír felül), rossz eltávolítások, eltávolítás ──
    let exported = keys.path().join("org.key.json");
    assert!(sorg::export_key(&data, b"wrong password", &exported).is_err());
    assert!(!exported.exists());
    assert_eq!(sorg::export_key(&data, ORG_PW, &exported).unwrap(), org_fp);
    assert!(sorg::export_key(&data, ORG_PW, &exported).is_err(), "never overwrites");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&exported).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let other_dir = tempfile::tempdir().unwrap();
    server::init(other_dir.path(), "127.0.0.1:0", "127.0.0.1:7443", None).unwrap();
    sorg::init_org(other_dir.path(), ORG_PW).unwrap();
    let other_key = other_dir.path().join("org.key.json");
    assert!(sorg::remove_key_from_server(&data, &other_key, ORG_PW).is_err(), "a different key");
    assert!(sorg::remove_key_from_server(&data, &exported, b"wrong password").is_err());
    assert!(sorg::key_on_server(&data));
    assert_eq!(sorg::remove_key_from_server(&data, &exported, ORG_PW).unwrap(), org_fp);
    assert!(!sorg::key_on_server(&data));
    assert_eq!(sorg::org_fingerprint(&data).unwrap().as_deref(), Some(org_fp.as_str()), "public half stays");
    // kulcs nélkül: a szerveres aláírás érthető hibát ad, a kiexportált fájllal megy; idegen fájllal nem
    let e = sorg::publish_directory(&data, ORG_PW).unwrap_err();
    assert!(format!("{e:#}").contains("--org-key"), "{e:#}");
    assert!(sorg::publish_directory_with(&data, sorg::OrgKeySource::File(&other_key), ORG_PW).is_err());
    sorg::publish_directory_with(&data, sorg::OrgKeySource::File(&exported), ORG_PW).unwrap();
    assert!(sorg::init_org(&data, ORG_PW).is_err(), "no second key while the public half is here");

    // ── távoli mód be: Anna (admin, tanúsítvány, TOTP) mind a négy olvasó műveletet eléri ──
    sadmin::set_remote(&data, true).unwrap();
    assert!(sadmin::remote_status(&data).unwrap().effective());
    let staff_body: AdminStaffBody = serde_json::from_slice(&admin(&mut ia.conn, Request::AdminStaffList {}).unwrap()).unwrap();
    let a = staff_body.staff.iter().find(|s| s.id == anna).unwrap();
    assert!(a.admin && a.totp == "active" && a.devices == 1 && !a.disabled);
    assert!(!staff_body.staff.iter().find(|s| s.id == bela).unwrap().admin);
    let dev: AdminDevicesBody = serde_json::from_slice(&admin(&mut ia.conn, Request::AdminDevices {}).unwrap()).unwrap();
    let da = dev.devices.iter().find(|d| d.mailbox_id == pa.mailbox_id).unwrap();
    assert_eq!((da.state.as_str(), da.cert_role.as_deref()), ("approved", Some("admin")));
    assert!(da.fingerprint.is_some() && da.cert_serial.is_some());
    let dir = dev.directory.unwrap();
    assert!(dir.entries == 2 && dir.pending.is_empty() && dev.directory_error.is_none());
    let pol: AdminPolicyBody = serde_json::from_slice(&admin(&mut ia.conn, Request::AdminPolicyGet {}).unwrap()).unwrap();
    assert_eq!(pol, AdminPolicyBody { policy_json: None, high_water: 0 });
    let ret: AdminRetentionBody =
        serde_json::from_slice(&admin(&mut ia.conn, Request::AdminRetentionPreview { retention_days: 1 }).unwrap()).unwrap();
    assert_eq!(ret, AdminRetentionBody { files: 0, bytes: 0 });
    assert_eq!(admin(&mut ia.conn, Request::AdminRetentionPreview { retention_days: 0 }).unwrap_err(), E_BAD_REQUEST);
    assert_eq!(admin(&mut ia.conn, Request::AdminRetentionPreview { retention_days: 366 }).unwrap_err(), E_BAD_REQUEST);
    // aláírt házirend kulcsfájllal: a panel a szöveget és a felső vízjelet látja
    let mut s = crate::org::policy::PolicySettings::initial();
    s.autolock_minutes = 9;
    let p1 = sorg::publish_policy_with(&data, sorg::OrgKeySource::File(&exported), ORG_PW, s).unwrap();
    let pol: AdminPolicyBody = serde_json::from_slice(&admin(&mut ia.conn, Request::AdminPolicyGet {}).unwrap()).unwrap();
    assert_eq!(pol.high_water, p1.version);
    // a horgony `org_id`-je a könyvtárból jön (mint a kliensnél)
    let snap = crate::org::verify_snapshot(&fetch_dir(&pa, &mak_a).unwrap(), &anchor_for(&org_fp), now_secs()).unwrap();
    let v = crate::org::policy::verify_policy(pol.policy_json.unwrap().as_bytes(), &snap.anchor(), now_secs());
    assert_eq!(v.unwrap().body.settings.autolock_minutes, 9);
    // Béla (member) most, bekapcsolt távoli módban is: semmi
    every_read_fails(&env, &mut ib.conn, E_UNAUTHORIZED);
    let mut ib2 = with_ticket(&pb, &mak_b, &ticket_b);
    every_read_fails(&env, &mut ib2.conn, E_UNAUTHORIZED);

    // ── TOTP nélkül (új kapcsolat, csak MAK) nincs admin; a jeggyel van ──
    every_read_fails(&env, &mut Inbox::open_with(pa.clone(), &mak_a).unwrap().conn, E_UNAUTHORIZED);
    let mut ia2 = with_ticket(&pa, &mak_a, &ticket_a);
    admin(&mut ia2.conn, Request::AdminStaffList {}).unwrap();

    // ── lefokozás azonnali hatása: aláírás nélkül, a már nyitott kapcsolaton is ──
    staff::set_role(&data, &anna, false).unwrap();
    every_read_fails(&env, &mut ia.conn, E_UNAUTHORIZED);
    every_read_fails(&env, &mut ia2.conn, E_UNAUTHORIZED);
    // a tanúsítvány még `admin` (nincs újraaláírva); vissza a staff.json-ban: újra megy
    staff::set_role(&data, &anna, true).unwrap();
    admin(&mut ia.conn, Request::AdminDevices {}).unwrap();
    // lefokozás + újraaláírás: a tanúsítvány is `member` lesz (a régi `admin` visszavonva)
    staff::set_role(&data, &anna, false).unwrap();
    let info = sorg::directory_info(&data).unwrap().unwrap();
    assert!(info.pending.iter().any(|c| c.kind == "role: member"), "{:?}", info.pending);
    sorg::publish_directory_with(&data, sorg::OrgKeySource::File(&exported), ORG_PW).unwrap();
    staff::set_role(&data, &anna, true).unwrap();
    every_read_fails(&env, &mut ia.conn, E_UNAUTHORIZED); // staff.json admin, tanúsítvány member
    sorg::publish_directory_with(&data, sorg::OrgKeySource::File(&exported), ORG_PW).unwrap();
    admin(&mut ia.conn, Request::AdminStaffList {}).unwrap();

    // ── letiltott admin: semmi; visszaengedve újra megy ──
    staff::set_disabled(&data, &anna, true).unwrap();
    every_read_fails(&env, &mut ia.conn, E_UNAUTHORIZED);
    staff::set_disabled(&data, &anna, false).unwrap();
    admin(&mut ia.conn, Request::AdminStaffList {}).unwrap();

    // ── a kulcs visszakerül a szerverre: fail closed (`admin_disabled`), és bekapcsolni sem lehet ──
    fs::copy(&exported, data.join("org.key.json")).unwrap();
    every_read_fails(&env, &mut ia.conn, E_ADMIN_DISABLED);
    assert!(!sadmin::remote_status(&data).unwrap().effective());
    assert!(sadmin::set_remote(&data, true).is_err());
    fs::remove_file(data.join("org.key.json")).unwrap();
    admin(&mut ia.conn, Request::AdminStaffList {}).unwrap();
    // eltérő nyilvános fél: hiba (fail closed), nincs admin
    let pub_ok = fs::read(data.join("org.pub.json")).unwrap();
    fs::copy(other_dir.path().join("org.pub.json"), data.join("org.pub.json")).unwrap();
    every_read_fails(&env, &mut ia.conn, E_UNAUTHORIZED);
    fs::write(data.join("org.pub.json"), &pub_ok).unwrap();
    // távoli mód ki
    sadmin::set_remote(&data, false).unwrap();
    every_read_fails(&env, &mut ia.conn, E_ADMIN_DISABLED);
    sadmin::set_remote(&data, true).unwrap();

    // ── 2FA-visszaállítás a nyitott kapcsolat alatt: a munkamenet érvényét veszti ──
    twofa::reset(&data, &anna).unwrap();
    every_read_fails(&env, &mut ia.conn, E_UNAUTHORIZED);
    every_read_fails(&env, &mut with_ticket_or_none(&pa, &mak_a, &ticket_a), E_UNAUTHORIZED);
    let mut ia3 = Inbox::open_with(pa.clone(), &mak_a).unwrap();
    let (_, ticket_a3) = totp_on(&mut ia3);
    admin(&mut ia3.conn, Request::AdminStaffList {}).unwrap();
    let _ = secret_a;

    // ── kvóta: adminonként `ADMIN_QUOTA` kérés egy ablakban, kapcsolattól függetlenül ──
    // (Anna eddigi kérései is beleszámítanak; ebben a tesztben csak ő jut át a kapun.)
    let mut tries = 0;
    loop {
        match admin(&mut ia3.conn, Request::AdminPolicyGet {}) {
            Ok(_) => tries += 1,
            Err(e) => {
                assert_eq!(e, E_QUOTA);
                break;
            }
        }
        assert!(tries <= sadmin::ADMIN_QUOTA, "the quota never hit");
    }
    assert!(tries > 0);
    // a kapun átjutott kérések: a sikeresek + a két rossz `retention_days` (a kvótát azok is fogyasztják)
    let ok_total: u64 = sadmin::admin_counters(&data).ops.values().map(|c| c.ok).sum();
    assert_eq!(ok_total + 2, sadmin::ADMIN_QUOTA as u64);
    // a kvóta egy másik kapcsolaton is áll
    assert_eq!(admin(&mut with_ticket(&pa, &mak_a, &ticket_a3).conn, Request::AdminStaffList {}).unwrap_err(), E_QUOTA);

    // ── a számláló csak darabszám: se név, se azonosító, se postaláda ──
    let raw = fs::read_to_string(data.join("admin-counters.json")).unwrap();
    for secret in [anna.as_str(), bela.as_str(), pa.mailbox_id.as_str(), pb.mailbox_id.as_str(), "Anna", "Béla", "127.0.0.1"] {
        assert!(!raw.contains(secret), "the counter file must not name {secret}");
    }
    let c = sadmin::admin_counters(&data);
    assert!(c.since_unix_day > 0);
    let sl = &c.ops["staff_list"];
    assert!(sl.ok >= 5 && sl.denied >= 10, "{sl:?}");
    assert!(c.ops["policy_get"].rate_limited >= 1);
    assert!(c.ops["retention_preview"].denied >= 2);
}

/// Jegy beváltása egy új kapcsolaton; ha a szerver elutasítja (visszaállított 2FA), a kapcsolat
/// így is megmarad (csak MAK-belépéssel), és azon próbálkozunk tovább.
fn with_ticket_or_none(p: &ServerProfile, mak: &EdSigningKey, ticket: &str) -> Conn {
    let mut i = Inbox::open_with(p.clone(), mak).unwrap();
    let e = i.conn.call(&Request::AuthTicket { ticket_b64: ticket.to_string() }).unwrap_err();
    assert_eq!(code_of(e), E_UNAUTHORIZED);
    i.conn
}

/// Jelszócsere a szerveren és a kiexportált fájlban; erős admin jelszó szabálya.
#[test]
fn org_key_password_change_and_admin_password_rule() {
    let env = Env::new(|_| {});
    let data = env.data.clone();
    let keys = tempfile::tempdir().unwrap();
    let fp = sorg::init_org(&data, ORG_PW).unwrap();
    let new_pw: &[u8] = b"a different, long admin passphrase 42";
    sorg::change_key_password(&data, sorg::OrgKeySource::Server, b"wrong", new_pw).unwrap_err();
    sorg::change_key_password(&data, sorg::OrgKeySource::Server, ORG_PW, new_pw).unwrap();
    assert!(sorg::check_password(&data, ORG_PW).is_err());
    sorg::check_password(&data, new_pw).unwrap();
    let exported = keys.path().join("k.json");
    sorg::export_key(&data, new_pw, &exported).unwrap();
    sorg::change_key_password(&data, sorg::OrgKeySource::File(&exported), new_pw, ORG_PW).unwrap();
    sorg::check_password_with(&data, sorg::OrgKeySource::File(&exported), ORG_PW).unwrap();
    sorg::check_password(&data, new_pw).unwrap(); // a szerveren lévő példány nem változott
    assert_eq!(sorg::org_fingerprint(&data).unwrap().unwrap(), fp, "same key, new wrapping");
    // az erős admin jelszó szabályát a lib `admin_password_rule_is_stricter` teszt nézi
}
