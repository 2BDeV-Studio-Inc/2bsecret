// 3f-2a tesztek: a távoli import (`AdminStaffImport`). A közös admin kapu, a futás szintje (új kód nyitja az
// 5 perces ablakot, a munkamenet S ablaka nem elég), idempotencia, a 24 órás és a futásonkénti korlát, a
// MAX_STAFF, a nevek ellenőrzése (ugyanaz a kód, mint helyben), párhuzamos kérések, régebbi szerver, a
// kliens meghajtója a naplóval és a folytatással, a kódokat tartalmazó válaszok törlése 10 perc után.
//
// A `mailbox::phase2_tests::admin3d` modul tartalma (`include!`), az ottani segédfüggvényekkel. Kulcstár nem kell.

use crate::server::staff::csv_import as imp;

/// Cég távoli módban: Anna admin (TOTP-vel), Béla member (TOTP-vel).
struct ImportEnv {
    env: Env,
    data: PathBuf,
    org_fp: String,
    anna: String,
    pa: ServerProfile,
    mak_a: EdSigningKey,
    sa: Vec<u8>,
    ta: String,
    pb: ServerProfile,
    mak_b: EdSigningKey,
    tb: String,
    _keys: tempfile::TempDir,
}

fn import_env() -> ImportEnv {
    let env = Env::new(|s| s.max_connections_per_ip = 64);
    let data = env.data.clone();
    let keys = tempfile::tempdir().unwrap();
    let org_fp = sorg::init_org(&data, ORG_PW).unwrap();
    let (anna, pa, mak_a) = approved_member(&env, &data, "Kiss Anna");
    let (_bela, pb, mak_b) = approved_member(&env, &data, "Nagy Béla");
    staff::set_role(&data, &anna, true).unwrap();
    sorg::publish_directory(&data, ORG_PW).unwrap();
    let exported = keys.path().join("org.key.json");
    sorg::export_key(&data, ORG_PW, &exported).unwrap();
    sorg::remove_key_from_server(&data, &exported, ORG_PW).unwrap();
    sadmin::set_remote(&data, true).unwrap();
    let (sa, ta) = totp_on(&mut Inbox::open_with(pa.clone(), &mak_a).unwrap());
    let (_, tb) = totp_on(&mut Inbox::open_with(pb.clone(), &mak_b).unwrap());
    ImportEnv { env, data, org_fp, anna, pa, mak_a, sa, ta, pb, mak_b, tb, _keys: keys }
}

impl ImportEnv {
    fn admin_conn(&self) -> Inbox {
        with_ticket(&self.pa, &self.mak_a, &self.ta)
    }
    fn code(&self) -> String {
        new_code(&self.data, &self.anna, &self.sa)
    }
    fn st(&self) -> &std::sync::Arc<server::ServerState> {
        self.env.srv.as_ref().unwrap().state()
    }
    fn staff_count(&self) -> usize {
        staff::list_staff(&self.data).unwrap().len()
    }
    /// A szerver nyilvántartása bájtra (a „semmi nem íródott” ellenőrzéshez).
    fn files(&self) -> [Option<Vec<u8>>; 2] {
        ["staff.json", "enroll.json"].map(|f| fs::read(self.data.join(f)).ok())
    }
    fn remote(&self) -> RemoteAdmin {
        let ra = RemoteAdmin::with_key(self.pa.clone(), self.mak_a.clone(), self.org_fp.clone());
        ra.verify_code(&self.code()).unwrap();
        ra
    }
}

fn imp_req(request_id: &str, run_id: &str, code: &str, names: &[String]) -> Request {
    Request::AdminStaffImport {
        request_id: request_id.into(),
        run_id: run_id.into(),
        totp_code: code.into(),
        hours: 24,
        names: names.to_vec(),
    }
}

fn names(prefix: &str, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{prefix} {i:03}")).collect()
}

fn csv_of(names: &[String]) -> Vec<u8> {
    let mut s = String::from("name\r\n");
    for n in names {
        s.push_str(n);
        s.push_str("\r\n");
    }
    s.into_bytes()
}

/// Egy importköteg egy kapcsolaton: siker esetén a válasz, hibánál a hibakód.
fn import(conn: &mut Conn, req: Request) -> std::result::Result<AdminImportBody, String> {
    admin_body(conn, req, &[]).map(parse)
}

#[test]
fn remote_import_gate_run_window_idempotency_names_and_day_limit() {
    let e = import_env();
    let data = e.data.clone();
    assert!(Conn::open(&e.env.addr(), &e.env.pins()).unwrap().server_caps().unwrap().iter().any(|c| c == CAP_STAFF_IMPORT));
    let before = e.files();
    let two = names("Új", 2);

    // ── nem admin, TOTP-munkamenet nélküli admin: unauthorized; semmi nem íródik ──
    let mut ib = with_ticket(&e.pb, &e.mak_b, &e.tb);
    assert_eq!(import(&mut ib.conn, imp_req(&rid(), &rid(), &e.code(), &two)).unwrap_err(), E_UNAUTHORIZED);
    srv_state_clear(&e.env);
    let mut bare = Inbox::open_with(e.pa.clone(), &e.mak_a).unwrap();
    assert_eq!(import(&mut bare.conn, imp_req(&rid(), &rid(), &e.code(), &two)).unwrap_err(), E_UNAUTHORIZED);
    srv_state_clear(&e.env);

    // ── admin munkamenettel, de kód nélkül: a munkamenet friss (S) ablaka NEM elég ──
    let mut ia = e.admin_conn();
    let fresh = ia.conn.call(&Request::TotpVerify { code: e.code() }).unwrap();
    assert!(fresh.ok, "the S window is open now");
    let run = rid();
    assert_eq!(import(&mut ia.conn, imp_req(&rid(), &run, "", &two)).unwrap_err(), E_TOTP_REQUIRED);
    // rossz és lejárt kód
    let wrong = wrong_code(&e.sa);
    assert_eq!(import(&mut ia.conn, imp_req(&rid(), &run, &wrong, &two)).unwrap_err(), E_UNAUTHORIZED);
    srv_state_clear(&e.env);
    let mut ia = e.admin_conn();
    rewind_totp(&data, &e.anna);
    let old = code_at(&e.sa, crate::totp::step_of(now_secs()) - 20);
    assert_eq!(import(&mut ia.conn, imp_req(&rid(), &run, &old, &two)).unwrap_err(), E_UNAUTHORIZED);
    srv_state_clear(&e.env);
    assert_eq!(e.files(), before);
    let mut ia = e.admin_conn();

    // ── új kód: a futás megnyílik; a következő köteg kód nélkül megy ──
    let r1 = rid();
    let req1 = imp_req(&r1, &run, &e.code(), &two);
    let b1 = import(&mut ia.conn, req1.clone()).unwrap();
    assert_eq!((b1.rows.len(), b1.run_rows, b1.run_codes, b1.day_rows_left), (2, 2, 2, 498));
    assert!(b1.window_until > now_secs() && b1.window_until <= now_secs() + 300);
    for r in &b1.rows {
        assert!(r.code.as_deref().unwrap().starts_with(SERVER_CODE_PREFIX) && r.expires_unix.unwrap() > now_secs());
        let s = staff::find_staff(&data, &r.name).unwrap();
        assert_eq!(s.id, r.staff_id);
        assert!(!s.admin, "an import never makes admins");
    }
    let b2 = import(&mut ia.conn, imp_req(&rid(), &run, "", &names("Második", 3))).unwrap();
    assert_eq!((b2.run_rows, b2.run_codes), (5, 5));
    // egy másik futás kód nélkül nem indulhat
    assert_eq!(import(&mut ia.conn, imp_req(&rid(), &rid(), "", &names("Más", 1))).unwrap_err(), E_TOTP_REQUIRED);

    // ── idempotencia: ugyanaz a kérés ugyanazt a választ (ugyanazokat a kódokat) kapja, kétszer nem fut ──
    let n = e.staff_count();
    let again = import(&mut ia.conn, req1.clone()).unwrap();
    assert_eq!(again, b1);
    assert_eq!(e.staff_count(), n);
    // a tárolt válasz kód nélkül is visszajön (a folytatás így kéri újra), az ablak lejárta után is
    e.st().import_expire_windows();
    assert_eq!(import(&mut ia.conn, imp_req(&r1, &run, "", &two)).unwrap(), b1);
    assert_eq!(import(&mut ia.conn, imp_req(&r1, &run, "", &names("Másik", 2))).unwrap_err(), E_ADMIN_REUSED);

    // ── lejárt ablak: kód nélkül totp_required, új kóddal újranyílik, a futás számlálói maradnak ──
    assert_eq!(import(&mut ia.conn, imp_req(&rid(), &run, "", &names("Késő", 1))).unwrap_err(), E_TOTP_REQUIRED);
    let b3 = import(&mut ia.conn, imp_req(&rid(), &run, &e.code(), &names("Késő", 1))).unwrap();
    assert_eq!((b3.run_rows, b3.run_codes), (6, 6));

    // ── hibás és ismétlődő nevek (ugyanaz az ellenőrzés, mint helyben), túl nagy köteg, meglévő név ──
    let before = e.files();
    for bad in [
        vec!["Tab\tTamás".to_string()],
        vec!["Kis Pál".into(), "KIS PÁL".into()],
        vec!["".into()],
        vec!["Rejt\u{202E}ett".into()],
        vec!["x".repeat(65)],
        names("Sok", MAX_IMPORT_NAMES + 1),
        vec![],
    ] {
        assert_eq!(import(&mut ia.conn, imp_req(&rid(), &run, "", &bad)).unwrap_err(), E_BAD_REQUEST, "{bad:?}");
    }
    let mixed = vec!["Teljesen Új".to_string(), "kiss anna".to_string()];
    assert_eq!(import(&mut ia.conn, imp_req(&rid(), &run, "", &mixed)).unwrap_err(), E_ADMIN_EXISTS);
    assert!(staff::find_staff(&data, "Teljesen Új").is_err(), "all or nothing within a batch");
    // rossz futásazonosító, rossz óraszám
    assert_eq!(import(&mut ia.conn, imp_req(&rid(), "nem-hex", "", &names("X", 1))).unwrap_err(), E_BAD_REQUEST);
    let mut long = imp_req(&rid(), &run, "", &names("Y", 1));
    if let Request::AdminStaffImport { hours, .. } = &mut long {
        *hours = 721;
    }
    assert_eq!(import(&mut ia.conn, long).unwrap_err(), E_BAD_REQUEST);
    assert_eq!(e.files(), before);

    // ── 24 órás korlát: 500 sor; az 501. sor elutasítva, és semmi nem íródik ──
    e.st().import_day_preset(490);
    assert_eq!(import(&mut ia.conn, imp_req(&rid(), &run, "", &names("Nap", 11))).unwrap_err(), E_ADMIN_IMPORT_LIMIT);
    assert_eq!(e.files(), before);
    let last = import(&mut ia.conn, imp_req(&rid(), &run, "", &names("Nap", 10))).unwrap();
    assert_eq!(last.day_rows_left, 0);
    assert_eq!(import(&mut ia.conn, imp_req(&rid(), &run, "", &names("Ötszázegyedik", 1))).unwrap_err(), E_ADMIN_IMPORT_LIMIT);
    let text = format!("{:#}", check_ok(Response::err(E_ADMIN_IMPORT_LIMIT)).unwrap_err());
    assert!(text.contains("500") && text.contains("staff import"), "{text}");

    // ── a névtelen számláló: van `staff_import`, de név és kód nincs a fájlban ──
    let c = sadmin::admin_counters(&data);
    let op = c.ops.get("staff_import").unwrap();
    assert!(op.ok == 4 && op.denied >= 5, "{op:?}");
    let raw = fs::read_to_string(data.join("admin-counters.json")).unwrap();
    assert!(!raw.contains("Új") && !raw.contains("2bsrv") && !raw.contains(&e.anna), "{raw}");
}

#[test]
fn remote_import_code_limit_per_run_staff_limit_parallel_and_purge() {
    let e = import_env();
    let data = e.data.clone();
    let mut ia = e.admin_conn();

    // ── futásonként legfeljebb 256 kód, a szerveren kényszerítve: a 257. sor kód nélkül ──
    let run = rid();
    let all = names("Futás", 257);
    let mut codes = 0;
    let mut last_body = None;
    for (i, chunk) in all.chunks(MAX_IMPORT_NAMES).enumerate() {
        let code = if i == 0 { e.code() } else { String::new() };
        let b = import(&mut ia.conn, imp_req(&rid(), &run, &code, chunk)).unwrap();
        codes += b.rows.iter().filter(|r| r.code.is_some()).count();
        last_body = Some(b);
    }
    let last = last_body.unwrap();
    assert_eq!((codes, last.run_codes, last.run_rows), (256, 256, 257));
    let r257 = last.rows.last().unwrap();
    assert_eq!((r257.name.as_str(), r257.code.as_ref(), r257.expires_unix), ("Futás 256", None, None));
    // a globális 256-os korlát felszabadul (a kódok lejárnak), a futás korlátja marad
    let p = data.join("enroll.json");
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    for t in v["tokens"].as_array_mut().unwrap() {
        t["expires_unix"] = 1.into();
    }
    fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    let b = import(&mut ia.conn, imp_req(&rid(), &run, "", &names("Után", 3))).unwrap();
    assert!(b.rows.iter().all(|r| r.code.is_none()), "the run's 256 codes are used up");
    // új futás, új kóddal: van kód
    let b = import(&mut ia.conn, imp_req(&rid(), &rid(), &e.code(), &names("Újfutás", 2))).unwrap();
    assert!(b.rows.iter().all(|r| r.code.is_some()));

    // ── párhuzamos kötegek ugyanabban a futásban: a futás korlátja egyben marad, minden sor egyszer ──
    let run2 = rid();
    import(&mut ia.conn, imp_req(&rid(), &run2, &e.code(), &names("Előtte", 1))).unwrap();
    e.st().import_run_preset_codes(&run2, 250);
    // a futásban 250 kód; két párhuzamos 5-ös köteg: összesen 6 kód fér még bele
    let handles: Vec<_> = ["Párh A", "Párh B"]
        .into_iter()
        .map(|p| {
            let (pa, mak, ta, run2) = (e.pa.clone(), e.mak_a.clone(), e.ta.clone(), run2.clone());
            std::thread::spawn(move || {
                let mut c = with_ticket(&pa, &mak, &ta);
                import(&mut c.conn, imp_req(&rid(), &run2, "", &names(p, 5))).unwrap()
            })
        })
        .collect();
    let bodies: Vec<AdminImportBody> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let par_codes: usize = bodies.iter().map(|b| b.rows.iter().filter(|r| r.code.is_some()).count()).sum();
    assert_eq!(par_codes, 6);
    assert_eq!(bodies.iter().map(|b| b.run_codes).max(), Some(256));
    // ugyanaz a request_id párhuzamosan: egyszer fut le
    let n = e.staff_count();
    let same = imp_req(&rid(), &run2, "", &names("Ugyanaz", 4));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let (pa, mak, ta, req) = (e.pa.clone(), e.mak_a.clone(), e.ta.clone(), same.clone());
            std::thread::spawn(move || {
                let mut c = with_ticket(&pa, &mak, &ta);
                import(&mut c.conn, req)
            })
        })
        .collect();
    let outs: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(outs.iter().any(|o| o.is_ok()), "{outs:?}");
    assert!(outs.iter().all(|o| o.is_ok() || o.as_ref().unwrap_err() == E_ADMIN_REUSED), "{outs:?}");
    assert_eq!(e.staff_count(), n + 4);

    // ── MAX_STAFF: a köteg egésze elutasítva ──
    let n = e.staff_count();
    let fill = names("Helyi", staff::MAX_STAFF - n - 1);
    let out = tempfile::tempdir().unwrap();
    imp::apply_import(&data, &csv_of(&fill), 3600, &out.path().join("k.csv"), false).unwrap();
    assert_eq!(e.staff_count(), staff::MAX_STAFF - 1);
    e.st().import_day_preset(0);
    let before = e.files();
    assert_eq!(import(&mut ia.conn, imp_req(&rid(), &rid(), &e.code(), &names("Túl", 2))).unwrap_err(), E_QUOTA);
    assert_eq!(e.files(), before);

    // ── a kódokat tartalmazó tárolt válaszok csak 10 percig élnek (a szerver percenként takarít) ──
    let (_, with_reply) = e.st().idem_counts();
    assert!(with_reply > 0);
    e.st().admin_purge_after(sadmin::IDEMPOTENCY_SECS - 30);
    assert!(e.st().idem_counts().1 > 0, "not yet");
    e.st().admin_purge_after(sadmin::IDEMPOTENCY_SECS + 1);
    assert_eq!(e.st().idem_counts(), (0, 0));
}

#[test]
fn remote_import_client_driver_old_server_resume_and_skip_existing() {
    let e = import_env();
    let data = e.data.clone();
    let ra = e.remote();
    let dir = tempfile::tempdir().unwrap();
    let mut code = |_: ImportCodeReason| Some(new_code(&data, &e.anna, &e.sa));

    // ── régebbi szerver (nincs `staff-import-v1`): érthető hiba, semmi nem megy el ──
    e.st().emulate_without_caps(&[CAP_STAFF_IMPORT]);
    let out = dir.path().join("kodok.csv");
    let err = format!("{:#}", ra.import_csv(&csv_of(&names("Régi", 3)), 72, &out, false, &mut code).unwrap_err());
    assert!(err.contains("older version") && err.contains("staff import"), "{err}");
    assert!(!out.exists() && !imp::partial_path(&out).exists() && !import_journal_path(&out).exists());
    assert!(!sadmin::admin_counters(&data).ops.contains_key("staff_import"));
    e.st().emulate_without_caps(&[]);
    // amit egy régebbi szerver egy ismeretlen műveletre tesz: bontja a kapcsolatot (ezért nézzük előbb a képességet)
    let mut raw = e.admin_conn();
    write_msg(&mut raw.conn.tls, &serde_json::json!({ "op": "admin_staff_import_v9" }), &[]).unwrap();
    assert!(read_json::<_, Response>(&mut raw.conn.tls).is_err());

    // ── előnézet: hibás fájl, meglévő név: semmi nem megy el ──
    let n = e.staff_count();
    assert!(ra.import_csv(b"name,role\nX,admin\n", 72, &out, false, &mut code).is_err());
    let err = format!("{:#}", ra.import_csv("name\nKISS ANNA\nValaki\n".as_bytes(), 72, &out, false, &mut code).unwrap_err());
    assert!(err.contains("line 2") && err.contains("already exists") && err.contains("skip-existing"), "{err}");
    assert_eq!(e.staff_count(), n);
    assert!(!imp::partial_path(&out).exists() && !import_journal_path(&out).exists());

    // ── a teljes út: 120 sor, 3 köteg, a 2. előtt lejár az ablak → új kódot kér ──
    // a lejárt ablak utáni első válasz szándékosan az indító (már elhasznált) kód: `totp_code_used` → újra kér
    let asked = std::cell::Cell::new(Vec::new());
    let start_code = std::cell::RefCell::new(String::new());
    let mut code2 = |why: ImportCodeReason| {
        let mut v = asked.take();
        v.push(why);
        let again = v.len() == 2;
        asked.set(v);
        if again {
            return Some(start_code.borrow().clone());
        }
        let c = new_code(&data, &e.anna, &e.sa);
        *start_code.borrow_mut() = c.clone();
        Some(c)
    };
    let st = e.st().clone();
    *ra.hooks.before_batch.lock().unwrap() = Some(Box::new(move |i| if i == 1 { st.import_expire_windows() }));
    let r = ra.import_csv(&csv_of(&names("Távoli", 120)), 72, &out, false, &mut code2).unwrap();
    *ra.hooks.before_batch.lock().unwrap() = None;
    assert_eq!(
        asked.take(),
        vec![ImportCodeReason::Start, ImportCodeReason::WindowExpired, ImportCodeReason::CodeUsed]
    );
    assert_eq!((r.added, r.with_code), (120, 120));
    assert!(!imp::partial_path(&out).exists() && !import_journal_path(&out).exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let recs = imp::parse_csv(&fs::read(&out).unwrap()).unwrap();
    assert_eq!(recs.len(), 121);
    assert!(recs[1..].iter().all(|r| r.fields[1].starts_with(SERVER_CODE_PREFIX)));

    // ── a kódfájl írása elbukik a 2. kötegnél: a napló `pending`, a folytatás 10 percen belül ugyanazzal a
    //    request_id-vel visszakapja a kódokat (kétszer nem jön létre semmi) ──
    let out2 = dir.path().join("kodok2.csv");
    let list = names("Írás", 120);
    *ra.hooks.fail_codes_write_at.lock().unwrap() = Some(1);
    let err = format!("{:#}", ra.import_csv(&csv_of(&list), 72, &out2, false, &mut code).unwrap_err());
    *ra.hooks.fail_codes_write_at.lock().unwrap() = None;
    assert!(err.contains("Resume the import within 10 minutes"), "{err}");
    assert!(import_journal_path(&out2).exists() && imp::partial_path(&out2).exists());
    let n_after_fail = e.staff_count();
    // ugyanabba a kimenetbe új import nem indulhat, amíg a napló nyitott
    assert!(format!("{:#}", ra.import_csv(&csv_of(&list), 72, &out2, true, &mut code).unwrap_err()).contains("Resume it first"));
    let rep = ra.resume_import(&out2).unwrap();
    assert_eq!(rep.recovered, list[50..100].to_vec());
    assert!(rep.need_new_code.is_empty() && rep.not_created.is_empty());
    assert!(!rep.complete, "the third batch was never sent");
    assert_eq!(e.staff_count(), n_after_fail, "the resume created nobody twice");
    assert!(out2.exists() && !import_journal_path(&out2).exists());
    assert_eq!(imp::parse_csv(&fs::read(&out2).unwrap()).unwrap().len(), 101);
    // a maradék: skip-existing (kiírva a kihagyottak), új kódfájl
    let out3 = dir.path().join("kodok3.csv");
    let r = ra.import_csv(&csv_of(&list), 72, &out3, true, &mut code).unwrap();
    assert_eq!((r.added, r.skipped.len()), (20, 100));
    assert_eq!(r.skipped[0].to_string(), "line 2: Írás 000 (waiting for enrolment)");
    assert_eq!(e.staff_count(), n_after_fail + 20);

    // ── 10 perc után (a szerver már elfelejtette a választ): név szerint, kinek kell új kód ──
    let out4 = dir.path().join("kodok4.csv");
    let lost = names("Elveszett", 30);
    *ra.hooks.fail_codes_write_at.lock().unwrap() = Some(0);
    assert!(ra.import_csv(&csv_of(&lost), 72, &out4, false, &mut code).is_err());
    *ra.hooks.fail_codes_write_at.lock().unwrap() = None;
    let jp = import_journal_path(&out4);
    // a `pending` sor elküldési ideje legyen 11 perccel korábbi (a formátum marad)
    let aged: String = fs::read_to_string(&jp)
        .unwrap()
        .lines()
        .map(|l| {
            let mut v: serde_json::Value = serde_json::from_str(l).unwrap();
            if let Some(p) = v.get_mut("pending") {
                p["sent_unix"] = (now_secs() - 660).into();
            }
            format!("{v}\n")
        })
        .collect();
    fs::write(&jp, aged).unwrap();
    e.st().admin_purge_after(sadmin::IDEMPOTENCY_SECS + 1);
    let rep = ra.resume_import(&out4).unwrap();
    assert_eq!(rep.need_new_code, lost);
    assert!(rep.recovered.is_empty() && rep.not_created.is_empty());

    // ── egy el sem jutott köteg: a nevek nincsenek a szerveren → „not created” ──
    let out5 = dir.path().join("kodok5.csv");
    fs::write(imp::partial_path(&out5), "name,code,expires_utc,note\r\n").unwrap();
    let ghost = names("Soha", 2);
    fs::write(
        import_journal_path(&out5),
        format!(
            "{}\n{}\n",
            serde_json::json!({ "start": { "run_id": rid(), "batches": 1, "hours": 24 } }),
            serde_json::json!({ "pending": { "batch": 0, "request_id": rid(), "names": ghost, "sent_unix": now_secs() - 700 } })
        ),
    )
    .unwrap();
    let rep = ra.resume_import(&out5).unwrap();
    assert_eq!((rep.not_created, rep.complete), (ghost, false));
}

/// A futás életciklusa: a lejárt ablak után az új kód UGYANAZT a futást nyitja újra, a futás kódszámlálója
/// nem nullázódik (az állapot az új kódot túléli), egy óra tétlenségig megmarad, utána törlődik.
#[test]
fn remote_import_run_survives_a_new_code_and_keeps_its_code_count_until_an_hour_idle() {
    let e = import_env();
    let mut ia = e.admin_conn();
    let run = rid();
    let b = import(&mut ia.conn, imp_req(&rid(), &run, &e.code(), &names("Első", 1))).unwrap();
    assert_eq!((b.run_rows, b.run_codes), (1, 1));
    e.st().import_run_preset_codes(&run, 250);
    // lejár az 5 perces ablak: kód nélkül nem megy, új kóddal ugyanaz a futás nyílik újra
    e.st().import_expire_windows();
    assert_eq!(import(&mut ia.conn, imp_req(&rid(), &run, "", &names("Ablak", 1))).unwrap_err(), E_TOTP_REQUIRED);
    let b = import(&mut ia.conn, imp_req(&rid(), &run, &e.code(), &names("Újranyitva", 10))).unwrap();
    assert_eq!((b.run_rows, b.run_codes), (11, 256), "the run's counters survive the new code");
    assert_eq!(b.rows.iter().filter(|r| r.code.is_some()).count(), 6, "only 6 of the 256 codes were left");
    // fél óra tétlenség (lejárt ablak): a futás megvan, az új kód sem ad több kódot
    e.st().import_expire_windows();
    e.st().admin_purge_after(1800);
    let b = import(&mut ia.conn, imp_req(&rid(), &run, &e.code(), &names("Félóra", 2))).unwrap();
    assert_eq!((b.run_rows, b.run_codes), (13, 256));
    assert!(b.rows.iter().all(|r| r.code.is_none()));
    // egy óra tétlenség után a futás törlődik: ugyanazzal az azonosítóval új futás indul, új számlálóval
    e.st().import_expire_windows();
    e.st().admin_purge_after(3601);
    let b = import(&mut ia.conn, imp_req(&rid(), &run, &e.code(), &names("Később", 2))).unwrap();
    assert_eq!((b.run_rows, b.run_codes), (2, 2));
}

/// A `totp_code_used` (már elhasznált, de érvényes kód) nem számít hibás próbának: hatszor egymás után sem
/// zárol (a korlát 5 hiba), a hibaszámláló 0 marad, és utána egy új kód működik. A rossz kód viszont számít.
/// (A kliens ilyenkor új kódot kér: `remote_import_client_driver_old_server_resume_and_skip_existing`.)
#[test]
fn remote_import_used_code_is_not_a_failed_attempt() {
    let e = import_env();
    let fails = || -> u64 {
        let v: serde_json::Value =
            serde_json::from_slice(&fs::read(e.data.join("totp").join(format!("{}.json", e.anna))).unwrap()).unwrap();
        v["fails"].as_u64().unwrap()
    };
    let mut ia = e.admin_conn();
    let run = rid();
    let used = e.code();
    import(&mut ia.conn, imp_req(&rid(), &run, &used, &names("Kezdet", 1))).unwrap();
    e.st().import_expire_windows();
    for _ in 0..6 {
        assert_eq!(import(&mut ia.conn, imp_req(&rid(), &run, &used, &names("Újra", 1))).unwrap_err(), E_TOTP_USED);
    }
    assert_eq!(fails(), 0);
    assert!(staff::find_staff(&e.data, "Újra 000").is_err());
    let b = import(&mut ia.conn, imp_req(&rid(), &run, &e.code(), &names("Újra", 1))).unwrap();
    assert_eq!(b.run_rows, 2, "not locked: a new code still works");
    // összevetés: a rossz kód hibának számít
    e.st().import_expire_windows();
    assert_eq!(import(&mut ia.conn, imp_req(&rid(), &run, &wrong_code(&e.sa), &names("Rossz", 1))).unwrap_err(), E_UNAUTHORIZED);
    assert_eq!(fails(), 1);
}

/// A kódokat tartalmazó tárolt válaszokat a szerver fő ciklusa törli a lejárat után, kérés NÉLKÜL (a
/// takarítás nem egy beérkező kérésre fut). Az órát és a gyakoriságot a teszt állítja (élesben 60 s).
#[test]
fn remote_import_cached_codes_are_purged_without_traffic() {
    let e = import_env();
    let mut ia = e.admin_conn();
    import(&mut ia.conn, imp_req(&rid(), &rid(), &e.code(), &names("Gyors", 3))).unwrap();
    drop(ia);
    assert_eq!(e.st().idem_counts(), (1, 1));
    // a lejárat előtt a takarítás fut, de nem töröl
    e.st().admin_purge_simulate(sadmin::IDEMPOTENCY_SECS - 60, 20);
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(e.st().idem_counts(), (1, 1));
    // a lejárat után: semmilyen kérés nem jön, a bejegyzés mégis eltűnik
    e.st().admin_purge_simulate(sadmin::IDEMPOTENCY_SECS + 1, 20);
    let t0 = std::time::Instant::now();
    while e.st().idem_counts() != (0, 0) {
        assert!(t0.elapsed() < std::time::Duration::from_secs(5), "the background purge did not run");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    e.st().admin_purge_simulate(0, 0);
}
