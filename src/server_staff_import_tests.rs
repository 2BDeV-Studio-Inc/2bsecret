//! 3f-1: a CSV-import tesztjei (parser, előnézet, írás, kimenet). Hálózat és kulcstár nélkül.

use super::*;

fn init_dir(tag: &str) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let data = d.path().join(tag);
    init(&data, "127.0.0.1:0", "127.0.0.1:7443", None).unwrap();
    (d, data)
}

/// A hibák sorszámai és szövegei (a teszt üzenetéhez).
fn errs(data: &[u8]) -> Vec<CsvError> {
    parse_staff_csv(data).expect_err("the file should be rejected")
}

fn has(errors: &[CsvError], line: usize, needle: &str) -> bool {
    errors.iter().any(|e| e.line == line && e.msg.contains(needle))
}

/// Bemeneti CSV a nevekből: csak RFC 4180 idézés (képlet-előtag nélkül, az csak a kimenetbe kerül).
fn names_csv(names: &[String]) -> Vec<u8> {
    let mut s = String::from("name\r\n");
    for n in names {
        if n.contains([',', '"', '\r', '\n']) {
            s.push_str(&format!("\"{}\"", n.replace('"', "\"\"")));
        } else {
            s.push_str(n);
        }
        s.push_str("\r\n");
    }
    s.into_bytes()
}

/// A lemez állapota: staff.json és enroll.json bájtra (a „semmit nem ír” tesztekhez).
fn snapshot(dir: &Path) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    (fs::read(dir.join("staff.json")).ok(), fs::read(dir.join("enroll.json")).ok())
}

#[test]
fn parser_accepts_bom_crlf_lf_and_quotes() {
    let data = "\u{FEFF}name\r\nKiss Anna\r\n\"Nagy, Béla\"\n\"Idéző \"\"Jani\"\"\"\r\n  Szóköz Szilvi  ".as_bytes();
    let rows = parse_staff_csv(data).unwrap();
    let names: Vec<&str> = rows.iter().map(|r| r.1.as_str()).collect();
    assert_eq!(names, ["Kiss Anna", "Nagy, Béla", "Idéző \"Jani\"", "Szóköz Szilvi"]);
    assert_eq!(rows.iter().map(|r| r.0).collect::<Vec<_>>(), [2, 3, 4, 5]);
    // a fejléc kis- és nagybetűje és a körülötte lévő szóköz nem számít
    assert_eq!(parse_staff_csv(b" Name \nAnna\n").unwrap(), vec![(2, "Anna".to_string())]);
}

#[test]
fn parser_rejects_malformed_csv_with_line_numbers() {
    // magányos CR, idézőjel a mező közepén, szöveg a záró idézőjel után, lezáratlan idézőjel, eltérő mezőszám
    assert!(has(&errs(b"name\rAnna\n"), 1, "carriage return"));
    assert!(has(&errs(b"name\nAn\"na\n"), 2, "quote"));
    assert!(has(&errs(b"name\n\"Anna\"x\n"), 2, "after the closing quote"));
    assert!(has(&errs("name\nAnna\n\"Béla\n".as_bytes()), 3, "not closed"));
    assert!(has(&errs("name\nAnna\nBéla,x\n".as_bytes()), 3, "2 field(s), but the header has 1"));
    // nem UTF-8 (Latin-2 „ő”): a sor is meglesz
    assert!(has(&errs(b"name\nAnna\nKov\xF5cs\n"), 3, "UTF-8"));
    // üres fájl, csak fejléc
    assert!(has(&errs(b""), 0, "empty"));
    assert!(has(&errs(b"name\r\n"), 0, "no employees"));
}

#[test]
fn columns_are_strict_and_role_is_refused() {
    assert!(has(&errs(b"email\nanna@x\n"), 1, "unknown column `email`"));
    assert!(has(&errs(b"email\nanna@x\n"), 1, "`name` is missing"));
    assert!(has(&errs(b"name,email\nAnna,a@x\n"), 1, "unknown column `email`"));
    let e = errs(b"name,role\nAnna,admin\n");
    assert!(has(&e, 1, "`role` is not allowed"), "{e:?}");
    assert!(has(&errs(b"name,name\nAnna,Anna\n"), 1, "appears twice"));
    assert!(has(&errs(b"name,\nAnna,\n"), 1, "column 2 has no name"));
    // pontosvessző nem elválasztó: a fejléc egyetlen, ismeretlen oszlop
    assert!(has(&errs(b"name;group\nAnna;HR\n"), 1, "unknown column"));
}

#[test]
fn names_are_checked_and_every_error_is_listed() {
    let long = "x".repeat(65);
    let data = format!(
        "name\n\
         Kiss Anna\n\
         \n\
         {long}\n\
         \"Tab\tTamás\"\n\
         \"Két\nsor\"\n\
         Rejtett\u{202E}név\n\
         KISS ANNA\n\
         {ok64}\n",
        ok64 = "y".repeat(64)
    );
    let e = errs(data.as_bytes());
    assert!(has(&e, 3, "empty name"), "{e:?}");
    assert!(has(&e, 4, "too long (65 characters"), "{e:?}");
    assert!(has(&e, 5, "control character"), "{e:?}");
    assert!(has(&e, 6, "control character"), "{e:?}");
    // a kétsoros idézett mező után a sorszám a fizikai sort követi
    assert!(has(&e, 8, "invisible formatting"), "{e:?}");
    assert!(has(&e, 9, "duplicate of line 2"), "{e:?}");
    assert_eq!(e.len(), 6, "{e:?}");
}

#[test]
fn size_and_row_limits() {
    let rows: Vec<String> = (0..MAX_CSV_ROWS).map(|i| format!("Dolgozó {i}")).collect();
    assert_eq!(parse_staff_csv(&names_csv(&rows)).unwrap().len(), MAX_CSV_ROWS);
    let mut more = rows.clone();
    more.push("Még Egy".into());
    assert!(has(&errs(&names_csv(&more)), 0, "More than 1000 rows"));
    let mut big = b"name\n".to_vec();
    big.resize(MAX_CSV_BYTES + 1, b' ');
    assert!(has(&errs(&big), 0, "too large"));
    let mut field = b"name\n".to_vec();
    field.extend(std::iter::repeat_n(b'z', MAX_FIELD_BYTES + 1));
    assert!(has(&errs(&field), 2, "longer than"));
}

#[test]
fn output_fields_defuse_formulas() {
    assert_eq!(csv_out_field("Kiss Anna"), "Kiss Anna");
    assert_eq!(csv_out_field("=1+1"), "\"'=1+1\"");
    assert_eq!(csv_out_field("+36"), "\"'+36\"");
    assert_eq!(csv_out_field("-2"), "\"'-2\"");
    assert_eq!(csv_out_field("@SUM(A1)"), "\"'@SUM(A1)\"");
    assert_eq!(csv_out_field("\tx"), "\"'\tx\"");
    assert_eq!(csv_out_field("\rx"), "\"'\rx\"");
    assert_eq!(csv_out_field("Nagy, \"Béla\""), "\"Nagy, \"\"Béla\"\"\"");
    assert_eq!(csv_out_field("=a,\"b\""), "\"'=a,\"\"b\"\"\"");
    // a kimenet visszaolvasva az eredeti szöveg (képletes mezőnél a ' előtaggal)
    for s in ["=cmd|' /C calc'!A0", "Nagy, \"Béla\"", "a\r\nb", "-", ""] {
        let recs = parse_csv(format!("x\r\n{}\r\n", csv_out_field(s)).as_bytes()).unwrap();
        let got = &recs[1].fields[0];
        let want = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{s}") } else { s.to_string() };
        assert_eq!(got, &want);
    }
}

#[test]
fn utc_strings() {
    assert_eq!(utc_string(0), "1970-01-01 00:00 UTC");
    assert_eq!(utc_string(951_782_400), "2000-02-29 00:00 UTC");
    assert_eq!(utc_string(1_800_000_000), "2027-01-15 08:00 UTC");
    assert_eq!(utc_string(4_102_444_799), "2099-12-31 23:59 UTC");
}

#[test]
fn import_writes_members_codes_and_a_private_file() {
    let (d, data) = init_dir("ok");
    let out = d.path().join("kodok.csv");
    let names: Vec<String> =
        ["Kiss Anna", "=HYPERLINK(\"http://x\")", "+36 1 234", "-Mínusz", "@Kukac", "Kovács, \"Öcsi\""]
            .iter()
            .map(|s| s.to_string())
            .collect();
    let csv = names_csv(&names);
    let plan = plan_import(&data, &csv).unwrap();
    assert!(plan.errors.is_empty(), "{:?}", plan.errors);
    assert_eq!((plan.rows.len(), plan.with_code, plan.without_code()), (6, 6, 0));
    // a száraz futás nem ír semmit
    assert_eq!(snapshot(&data).0, None);

    let r = apply_import(&data, &csv, 3600, &out).unwrap();
    assert_eq!((r.added, r.with_code), (6, 6));
    assert!(!partial_path(&out).exists(), "the .partial file must be gone after success");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // mindenki member, kód csak hash-ként van a lemezen
    let sf = load_staff(&data);
    assert_eq!(sf.staff.len(), 6);
    assert!(sf.staff.iter().all(|s| s.role == ROLE_MEMBER && !s.disabled));
    let ef = load_enroll(&data);
    assert_eq!(ef.tokens.len(), 6);
    assert!(ef.tokens.iter().all(|t| sf.staff.iter().any(|s| Some(&s.id) == t.staff_id.as_ref())));
    let raw_enroll = fs::read_to_string(data.join("enroll.json")).unwrap();

    // a kimenet: fejléc + 6 sor, képletes nevek ' előtaggal, egy mező sem kezdődik veszélyes karakterrel
    let text = fs::read_to_string(&out).unwrap();
    let recs = parse_csv(text.as_bytes()).unwrap();
    assert_eq!(recs[0].fields, ["name", "code", "expires_utc", "note"]);
    assert_eq!(recs.len(), 7);
    for (rec, name) in recs[1..].iter().zip(&names) {
        let f = &rec.fields;
        assert!(f.iter().all(|x| !x.starts_with(['=', '+', '-', '@', '\t', '\r'])), "{f:?}");
        let want = if name.starts_with(['=', '+', '-', '@']) { format!("'{name}") } else { name.clone() };
        assert_eq!(f[0], want);
        assert!(f[1].starts_with(crate::proto::SERVER_CODE_PREFIX), "{f:?}");
        assert!(f[2].ends_with(" UTC"));
        assert!(!raw_enroll.contains(&f[1][crate::proto::SERVER_CODE_PREFIX.len()..]));
        // a kód a dolgozóhoz kötött, beváltható
        let c = crate::proto::ServerCode::decode(&f[1]).unwrap();
        let tok = crate::proto::decode_b64url(&c.enroll_token_b64, 32).unwrap();
        let h = hex_encode(&token_hash(&tok.try_into().unwrap()));
        let id = &sf.staff.iter().find(|s| s.name == *name).unwrap().id;
        assert!(ef.tokens.iter().any(|t| t.hash_hex == h && t.staff_id.as_deref() == Some(id.as_str())));
    }
    assert!(list_staff(&data).unwrap().iter().all(|s| s.status() == "waiting for enrolment"));
}

#[test]
fn second_run_with_the_same_file_creates_no_duplicates() {
    let (d, data) = init_dir("idem");
    let csv = b"name\nKiss Anna\nNagy B\xC3\xA9la\n";
    apply_import(&data, csv, 3600, &d.path().join("a.csv")).unwrap();
    let before = snapshot(&data);
    let plan = plan_import(&data, csv).unwrap();
    assert!(has(&plan.errors, 2, "already exists") && has(&plan.errors, 3, "already exists"), "{:?}", plan.errors);
    let e = apply_import(&data, csv, 3600, &d.path().join("b.csv")).unwrap_err();
    assert!(format!("{e:#}").contains("Nothing was imported"), "{e:#}");
    assert_eq!(snapshot(&data), before);
    assert!(!d.path().join("b.csv").exists() && !partial_path(&d.path().join("b.csv")).exists());
    // kis- és nagybetű sem számít a meglévőkkel szemben
    assert!(has(&plan_import(&data, b"name\nKISS ANNA\n").unwrap().errors, 2, "\"Kiss Anna\" already exists"));
    assert_eq!(list_staff(&data).unwrap().len(), 2);
}

#[test]
fn a_bad_file_writes_nothing() {
    let (d, data) = init_dir("bad");
    add_staff(&data, "Régi Rudi", 3600).unwrap();
    let before = snapshot(&data);
    let out = d.path().join("k.csv");
    // 120 jó sor, egy hibás a végén: egyetlen köteg sem íródhat
    let mut names: Vec<String> = (0..120).map(|i| format!("Új {i}")).collect();
    names.push("Régi Rudi".into());
    for csv in [names_csv(&names), b"name\nAnna\n\"Tab\tTamas\"\n".to_vec(), b"name,role\nAnna,admin\n".to_vec()] {
        assert!(apply_import(&data, &csv, 3600, &out).is_err());
        assert_eq!(snapshot(&data), before);
        assert!(!out.exists() && !partial_path(&out).exists());
    }
}

#[test]
fn existing_output_is_never_overwritten() {
    let (d, data) = init_dir("excl");
    let out = d.path().join("k.csv");
    fs::write(&out, "régi tartalom").unwrap();
    let before = snapshot(&data);
    let e = apply_import(&data, b"name\nAnna\n", 3600, &out).unwrap_err();
    assert!(format!("{e:#}").contains("not overwritten"), "{e:#}");
    assert_eq!(fs::read_to_string(&out).unwrap(), "régi tartalom");
    assert_eq!(snapshot(&data), before);
    // egy előző, félbemaradt import .partial fájlja sem íródik felül
    let out2 = d.path().join("k2.csv");
    fs::write(partial_path(&out2), "félbemaradt").unwrap();
    assert!(apply_import(&data, b"name\nAnna\n", 3600, &out2).is_err());
    assert_eq!(fs::read_to_string(partial_path(&out2)).unwrap(), "félbemaradt");
    assert_eq!(snapshot(&data), before);
    // szimbolikus linket sem követ
    #[cfg(unix)]
    {
        let target = d.path().join("cel.txt");
        let out3 = d.path().join("k3.csv");
        std::os::unix::fs::symlink(&target, partial_path(&out3)).unwrap();
        assert!(apply_import(&data, b"name\nAnna\n", 3600, &out3).is_err());
        assert!(!target.exists());
    }
}

#[test]
fn at_most_256_open_codes_the_rest_without_code() {
    let (d, data) = init_dir("256");
    let names: Vec<String> = (1..=257).map(|i| format!("Dolgozó {i:03}")).collect();
    let csv = names_csv(&names);
    let plan = plan_import(&data, &csv).unwrap();
    assert_eq!((plan.with_code, plan.without_code()), (256, 1));
    let out = d.path().join("k.csv");
    let r = apply_import(&data, &csv, 3600, &out).unwrap();
    assert_eq!((r.added, r.with_code), (257, 256));
    let recs = parse_csv(&fs::read(&out).unwrap()).unwrap();
    assert_eq!(recs.len(), 258);
    assert!(recs[1..257].iter().all(|r| r.fields[1].starts_with(crate::proto::SERVER_CODE_PREFIX)));
    let last = &recs[257].fields;
    assert_eq!(last[0], "Dolgozó 257");
    assert_eq!((last[1].as_str(), last[2].as_str()), ("", ""));
    assert!(last[3].contains("staff code"));
    assert_eq!(load_enroll(&data).tokens.len(), 256);
    assert_eq!(list_staff(&data).unwrap().iter().filter(|s| s.status() == "no valid code").count(), 1);
    // most egyetlen szabad hely sincs: a következő import mindenkit kód nélkül vesz fel
    let r2 = apply_import(&data, "name\nKései Kata\n".as_bytes(), 3600, &d.path().join("k2.csv")).unwrap();
    assert_eq!((r2.added, r2.with_code), (1, 0));
    // a lejárt kód helye felszabadul (ugyanaz a szabály, mint a `staff code`-nál)
    let mut ef = load_enroll(&data);
    ef.tokens[0].expires_unix = 1;
    save_enroll(&data, &ef).unwrap();
    assert_eq!(plan_import(&data, b"name\nX\n").unwrap().with_code, 1);
}

#[test]
fn open_codes_already_in_use_reduce_the_import_codes() {
    let (_d, data) = init_dir("open");
    for i in 0..3 {
        add_staff(&data, &format!("Meglévő {i}"), 3600).unwrap();
    }
    let names: Vec<String> = (0..256).map(|i| format!("Új {i}")).collect();
    let plan = plan_import(&data, &names_csv(&names)).unwrap();
    assert_eq!((plan.existing, plan.with_code, plan.without_code()), (3, 253, 3));
}

#[test]
fn staff_limit_is_checked_before_writing() {
    let (d, data) = init_dir("max");
    add_staff(&data, "Első", 3600).unwrap();
    let names: Vec<String> = (0..MAX_STAFF).map(|i| format!("N{i}")).collect();
    let plan = plan_import(&data, &names_csv(&names)).unwrap();
    assert!(has(&plan.errors, 0, "(1 too many)"), "{:?}", plan.errors);
    let before = snapshot(&data);
    assert!(apply_import(&data, &names_csv(&names), 3600, &d.path().join("k.csv")).is_err());
    assert_eq!(snapshot(&data), before);
}

#[test]
fn a_batch_is_all_or_nothing() {
    let (_d, data) = init_dir("batch");
    add_staff(&data, "Ütköző Ödön", 3600).unwrap();
    let before = snapshot(&data);
    // a köteg ellenőrzése után derül ki az ütközés (pl. közben valaki felvette): a köteg egésze elmarad
    let batch = vec![(2, "Új Ubul".to_string()), (3, "ütköző ödön".to_string())];
    let e = apply_batch(&data, &batch, 3600).unwrap_err();
    assert!(format!("{e:#}").contains("line 3"), "{e:#}");
    assert_eq!(snapshot(&data), before);
    // egy jó köteg egyben megy
    let ok: Vec<(usize, String)> = (0..BATCH_ROWS).map(|i| (i + 2, format!("K{i}"))).collect();
    assert_eq!(apply_batch(&data, &ok, 3600).unwrap().len(), BATCH_ROWS);
    assert_eq!(list_staff(&data).unwrap().len(), 1 + BATCH_ROWS);
}

#[test]
fn many_rows_go_in_batches_of_fifty() {
    let (d, data) = init_dir("many");
    let names: Vec<String> = (0..123).map(|i| format!("Sok {i}")).collect();
    let r = apply_import(&data, &names_csv(&names), 3600, &d.path().join("k.csv")).unwrap();
    assert_eq!((r.added, r.with_code), (123, 123));
    assert_eq!(list_staff(&data).unwrap().len(), 123);
    // a zár minden köteg után felszabadult
    assert!(!data.join(LOCK_FILE).exists());
}
