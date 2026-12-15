#![no_main]
use libfuzzer_sys::fuzz_target;
use twobsecret::server::staff::{clean_name, csv_import as imp};

// 3f-1: a CSV-import bemenete egy admin által kapott (akár idegen) fájl. Semmilyen bemenettől nem pánikolhat;
// amit elfogad, az a `staff add` névszabályának megfelel, és nincs benne ismétlődés. A kimeneti mező
// visszaolvasva az eredeti szöveg (a képletes mező `'` előtaggal), és nem kezdődhet veszélyes karakterrel.
fuzz_target!(|data: &[u8]| {
    if data.len() > imp::MAX_CSV_BYTES + 1024 {
        return;
    }
    match imp::parse_staff_csv(data) {
        Ok(rows) => {
            assert!(!rows.is_empty() && rows.len() <= imp::MAX_CSV_ROWS);
            let mut seen = std::collections::HashSet::new();
            for (line, name) in &rows {
                assert!(*line >= 2);
                assert_eq!(clean_name(name).unwrap(), *name);
                assert!(seen.insert(name.to_lowercase()), "duplicate accepted: {name:?}");
            }
        }
        Err(errors) => assert!(!errors.is_empty()),
    }
    if let Ok(s) = std::str::from_utf8(data) {
        if s.len() <= 1000 {
            let f = imp::csv_out_field(s);
            let recs = imp::parse_csv(format!("x\r\n{f}\r\n").as_bytes()).expect("own output must parse");
            assert_eq!(recs.len(), 2);
            let got = &recs[1].fields[0];
            assert!(!got.starts_with(['=', '+', '-', '@', '\t', '\r']), "{got:?}");
            let want = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{s}") } else { s.to_string() };
            assert_eq!(got, &want);
        }
    }
});
