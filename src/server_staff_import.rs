//! 3f-1: dolgozók tömeges felvétele CSV-fájlból, helyben (CLI `staff import`), hálózat nélkül.
//!
//! A `server::staff` gyermekmodulja, ezért eléri a nyilvántartás privát elemeit.
//!
//! Szabályok (a tulajdonos döntései, 2026-12-15):
//! * A bemenet szigorú CSV (RFC 4180): UTF-8, vessző az elválasztó, idézőjeles mezők `""`-vel; a BOM és a CRLF/LF
//!   sorvég elfogadott. Egyetlen oszlop van, a `name`; a szerepkör CSV-ből NEM állítható (mindenki `member`),
//!   más oszlop hiba. Felső korlát: [`MAX_CSV_BYTES`] és [`MAX_CSV_ROWS`].
//! * Az ellenőrzés a teljes fájlra fut, írás előtt: ha bármi hibás, semmi nem íródik (a kódfájl sem jön létre).
//! * Az írás [`BATCH_ROWS`] soros kötegekben történik, kötegenként egy `admin.lock` alatt, kötegen belül mindent
//!   vagy semmit. A zárat így rövid ideig fogja (a futó szerver beléptetései sem várnak sokat, és a 20 mp-es
//!   „megragadt zár” határt sem érjük el). Minden köteg előtt újra ellenőriz, mert közben változhatott az állapot.
//! * Kódok (f1 = (i)): legfeljebb annyi, amennyi a 256 nyitott kódból még szabad; a többi dolgozó kód nélkül jön
//!   létre, és később a `staff code`-dal kap kódot.
//! * A kódfájl: `<FILE>.partial`, 0600, `create_new` (O_EXCL); kötegenként azonnal bekerülnek a kódok (`fsync`).
//!   Siker után a végleges néven jelenik meg (hard link, ami meglévő fájlt nem ír felül), a `.partial` törlődik.
//! * A kimenet képletbefecskendezés ellen védett ([`csv_out_field`]).

use super::*;

/// A bemeneti fájl felső korlátja (1 MiB). Egy legális sor legfeljebb kb. 260 bájt (64 karakter × 4 bájt,
/// idézőjelek, sorvég), 1000 sor tehát kb. 260 KiB; a négyszeres tartalék a szóközös/idézőjeles exportoknak jut.
pub const MAX_CSV_BYTES: usize = 1 << 20;
/// Legfeljebb ennyi adatsor (a fejlécen kívül). A `MAX_STAFF` (500) fölött is beolvassuk, hogy az előnézet
/// megmondhassa, mennyivel több, de ilyenkor semmi nem jön létre.
pub const MAX_CSV_ROWS: usize = 1000;
/// Egy köteg legfeljebb ennyi sor (egy `admin.lock` alatt, mindent vagy semmit).
pub const BATCH_ROWS: usize = crate::proto::MAX_IMPORT_NAMES;
/// Egy nyers mező felső korlátja bájtban (a név 64 karakteres korlátja ezen belül külön hiba).
const MAX_FIELD_BYTES: usize = 1024;
/// A kimenet oszlopai.
pub(crate) const OUT_HEADER: &str = "name,code,expires_utc,note";
/// A meglévők kihagyásának jelölőnégyzete a két admin panelen (a CLI-ben `--skip-existing`). Soha nem alapból.
pub const PANEL_SKIP_LABEL: &str = "Skip employees who already exist (they are listed)";
/// A kód nélküli sor megjegyzése a kódfájlban.
pub(crate) const NO_CODE_NOTE: &str = "no code yet (256 open codes): issue one later with `staff code`";

/// Egy hiba a bemenetben; a `line` a fizikai sor (1 = fejléc), 0 = a fájl egésze.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsvError {
    pub line: usize,
    pub msg: String,
}

impl std::fmt::Display for CsvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.line == 0 {
            write!(f, "{}", self.msg)
        } else {
            write!(f, "line {}: {}", self.line, self.msg)
        }
    }
}

fn err(line: usize, msg: impl Into<String>) -> CsvError {
    CsvError { line, msg: msg.into() }
}

/// Egy CSV-rekord és a sor, ahol kezdődik.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsvRecord {
    pub line: usize,
    pub fields: Vec<String>,
}

// ───────────────────────── Parser (RFC 4180, szigorú) ─────────────────────────

/// Szigorú RFC 4180 parser: vessző elválasztó, idézőjeles mezők (`""` = idézőjel, a mezőben sorvég is lehet),
/// CRLF vagy LF sorvég, a fájl elején BOM. Hiba: nem UTF-8, magányos CR, idézőjel nem idézett mezőben, szöveg a
/// záró idézőjel után, lezáratlan idézőjel, eltérő mezőszám, túl nagy fájl / túl sok sor / túl hosszú mező.
/// Az utolsó sor végén a sorvég elhagyható; minden más üres sor egy üres mezős rekord.
pub fn parse_csv(data: &[u8]) -> std::result::Result<Vec<CsvRecord>, CsvError> {
    if data.len() > MAX_CSV_BYTES {
        return Err(err(0, format!("The file is too large ({} bytes, limit {MAX_CSV_BYTES})", data.len())));
    }
    let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    let text = std::str::from_utf8(data).map_err(|e| {
        let line = 1 + data[..e.valid_up_to()].iter().filter(|&&b| b == b'\n').count();
        err(line, "not valid UTF-8 (save the file as UTF-8 CSV)")
    })?;
    let mut out: Vec<CsvRecord> = Vec::new();
    let mut fields: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut line = 1usize;
    let mut rec_line = 1usize;
    // A mező állapota: még nem kezdődött el / nem idézett / idézett (nyitva) / idézett (lezárva).
    #[derive(PartialEq)]
    enum St {
        Start,
        Plain,
        Quoted,
        Closed,
    }
    let mut st = St::Start;
    let mut chars = text.chars().peekable();
    let push_field = |fields: &mut Vec<String>, field: &mut String, line: usize| {
        if field.len() > MAX_FIELD_BYTES {
            return Err(err(line, format!("a field is longer than {MAX_FIELD_BYTES} bytes")));
        }
        fields.push(std::mem::take(field));
        Ok(())
    };
    let mut end_record = |fields: &mut Vec<String>, rec_line: usize| -> std::result::Result<(), CsvError> {
        if out.len() > MAX_CSV_ROWS {
            return Err(err(0, format!("More than {MAX_CSV_ROWS} rows; split the file")));
        }
        if let Some(first) = out.first() {
            if fields.len() != first.fields.len() {
                return Err(err(
                    rec_line,
                    format!("{} field(s), but the header has {}", fields.len(), first.fields.len()),
                ));
            }
        }
        out.push(CsvRecord { line: rec_line, fields: std::mem::take(fields) });
        Ok(())
    };
    while let Some(c) = chars.next() {
        if field.len() > MAX_FIELD_BYTES {
            return Err(err(rec_line, format!("a field is longer than {MAX_FIELD_BYTES} bytes")));
        }
        match st {
            St::Quoted => {
                if c == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        field.push('"');
                    } else {
                        st = St::Closed;
                    }
                } else {
                    if c == '\n' {
                        line += 1;
                    }
                    field.push(c);
                }
            }
            _ => match c {
                ',' => {
                    push_field(&mut fields, &mut field, rec_line)?;
                    st = St::Start;
                }
                '\r' | '\n' => {
                    if c == '\r' && chars.next() != Some('\n') {
                        return Err(err(line, "a carriage return (CR) without a line feed"));
                    }
                    push_field(&mut fields, &mut field, rec_line)?;
                    end_record(&mut fields, rec_line)?;
                    line += 1;
                    rec_line = line;
                    st = St::Start;
                }
                '"' if st == St::Start => st = St::Quoted,
                '"' => return Err(err(line, "a quote (\") inside a field that does not start with a quote")),
                _ if st == St::Closed => {
                    return Err(err(line, "text after the closing quote (\") of a field"));
                }
                _ => {
                    field.push(c);
                    st = St::Plain;
                }
            },
        }
    }
    if st == St::Quoted {
        return Err(err(rec_line, "a quoted field is not closed (missing \")"));
    }
    // Az utolsó rekord, ha nincs utána sorvég (üres fájl, vagy sorvégre végződő fájl: nincs).
    if st != St::Start || !fields.is_empty() {
        push_field(&mut fields, &mut field, rec_line)?;
        end_record(&mut fields, rec_line)?;
    }
    Ok(out)
}

// ───────────────────────── Nevek ─────────────────────────

/// Láthatatlan formázó karakterek (irányváltók, nulla szélességű jelek, lágy kötőjel, BOM): a `staff add`
/// `clean_name`-je ezeket még átengedi, az import nem (egy CSV-ben ezek jellemzően hamisításra vagy hibára utalnak).
fn is_invisible_format(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}')
}

/// Egy név ellenőrzése: a `staff add` szabálya (1–64 karakter a szélek levágása után, nincs vezérlőkarakter),
/// és nincs láthatatlan formázó karakter. A hibaszöveg rövid, a sorszámot a hívó teszi elé.
fn import_name(raw: &str) -> std::result::Result<String, String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err("empty name".into());
    }
    let n = name.chars().count();
    if n > 64 {
        return Err(format!("the name is too long ({n} characters, limit 64)"));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err("the name contains a control character (tab, line break, …)".into());
    }
    if name.chars().any(is_invisible_format) {
        return Err("the name contains an invisible formatting character (e.g. a direction mark)".into());
    }
    // Ugyanaz a szabály, mint a `staff add`-nál (ha az valaha szigorodik, az import is követi).
    clean_name(name).map_err(|e| e.to_string())
}

/// A kis- és nagybetűre érzéketlen összevetés kulcsa (ugyanaz, mint az `add_staff` ismétlődés-ellenőrzésében).
fn name_key(name: &str) -> String {
    name.to_lowercase()
}

/// A nevek közös ellenőrzése (a CSV-import és a távoli import, 3f-2a, ugyanezt futtatja): minden név a
/// [`import_name`] szabálya szerint, és nincs ismétlődés kis- és nagybetűre érzéketlenül. A sorszám a hívóé
/// (CSV-ben a fizikai sor, egy távoli kötegben a sor 1-től számolt helye).
pub fn check_names<'a>(raw: impl IntoIterator<Item = (usize, &'a str)>) -> (Vec<(usize, String)>, Vec<CsvError>) {
    let mut errors = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut rows = Vec::new();
    for (line, field) in raw {
        match import_name(field) {
            Err(e) => errors.push(err(line, e)),
            Ok(name) => match seen.get(&name_key(&name)) {
                Some(first) => errors.push(err(
                    line,
                    format!("\"{name}\" is a duplicate of line {first} (names are compared ignoring case)"),
                )),
                None => {
                    seen.insert(name_key(&name), line);
                    rows.push((line, name));
                }
            },
        }
    }
    (rows, errors)
}

/// Egy távoli importköteg neveinek ellenőrzése a szerveren (ugyanaz a kód, mint a CSV-nél). Az üres és a
/// [`BATCH_ROWS`]-nál hosszabb köteg is hiba.
pub fn check_batch_names(names: &[String]) -> std::result::Result<Vec<(usize, String)>, Vec<CsvError>> {
    if names.is_empty() || names.len() > BATCH_ROWS {
        return Err(vec![err(0, format!("a batch has 1-{BATCH_ROWS} names"))]);
    }
    let (rows, errors) = check_names(names.iter().enumerate().map(|(i, n)| (i + 1, n.as_str())));
    if errors.is_empty() {
        Ok(rows)
    } else {
        Err(errors)
    }
}

/// A fájl ellenőrzése önmagában (a meglévő dolgozók nélkül): fejléc, nevek, ismétlődés a fájlon belül.
/// Vissza: a (sor, név) párok, vagy az összes hiba sorszámmal.
pub fn parse_staff_csv(data: &[u8]) -> std::result::Result<Vec<(usize, String)>, Vec<CsvError>> {
    let recs = parse_csv(data).map_err(|e| vec![e])?;
    let Some(header) = recs.first() else {
        return Err(vec![err(0, "The file is empty: the first line must be the header `name`")]);
    };
    let mut errors = Vec::new();
    let mut name_col = None;
    for (i, h) in header.fields.iter().enumerate() {
        let col = h.trim().to_lowercase();
        match col.as_str() {
            "name" if name_col.is_none() => name_col = Some(i),
            "name" => errors.push(err(header.line, "the column `name` appears twice")),
            "role" => errors.push(err(
                header.line,
                "the column `role` is not allowed: everyone is imported as a member; make admins one by one \
                 with `staff role NAME admin`",
            )),
            "" => errors.push(err(header.line, format!("column {} has no name", i + 1))),
            _ => errors.push(err(
                header.line,
                format!("unknown column `{}` (the only column is `name`)", h.trim().escape_debug()),
            )),
        }
    }
    let Some(col) = name_col else {
        errors.push(err(header.line, "the column `name` is missing (the first line must be the header `name`)"));
        return Err(errors);
    };
    if recs.len() == 1 {
        errors.push(err(0, "The file has no employees (only the header)"));
    }
    let (rows, name_errors) = check_names(recs[1..].iter().map(|r| (r.line, r.fields[col].as_str())));
    errors.extend(name_errors);
    if errors.is_empty() {
        Ok(rows)
    } else {
        Err(errors)
    }
}

// ───────────────────────── Előnézet (száraz futás) ─────────────────────────

/// Egy sor, amit a `--skip-existing` kihagy, mert ilyen nevű dolgozó már van; az állapotával együtt kiírjuk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedRow {
    pub line: usize,
    /// A név, ahogy a nyilvántartásban van.
    pub name: String,
    /// A dolgozó állapota (`StaffView::status`): `active`, `waiting for enrolment`, `no valid code`, `disabled`.
    pub status: &'static str,
}

impl std::fmt::Display for SkippedRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {} ({})", self.line, self.name, self.status)?;
        if self.status == "no valid code" {
            write!(f, ": give them a code with `staff code`")?;
        }
        Ok(())
    }
}

/// Az import előnézete a mostani állapothoz képest. Írni csak hibátlan tervvel lehet.
#[derive(Clone, Debug)]
pub struct ImportPlan {
    /// A felveendő dolgozók: (sor, név).
    pub rows: Vec<(usize, String)>,
    /// Minden hiba sorszámmal (üres = az import elvégezhető).
    pub errors: Vec<CsvError>,
    /// `--skip-existing`: a kihagyott, már meglévő dolgozók (mindig kiírjuk őket, csendes kihagyás nincs).
    pub skipped: Vec<SkippedRow>,
    /// Ennyien kapnának most kódot (a 256 nyitott kódból még szabad hely).
    pub with_code: usize,
    /// A meglévő dolgozók száma.
    pub existing: usize,
}

impl ImportPlan {
    pub fn without_code(&self) -> usize {
        self.rows.len() - self.with_code
    }
}

/// A szabad kódhelyek száma (a lejártakat nem számolja), ugyanaz a szabály, mint a `staff code`-nál.
fn free_code_slots(ef: &EnrollFile) -> usize {
    let now = now_unix();
    MAX_OPEN_STAFF_CODES.saturating_sub(ef.tokens.iter().filter(|t| t.expires_unix > now).count())
}

/// A létszámkorlát hibája (`total` = meglévők + felveendők).
fn too_many(existing: usize, adding: usize) -> CsvError {
    let total = existing + adding;
    err(
        0,
        format!(
            "Too many employees: {existing} existing + {adding} in the file = {total}, the limit is {MAX_STAFF} \
             ({} too many)",
            total - MAX_STAFF
        ),
    )
}

/// A meglévő nevek kezelése (a helyi és a távoli előnézet közös része): kapcsoló nélkül hiba sorszámmal,
/// `skip_existing` mellett kihagyott sor (névvel és állapottal). `existing`: (név, állapot) párok.
pub fn split_existing(
    rows: Vec<(usize, String)>,
    existing: &[(String, &'static str)],
    skip_existing: bool,
) -> (Vec<(usize, String)>, Vec<SkippedRow>, Vec<CsvError>) {
    let have: HashMap<String, &(String, &'static str)> = existing.iter().map(|e| (name_key(&e.0), e)).collect();
    let (mut keep, mut skipped, mut errors) = (Vec::new(), Vec::new(), Vec::new());
    for (line, name) in rows {
        match have.get(&name_key(&name)) {
            Some((old, status)) if skip_existing => skipped.push(SkippedRow { line, name: old.clone(), status }),
            Some((old, _)) => errors.push(err(line, format!("an employee named \"{old}\" already exists"))),
            None => keep.push((line, name)),
        }
    }
    (keep, skipped, errors)
}

/// A létszámkorlát ellenőrzése az előnézethez (`None`: belefér).
pub fn capacity_error(existing: usize, adding: usize) -> Option<CsvError> {
    (existing + adding > MAX_STAFF).then(|| too_many(existing, adding))
}

/// Száraz futás: mit csinálna az import. Nem ír semmit. `skip_existing`: a már meglévő nevű sorok nem hibák,
/// hanem kihagyottak (a [`ImportPlan::skipped`] listában, az állapotukkal); csak kifejezett kapcsolóval.
pub fn plan_import(dir: &Path, data: &[u8], skip_existing: bool) -> Result<ImportPlan> {
    let sf = load_staff(dir);
    let ef = load_enroll(dir);
    let mut plan = ImportPlan { rows: Vec::new(), errors: Vec::new(), skipped: Vec::new(), with_code: 0, existing: sf.staff.len() };
    let rows = match parse_staff_csv(data) {
        Ok(rows) => rows,
        Err(e) => {
            plan.errors = e;
            return Ok(plan);
        }
    };
    let existing: Vec<(String, &'static str)> = list_staff(dir)?.into_iter().map(|v| (v.name.clone(), v.status())).collect();
    (plan.rows, plan.skipped, plan.errors) = split_existing(rows, &existing, skip_existing);
    if sf.staff.len() + plan.rows.len() > MAX_STAFF {
        plan.errors.push(too_many(sf.staff.len(), plan.rows.len()));
    }
    if plan.errors.is_empty() {
        plan.with_code = plan.rows.len().min(free_code_slots(&ef));
    }
    Ok(plan)
}

// ───────────────────────── Kimenet ─────────────────────────

/// Egy kimeneti CSV-mező: képletbefecskendezés ellen a `=`, `+`, `-`, `@`, tab vagy CR kezdetű mező elé `'`
/// kerül, és az ilyen mező idézőjelek közé; RFC 4180 szerint idézőjelbe kerül minden mező, amiben vessző,
/// idézőjel vagy sorvég van (a belső `"` megkettőzve).
pub fn csv_out_field(s: &str) -> String {
    let risky = s.starts_with(['=', '+', '-', '@', '\t', '\r']);
    let body = if risky { format!("'{s}") } else { s.to_string() };
    if risky || body.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", body.replace('"', "\"\""))
    } else {
        body
    }
}

pub(crate) fn csv_out_line(fields: &[&str]) -> String {
    let mut l = fields.iter().map(|f| csv_out_field(f)).collect::<Vec<_>>().join(",");
    l.push_str("\r\n");
    l
}

/// UTC idő `ÉÉÉÉ-HH-NN óó:pp UTC` alakban (polgári naptár, H. Hinnant algoritmusa).
pub fn utc_string(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", secs / 3600, (secs % 3600) / 60)
}

/// A kódfájl ideiglenes neve: `<FILE>.partial`.
pub fn partial_path(out: &Path) -> PathBuf {
    let mut s = out.as_os_str().to_os_string();
    s.push(".partial");
    PathBuf::from(s)
}

/// Új fájl 0600 joggal, `create_new` (O_EXCL): meglévőt soha nem ír felül, szimbolikus linket sem követ.
pub(crate) fn create_private(path: &Path) -> Result<fs::File> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            anyhow!("{} already exists; it is not overwritten (choose another name)", path.display())
        } else {
            anyhow!("Cannot create {}: {e}", path.display())
        }
    })
}

pub(crate) fn append_synced(f: &mut fs::File, text: &str) -> Result<()> {
    f.write_all(text.as_bytes())?;
    f.flush()?;
    f.sync_all()?;
    Ok(())
}

/// A partial fájl a végleges nevén: hard link (meglévő fájlt nem ír felül), majd a partial törlése.
pub(crate) fn publish_codes(partial: &Path, out: &Path) -> Result<()> {
    match fs::hard_link(partial, out) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(anyhow!("{} appeared during the import; the codes stay in {}", out.display(), partial.display()))
        }
        // Fájlrendszer hard link nélkül: átnevezés, ha a cél még most sincs meg.
        Err(_) if fs::symlink_metadata(out).is_err() => {
            fs::rename(partial, out)?;
            return Ok(());
        }
        Err(e) => return Err(anyhow!("Cannot create {}: {e}; the codes are in {}", out.display(), partial.display())),
    }
    fs::remove_file(partial)?;
    Ok(())
}

// ───────────────────────── Írás ─────────────────────────

/// Egy félbemaradt import kódfájlja (`<out>.partial`): a benne lévő nevek (a kódokat nem adja vissza).
/// `None`: nincs ilyen fájl.
pub fn interrupted_import(out: &Path) -> Option<Result<Vec<String>>> {
    let partial = partial_path(out);
    fs::symlink_metadata(&partial).ok()?;
    Some((|| {
        let data = fs::read(&partial)?;
        let recs = parse_csv(&data).map_err(|e| anyhow!("{} is not a codes file: {e}", partial.display()))?;
        if recs.first().map(|r| r.fields.join(",")) != Some(OUT_HEADER.to_string()) {
            return Err(anyhow!("{} is not a codes file of an import", partial.display()));
        }
        Ok(recs[1..]
            .iter()
            .map(|r| {
                let n = &r.fields[0];
                // a képlet elleni előtag levétele (a kimenet csak veszélyes kezdőkarakter elé tesz `'`-t)
                match n.strip_prefix('\'') {
                    Some(rest) if rest.starts_with(['=', '+', '-', '@', '\t', '\r']) => rest.to_string(),
                    _ => n.clone(),
                }
            })
            .collect())
    })())
}

/// Szöveg egy félbemaradt importról: hány dolgozó és kik vannak a `.partial` fájlban, és mi a teendő.
pub fn interrupted_import_message(out: &Path, names: &[String]) -> String {
    format!(
        "A previous import into {out} stopped before it finished: {partial} holds the codes of {n} employee(s): {list}.\n\
         Keep that file secret, and keep it: rename it (e.g. to a name ending in -part1.csv). Then import the rest \
         with the same CSV file, skipping the existing employees (--skip-existing on the command line, or the \
         \"{PANEL_SKIP_LABEL}\" box in the admin panel) into a new codes file; the employees already added are \
         skipped and listed by name.",
        out = out.display(),
        partial = partial_path(out).display(),
        n = names.len(),
        list = names.join(", ")
    )
}

/// A sikeres import eredménye.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportOutcome {
    pub added: usize,
    pub with_code: usize,
    pub codes_file: PathBuf,
    /// `--skip-existing`: a kihagyott sorok (a hívó kiírja őket).
    pub skipped: Vec<SkippedRow>,
}

/// Egy felvett dolgozó a köteg után.
#[derive(Clone, Debug)]
pub struct AddedStaff {
    pub line: usize,
    pub id: String,
    pub name: String,
    /// A kód és a lejárata, ha kapott.
    pub code: Option<(String, u64)>,
}

/// Miért nem ment át egy köteg (semmi nem íródott). Név nincs benne: a szerver ebből hibakódot ad.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchRefusal {
    /// Ezen a soron lévő név már létezik (az ellenőrzés óta vették fel).
    Exists { line: usize },
    /// A `MAX_STAFF` korlát.
    Full,
}

/// Egy köteg felvétele egy `admin.lock` alatt, mindent vagy semmit. A kötegben legfeljebb `max_codes` kód
/// születik (a 256 nyitott kódon belül; a távoli import futásonkénti korlátja is ide jön). A visszautasítás és
/// a hibák szövege nem tartalmaz nevet (a szerver naplójába sem kerülhet).
pub(crate) fn apply_batch(
    dir: &Path,
    batch: &[(usize, String)],
    ttl_secs: u64,
    max_codes: usize,
) -> Result<std::result::Result<Vec<AddedStaff>, BatchRefusal>> {
    let _l = DirLock::acquire(dir)?;
    let mut sf = load_staff(dir);
    let mut ef = load_enroll(dir);
    let have: std::collections::HashSet<String> = sf.staff.iter().map(|s| name_key(&s.name)).collect();
    if let Some((line, _)) = batch.iter().find(|(_, n)| have.contains(&name_key(n))) {
        return Ok(Err(BatchRefusal::Exists { line: *line }));
    }
    if sf.staff.len() + batch.len() > MAX_STAFF {
        return Ok(Err(BatchRefusal::Full));
    }
    ef.tokens.retain(|t| t.expires_unix > now_unix());
    let mut free = free_code_slots(&ef).min(max_codes);
    let ctx = if free > 0 { Some(CodeCtx::load(dir, true)?) } else { None };
    let mut out = Vec::with_capacity(batch.len());
    for (line, name) in batch {
        let id = random_hex_id();
        let code = match (&ctx, free) {
            (Some(ctx), 1..) => {
                free -= 1;
                let (rec, code) = ctx.make(ttl_secs, Some(&id))?;
                let exp = rec.expires_unix;
                ef.tokens.push(rec);
                Some((code, exp))
            }
            _ => None,
        };
        sf.staff.push(StaffRec {
            id: id.clone(),
            name: name.clone(),
            created_unix: now_unix(),
            disabled: false,
            mailboxes: Vec::new(),
            approved: Vec::new(),
            role: member_role(),
        });
        out.push(AddedStaff { line: *line, id, name: name.clone(), code });
    }
    // Mindent vagy semmit: előbb a kódok, aztán a dolgozók; ha a második írás elbukik, a régi enroll.json visszaáll.
    let enroll_path = dir.join("enroll.json");
    let old_enroll = fs::read(&enroll_path).ok();
    save_enroll(dir, &ef)?;
    if let Err(e) = save_staff(dir, &sf) {
        let restored = match &old_enroll {
            Some(b) => write_file_atomic(&enroll_path, b),
            None => fs::remove_file(&enroll_path).map_err(Into::into),
        };
        return Err(match restored {
            Ok(()) => anyhow!("Cannot write staff.json: {e}; this batch was not added"),
            Err(r) => anyhow!("Cannot write staff.json: {e}; restoring enroll.json also failed: {r}"),
        });
    }
    Ok(Ok(out))
}

/// A kódfájl sorai egy kötegből.
/// A kódfájl sorai egy kötegből. A hívó `Zeroizing`-be teszi, és írás után a kódokat is nullázza
/// ([`wipe_codes`]): a kód a fájlba írásnál tovább nem marad a memóriában.
fn codes_lines(done: &[AddedStaff]) -> String {
    let mut text = String::new();
    for a in done {
        match &a.code {
            Some((c, exp)) => text.push_str(&csv_out_line(&[&a.name, c, &utc_string(*exp), ""])),
            None => text.push_str(&csv_out_line(&[
                &a.name,
                "",
                "",
                NO_CODE_NOTE,
            ])),
        }
    }
    text
}

/// A kódok nullázása írás után (a „van-e kódja” megmarad, a kód szövege nem).
fn wipe_codes(done: &mut [AddedStaff]) {
    use zeroize::Zeroize;
    for a in done {
        if let Some((c, _)) = a.code.as_mut() {
            c.zeroize();
        }
    }
}

/// Az import előrehaladása kötegenként (a panel kijelzi; kód és név nincs benne).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImportProgress {
    /// Ennyi köteg kész (0 = még egy sem).
    pub batch: usize,
    pub batches: usize,
    pub rows_done: usize,
    pub rows_total: usize,
}

/// A kódfájl helyének ellenőrzése (a CLI, a helyi és a távoli panel közös szabálya): meglévő fájlt nem írunk
/// felül, és egy előző, félbemaradt import `.partial` fájlját név szerint jelentjük. `None`: a hely jó.
pub fn codes_out_problem(out: &Path) -> Option<String> {
    if fs::symlink_metadata(out).is_ok() {
        return Some(format!("{} already exists; it is not overwritten (choose another name)", out.display()));
    }
    match interrupted_import(out)? {
        Ok(names) => Some(interrupted_import_message(out, &names)),
        Err(e) => Some(format!("{e:#}")),
    }
}

/// Az előnézet hibáinak szövege (legfeljebb 20 sor, sorszámmal). `skip_flag`: a meglévők kihagyásának
/// kapcsolója, ahogy az adott felület nevezi (`--skip-existing`, vagy a panel jelölőnégyzete).
pub fn errors_text(errors: &[CsvError], skip_flag: &str) -> String {
    let list: Vec<String> = errors.iter().take(20).map(|e| e.to_string()).collect();
    let more = errors.len().saturating_sub(20);
    let hint = if errors.iter().any(|e| e.msg.contains("already exists")) {
        format!("\n(If an earlier import of this file stopped half-way, import the rest with {skip_flag}.)")
    } else {
        String::new()
    };
    format!(
        "{}{}{hint}",
        list.join("\n  "),
        if more > 0 { format!("\n  … and {more} more") } else { String::new() }
    )
}

#[cfg(test)]
thread_local! {
    /// Tesztekhez: az import ennél a kötegnél (0-tól) megszakad, mintha a köteg elbukott volna.
    pub(crate) static STOP_BEFORE_BATCH: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Valódi import (`--yes`). A teljes fájlt újraellenőrzi; hibánál semmit nem ír, a kódfájlt sem hozza létre.
/// Kötegenként ír, a kódok azonnal a `<out>.partial` fájlba kerülnek (0600); siker után a fájl `out` néven
/// jelenik meg. Ha egy későbbi köteg elbukik, a hiba név szerint megmondja, kik jöttek létre, hol vannak a
/// kódjaik, és hogyan importálható a maradék (`skip_existing`, csak kifejezett kapcsolóval).
pub fn apply_import(dir: &Path, data: &[u8], ttl_secs: u64, out: &Path, skip_existing: bool) -> Result<ImportOutcome> {
    apply_import_with(dir, data, ttl_secs, out, skip_existing, "--skip-existing", &mut |_| {})
}

/// Mint az [`apply_import`], kötegenkénti előrehaladással (a panel kijelzi). `skip_flag`: a meglévők
/// kihagyásának neve az adott felületen (a hibaüzenetben).
pub fn apply_import_with(
    dir: &Path,
    data: &[u8],
    ttl_secs: u64,
    out: &Path,
    skip_existing: bool,
    skip_flag: &str,
    progress: &mut dyn FnMut(ImportProgress),
) -> Result<ImportOutcome> {
    let plan = plan_import(dir, data, skip_existing)?;
    if !plan.errors.is_empty() {
        return Err(anyhow!("Nothing was imported; fix the file first:\n  {}", errors_text(&plan.errors, skip_flag)));
    }
    if plan.rows.is_empty() {
        return Err(anyhow!("Nothing to import: every employee in the file already exists (see the skipped list)."));
    }
    if let Some(problem) = codes_out_problem(out) {
        return Err(anyhow!("{problem}"));
    }
    let partial = partial_path(out);
    let batches = plan.rows.len().div_ceil(BATCH_ROWS);
    let mut step = ImportProgress { batch: 0, batches, rows_done: 0, rows_total: plan.rows.len() };
    progress(step);
    let mut f = create_private(&partial)?;
    append_synced(&mut f, &format!("{OUT_HEADER}\r\n"))?;
    let mut added: Vec<AddedStaff> = Vec::new();
    for (i, batch) in plan.rows.chunks(BATCH_ROWS).enumerate() {
        let result = {
            #[cfg(test)]
            {
                if STOP_BEFORE_BATCH.with(|c| c.get()) == Some(i) {
                    Err(anyhow!("simulated interruption"))
                } else {
                    apply_batch(dir, batch, ttl_secs, usize::MAX)
                }
            }
            #[cfg(not(test))]
            {
                let _ = i;
                apply_batch(dir, batch, ttl_secs, usize::MAX)
            }
        };
        let reason = match result {
            Ok(Ok(mut done)) => {
                let text = zeroize::Zeroizing::new(codes_lines(&done));
                wipe_codes(&mut done);
                added.extend(done);
                step.batch = i + 1;
                step.rows_done = added.len();
                let written = append_synced(&mut f, &text);
                drop(text);
                if written.is_ok() {
                    progress(step);
                }
                if let Err(e) = written {
                    let last = &added[added.len() - batch.len()..];
                    let names: Vec<&str> = last.iter().filter(|a| a.code.is_some()).map(|a| a.name.as_str()).collect();
                    return Err(anyhow!(
                        "{} employees were added, but the codes of the last batch could not be written to {}: {e}. \
                         Issue new codes with `staff code` for: {}",
                        added.len(),
                        partial.display(),
                        names.join(", ")
                    ));
                }
                continue;
            }
            Ok(Err(BatchRefusal::Exists { line })) => {
                format!("line {line}: an employee with this name was added since the check")
            }
            Ok(Err(BatchRefusal::Full)) => format!("the limit of {MAX_STAFF} employees was reached since the check"),
            Err(e) => format!("{e:#}"),
        };
        let first = batch[0].0;
        if added.is_empty() {
            drop(f);
            let _ = fs::remove_file(&partial);
            return Err(anyhow!("{reason}\nNothing was imported."));
        }
        let names: Vec<&str> = added.iter().map(|a| a.name.as_str()).collect();
        return Err(anyhow!(
            "{reason}\nThe import stopped at line {first}. Added before the stop (lines {}-{}, {} employees): {}.\n\
             Their codes are in {} (keep it secret, and keep it: rename it, e.g. to a name ending in -part1.csv).\n\
             To import the rest: run the same file again with {skip_flag} and a new codes file; the \
             employees already added are skipped and listed by name.",
            added[0].line,
            added[added.len() - 1].line,
            added.len(),
            names.join(", "),
            partial.display()
        ));
    }
    drop(f);
    publish_codes(&partial, out)?;
    let with_code = added.iter().filter(|a| a.code.is_some()).count();
    Ok(ImportOutcome { added: added.len(), with_code, codes_file: out.to_path_buf(), skipped: plan.skipped })
}

#[cfg(test)]
#[path = "server_staff_import_tests.rs"]
mod tests;
