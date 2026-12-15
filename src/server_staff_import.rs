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
pub const BATCH_ROWS: usize = 50;
/// Egy nyers mező felső korlátja bájtban (a név 64 karakteres korlátja ezen belül külön hiba).
const MAX_FIELD_BYTES: usize = 1024;
/// A kimenet oszlopai.
const OUT_HEADER: &str = "name,code,expires_utc,note";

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
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut rows = Vec::new();
    for r in &recs[1..] {
        match import_name(&r.fields[col]) {
            Err(e) => errors.push(err(r.line, e)),
            Ok(name) => match seen.get(&name_key(&name)) {
                Some(first) => errors.push(err(
                    r.line,
                    format!("\"{name}\" is a duplicate of line {first} (names are compared ignoring case)"),
                )),
                None => {
                    seen.insert(name_key(&name), r.line);
                    rows.push((r.line, name));
                }
            },
        }
    }
    if errors.is_empty() {
        Ok(rows)
    } else {
        Err(errors)
    }
}

// ───────────────────────── Előnézet (száraz futás) ─────────────────────────

/// Az import előnézete a mostani állapothoz képest. Írni csak hibátlan tervvel lehet.
#[derive(Clone, Debug)]
pub struct ImportPlan {
    /// A felveendő dolgozók: (sor, név).
    pub rows: Vec<(usize, String)>,
    /// Minden hiba sorszámmal (üres = az import elvégezhető).
    pub errors: Vec<CsvError>,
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

/// Ütközés a meglévő dolgozókkal és a `MAX_STAFF` korlát.
fn check_against(sf: &StaffFile, rows: &[(usize, String)], already_planned: usize) -> Vec<CsvError> {
    let mut errors = Vec::new();
    let have: HashMap<String, &str> = sf.staff.iter().map(|s| (name_key(&s.name), s.name.as_str())).collect();
    for (line, name) in rows {
        if let Some(old) = have.get(&name_key(name)) {
            errors.push(err(*line, format!("an employee named \"{old}\" already exists")));
        }
    }
    let total = sf.staff.len() + already_planned + rows.len();
    if total > MAX_STAFF {
        errors.push(err(
            0,
            format!(
                "Too many employees: {} existing + {} in the file = {total}, the limit is {MAX_STAFF} \
                 ({} too many)",
                sf.staff.len(),
                already_planned + rows.len(),
                total - MAX_STAFF
            ),
        ));
    }
    errors
}

/// Száraz futás: mit csinálna az import. Nem ír semmit.
pub fn plan_import(dir: &Path, data: &[u8]) -> Result<ImportPlan> {
    let sf = load_staff(dir);
    let ef = load_enroll(dir);
    let (rows, errors) = match parse_staff_csv(data) {
        Ok(rows) => {
            let e = check_against(&sf, &rows, 0);
            (rows, e)
        }
        Err(e) => (Vec::new(), e),
    };
    let with_code = if errors.is_empty() { rows.len().min(free_code_slots(&ef)) } else { 0 };
    Ok(ImportPlan { rows, errors, with_code, existing: sf.staff.len() })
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

fn csv_out_line(fields: &[&str]) -> String {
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
fn create_private(path: &Path) -> Result<fs::File> {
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

fn append_synced(f: &mut fs::File, text: &str) -> Result<()> {
    f.write_all(text.as_bytes())?;
    f.flush()?;
    f.sync_all()?;
    Ok(())
}

/// A partial fájl a végleges nevén: hard link (meglévő fájlt nem ír felül), majd a partial törlése.
fn publish_codes(partial: &Path, out: &Path) -> Result<()> {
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

/// A sikeres import eredménye.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportOutcome {
    pub added: usize,
    pub with_code: usize,
    pub codes_file: PathBuf,
}

/// Egy felvett dolgozó a köteg után: név, és ha kapott, a kód a lejáratával.
type Added = (String, Option<(String, u64)>);

/// Egy köteg felvétele egy `admin.lock` alatt, mindent vagy semmit. Vissza: soronként a név és a kód.
fn apply_batch(dir: &Path, batch: &[(usize, String)], ttl_secs: u64) -> Result<Vec<Added>> {
    let _l = DirLock::acquire(dir)?;
    let mut sf = load_staff(dir);
    let mut ef = load_enroll(dir);
    let errors = check_against(&sf, batch, 0);
    if let Some(e) = errors.first() {
        return Err(anyhow!("The data changed since the check: {e}"));
    }
    ef.tokens.retain(|t| t.expires_unix > now_unix());
    let mut free = free_code_slots(&ef);
    let ctx = if free > 0 { Some(CodeCtx::load(dir, true)?) } else { None };
    let mut out = Vec::with_capacity(batch.len());
    for (_, name) in batch {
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
            id,
            name: name.clone(),
            created_unix: now_unix(),
            disabled: false,
            mailboxes: Vec::new(),
            approved: Vec::new(),
            role: member_role(),
        });
        out.push((name.clone(), code));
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
    Ok(out)
}

/// Valódi import (`--yes`). A teljes fájlt újraellenőrzi; hibánál semmit nem ír, a kódfájlt sem hozza létre.
/// Kötegenként ír, a kódok azonnal a `<out>.partial` fájlba kerülnek (0600); siker után a fájl `out` néven
/// jelenik meg. Ha egy későbbi köteg elbukik, a hiba megmondja, hány dolgozó jött létre, és hol vannak a kódjaik.
pub fn apply_import(dir: &Path, data: &[u8], ttl_secs: u64, out: &Path) -> Result<ImportOutcome> {
    let plan = plan_import(dir, data)?;
    if !plan.errors.is_empty() {
        let list: Vec<String> = plan.errors.iter().take(20).map(|e| e.to_string()).collect();
        let more = plan.errors.len().saturating_sub(20);
        return Err(anyhow!(
            "Nothing was imported; fix the file first:\n  {}{}",
            list.join("\n  "),
            if more > 0 { format!("\n  … and {more} more") } else { String::new() }
        ));
    }
    if fs::symlink_metadata(out).is_ok() {
        return Err(anyhow!("{} already exists; it is not overwritten (choose another name)", out.display()));
    }
    let partial = partial_path(out);
    let mut f = create_private(&partial)?;
    append_synced(&mut f, &format!("{OUT_HEADER}\r\n"))?;
    let mut added = 0usize;
    let mut with_code = 0usize;
    for batch in plan.rows.chunks(BATCH_ROWS) {
        let done = match apply_batch(dir, batch, ttl_secs) {
            Ok(d) => d,
            Err(e) => {
                let first = batch[0].0;
                if added == 0 {
                    drop(f);
                    let _ = fs::remove_file(&partial);
                    return Err(anyhow!("{e:#}\nNothing was imported."));
                }
                return Err(anyhow!(
                    "{e:#}\nThe import stopped at line {first}: {added} employees (the lines before it) were added; \
                     their codes are in {} (keep it secret). Remove those lines from the file before running it again.",
                    partial.display()
                ));
            }
        };
        let mut text = String::new();
        for (name, code) in &done {
            match code {
                Some((c, exp)) => {
                    with_code += 1;
                    text.push_str(&csv_out_line(&[name, c, &utc_string(*exp), ""]));
                }
                None => text.push_str(&csv_out_line(&[
                    name,
                    "",
                    "",
                    "no code yet (256 open codes): issue one later with `staff code`",
                ])),
            }
        }
        added += done.len();
        if let Err(e) = append_synced(&mut f, &text) {
            let names: Vec<&str> = done.iter().filter(|d| d.1.is_some()).map(|d| d.0.as_str()).collect();
            return Err(anyhow!(
                "{added} employees were added, but the codes of the last batch could not be written to {}: {e}. \
                 Issue new codes with `staff code` for: {}",
                partial.display(),
                names.join(", ")
            ));
        }
    }
    drop(f);
    publish_codes(&partial, out)?;
    Ok(ImportOutcome { added, with_code, codes_file: out.to_path_buf() })
}

#[cfg(test)]
#[path = "server_staff_import_tests.rs"]
mod tests;
