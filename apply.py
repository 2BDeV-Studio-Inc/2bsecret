#!/usr/bin/env python3
"""Beilleszti a 2BSecret új moduljait a projektbe (idempotens).
Használat a projekt gyökeréből:  python3 apply.py
Módosítja: src/lib.rs, src/main.rs, Cargo.toml. Mentés: *.bak."""
import re, shutil, sys, pathlib

root = pathlib.Path('.')
def edit(path, fn):
    p = root / path
    if not p.exists():
        sys.exit(f"Nem találom: {path} (a projekt gyökeréből futtasd)")
    s = p.read_text()
    n = fn(s)
    if n != s:
        shutil.copy(p, str(p) + '.bak')
        p.write_text(n)
        print('módosítva:', path)
    else:
        print('változatlan:', path)

def lib(s):
    fields = [
        ("contacts_seal_issue", "    contacts_seal_issue: Option<(sharing::ContactsSeal, Vec<sharing::Contact>)>,\n", "            contacts_seal_issue: None,\n"),
        ("revoked_fps", "    revoked_fps: std::collections::HashSet<String>,\n", "            revoked_fps: Default::default(),\n"),
        ("revocation_error", "    revocation_error: Option<String>,\n", "            revocation_error: None,\n"),
        ("revoke_reason", "    revoke_reason: String,\n", "            revoke_reason: String::new(),\n"),
    ]
    for name, decl, init in fields:
        if re.search(r"^\s+" + name + r": ", s, re.M) is None:
            s = s.replace("    contacts_error: Option<String>,\n", "    contacts_error: Option<String>,\n" + decl, 1)
            s = s.replace("            contacts_error: None,\n", "            contacts_error: None,\n" + init, 1)
        elif re.search(r"^\s+" + name + r": (None|Default|String::new)", s, re.M) is None:
            # csak a deklaráció van meg, az inicializálás nem
            s = s.replace("            contacts_error: None,\n", "            contacts_error: None,\n" + init, 1)
    if 'mod cli;' not in s:
        s = s.replace("mod sharing;\n", "mod cli;\nmod sharing;\n", 1)
        s = s.replace("pub use sharing::*;", "pub use cli::run_cli;\npub use sharing::*;", 1)
    if 'startup_path' not in s:
        s = s.replace("pub use cli::run_cli;", "pub use cli::{run_cli, startup_path};", 1)
    if 'mod jobs;' not in s:
        s = s.replace("mod cli;\n", "mod cli;\nmod jobs;\nuse jobs::JobResult;\npub mod progress;\n", 1)
    if re.search(r"^\s+job: jobs::JobState", s, re.M) is None:
        s = s.replace("    contacts_error: Option<String>,\n", "    contacts_error: Option<String>,\n    /// Háttérben futó helyi fájlművelet (haladás + megszakítás).\n    job: jobs::JobState,\n", 1)
        s = s.replace("            contacts_error: None,\n", "            contacts_error: None,\n            job: Default::default(),\n", 1)
    if 'self.poll_job(ctx);' not in s:
        s = s.replace("        self.draw(ctx);\n", "        self.poll_job(ctx);\n        self.draw(ctx);\n", 1)
        if 'self.poll_job(ctx);' not in s:
            print("FIGYELEM: az `update` függvényben add hozzá kézzel: self.poll_job(ctx); (a self.draw(ctx); elé)")
    if 'progress::tick' not in s:
        enc_old = "        fout.write_all(&ciphertext)?;\n        chunk_index += 1;\n    }\n\n    buffer.zeroize();"
        dec_old = "        ciphertext.zeroize();\n        plaintext.zeroize();\n        chunk_index += 1;\n    }\n\n    if let Some(expected_count) = chunk_count {"
        if enc_old in s and dec_old in s:
            s = s.replace(enc_old, enc_old.replace("chunk_index += 1;\n", "chunk_index += 1;\n        progress::tick(chunk_index, chunk_count.max(1))?;\n"), 1)
            s = s.replace(dec_old, dec_old.replace("chunk_index += 1;\n", "chunk_index += 1;\n        progress::tick(chunk_index, chunk_count.unwrap_or(chunk_index).max(1))?;\n"), 1)
        else:
            print("FIGYELEM: a régi (v5) titkosító ciklusokba kézzel kell a progress::tick(...) hívás; nézd a README-ben/üzenetben")
    return s

def ui(s):
    if 'Select folder…' not in s:
        old_b = '                ui.weak("…or drag a file onto this window.");'
        new_b = """                if ui.button("Select folder…").clicked() {
                    if let Some(p) = FileDialog::new().pick_folder() {
                        self.status = format!("Selected folder: {} (it is packed into one archive, then encrypted for the contacts you tick)", p.display());
                        self.selected_file = Some(p);
                        self.metadata_preview.clear();
                    }
                }
                ui.weak("…or drag a file or folder onto this window.");"""
        if old_b in s:
            s = s.replace(old_b, new_b, 1)
        else:
            print("FIGYELEM: a src/ui.rs-ben nem találtam a 'Select file…' melletti helyet a 'Select folder…' gombhoz (opcionális)")
    old = """                            match encrypt_for_recipient(path, rec, self.securely_delete_original) {
                                Ok(out) => self.status = format!("Encrypted to: {}", out.display()),
                                Err(e) => self.status = format!("Encrypt error: {e:#}"),
                            }"""
    new = """                            let (path, rec, delete) = (path.clone(), rec.clone(), self.securely_delete_original);
                            self.start_job("Encrypting…", move || JobResult::Encrypted {
                                result: encrypt_for_recipient(&path, &rec, delete),
                                unverified: 0,
                                contacts: false,
                            });"""
    if old in s:
        return s.replace(old, new, 1)
    if 'start_job("Encrypting…"' not in s:
        print("FIGYELEM: a src/ui.rs-ben az `encrypt_for_recipient` hívást kézzel kell `start_job`-ra cserélni (lásd a küldött ui.rs-t)")
    return s

def main(s):
    if 'run_cli' not in s:
        s = s.replace("fn main() -> Result<()> {\n",
"""fn main() -> Result<()> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = twobsecret::run_cli(&argv) {
        std::process::exit(code);
    }
""", 1)
    if 'startup_path' not in s:
        old = "Box::new(|_cc| Box::new(App::default())),"
        new = """Box::new(move |_cc| {
            let app = App::default();
            Box::new(match start {
                Some(p) => app.with_selected_file(p),
                None => app,
            })
        }),"""
        if old in s:
            s = s.replace(old, new, 1)
            s = s.replace("    eframe::run_native(", "    let start = twobsecret::startup_path(&argv);\n    eframe::run_native(", 1)
        else:
            print("FIGYELEM: a src/main.rs-ben az App::default() átadását kézzel kell `with_selected_file`-ra cserélni (jobb klikk → megnyitás)")
    return s

def cargo(s):
    for dep in ('rpassword = "7"', 'tar = "0.4"'):
        if dep.split()[0] + ' =' not in s:
            s = s.replace('rfd = "0.14"\n', 'rfd = "0.14"\n' + dep + '\n', 1)
    return s

edit('src/lib.rs', lib)
edit('src/main.rs', main)
edit('src/ui.rs', ui)
edit('Cargo.toml', cargo)
for f in ('contacts_seal_issue','revoked_fps','mod cli;'):
    assert f in (root/'src/lib.rs').read_text(), f
assert 'mod jobs;' in (root/'src/lib.rs').read_text()
print('kész. Másold a sharing.rs, sharing_ui.rs, cli.rs, jobs.rs, progress.rs fájlokat a src/ mappába, majd: cargo build --release')
