//! 1. fázis: a megosztás felülete (névjegyek, meghívó, többcímzetteses
//! titkosítás, ismeretlen feladó kezelése). Az `App` állapotát bővíti, a
//! tényleges műveleteket a `sharing` modul végzi.

use super::*;

const WARN: egui::Color32 = egui::Color32::from_rgb(220, 140, 0);
const GOOD: egui::Color32 = egui::Color32::from_rgb(60, 170, 90);
const BAD: egui::Color32 = egui::Color32::from_rgb(220, 70, 70);

/// Mit választott a felhasználó az ismeretlen feladó párbeszédben?
enum UnknownChoice {
    AddAndDecrypt,
    DecryptOnce,
    Cancel,
}

/// 3e-2: a címzett oldali „Group: …” sor egy v8 fájlhoz, amely csoportnak ment. A név csak a küldő
/// aláírt állítása (a fejlécben), a cég nem írta alá.
pub(crate) fn group_line(out: &V6Outcome) -> Option<String> {
    out.group.as_ref().map(|g| {
        format!(
            "Group: {} (as stated by the sender; group list version {}, directory version {})",
            g.name, g.groups_version, out.directory_version
        )
    })
}

fn short_fp(fp: &str) -> String {
    format_fingerprint(&fp[..fp.len().min(16)])
}

impl App {
    /// A névjegyek és a saját ujjlenyomat újratöltése lemezről.
    pub(crate) fn refresh_sharing_state(&mut self) {
        match load_contacts(&self.device_dir) {
            Ok(list) => {
                self.contacts = list;
                self.contacts_error = None;
                self.contacts_seal_issue = None;
            }
            Err(e) => {
                self.contacts.clear();
                self.contacts_error = Some(format!("{e:#}"));
                self.contacts_seal_issue = e
                    .downcast_ref::<ContactsSealError>()
                    .map(|se| se.0)
                    .filter(|k| matches!(k, ContactsSeal::Missing | ContactsSeal::Mismatch))
                    .map(|k| (k, preview_contacts_unsealed(&self.device_dir).unwrap_or_default()));
            }
        }
        match list_revocations(&self.device_dir) {
            Ok(v) => {
                self.revoked_fps = v.into_iter().map(|r| r.fingerprint).collect();
                self.revocation_error = None;
            }
            Err(e) => {
                self.revoked_fps.clear();
                self.revocation_error = Some(format!("{e:#}"));
            }
        }
        let contacts = &self.contacts;
        self.selected_contacts
            .retain(|fp| contacts.iter().any(|c| &c.fingerprint == fp));
        if let Some(fp) = &self.safety_view {
            if !self.contacts.iter().any(|c| &c.fingerprint == fp) {
                self.safety_view = None;
            }
        }
        self.own_fingerprint = own_identity_fingerprint(&self.device_dir).ok();
    }

    /// A kiválasztott fájl visszafejtése; v3–v5 fájlnál a régi úton, v6-nál a
    /// feladó ellenőrzésével. Ismeretlen feladónál a párbeszédet nyitja meg.
    pub(crate) fn decrypt_selected_file(&mut self, policy: SenderPolicy) {
        let Some(path) = self.selected_file.clone() else {
            self.status = "Select a file first.".to_string();
            return;
        };
        if !self.has_credential() {
            self.status = "Unlock first (PIN or master password, top of the window).".to_string();
            return;
        }
        let version = match peek_file_version(&path) {
            Ok(v) => v,
            Err(e) => {
                self.status = format!("Decrypt error: {e:#}");
                return;
            }
        };
        let (dir, cred) = (self.device_dir.clone(), self.op_credential());
        if !(6..=8).contains(&version) {
            self.pending_unknown = None;
            self.start_job("Decrypting…", move || {
                JobResult::DecryptedLegacy(decrypt_on_this_device_with(&path, &dir, cred.as_cred()))
            });
            return;
        }
        self.start_job("Decrypting and verifying…", move || {
            JobResult::DecryptedV6(decrypt_v6_with(&path, &dir, cred.as_cred(), policy))
        });
    }

    /// A v6/v7/v8 visszafejtés eredményének feldolgozása (a háttérművelet végén).
    pub(crate) fn finish_decrypt_v6(&mut self, res: Result<V6Outcome>) {
        match res {
            Ok(out) => {
                self.pending_unknown = None;
                let who = match (&out.sender.contact_label, out.sender.verified) {
                    (Some(label), true) => format!("Sender: {label} (verified)"),
                    (Some(label), false) => format!(
                        "Sender: {label} (signature valid, but not yet verified — compare the safety number)"
                    ),
                    (None, _) => format!(
                        "Sender: UNKNOWN \"{}\" [{}] (signature valid, identity not confirmed)",
                        out.sender.claimed_name,
                        short_fp(&out.sender.fingerprint)
                    ),
                };
                self.status = format!("Decrypted to: {} | {}", out.path.display(), who);
                if let Some(g) = group_line(&out) {
                    self.status.push_str(&format!(" | {g}"));
                }
                if self.revoked_fps.contains(&out.sender.fingerprint) {
                    self.status.push_str(" | WARNING: the sender's key has been REVOKED by its owner — the file may come from a lost or compromised device");
                }
                if out.forward_secret {
                    if out.key_erased {
                        self.status.push_str(" | Forward secret: the single-use key was erased, so this file can NOT be decrypted again — keep this copy");
                    } else {
                        self.status.push_str(" | WARNING: erasing the single-use key failed — keep this copy and restart the app");
                    }
                }
            }
            Err(e) if progress::is_cancelled(&e) => {
                self.pending_unknown = None;
                self.status = "Decryption cancelled: no output file was kept.".to_string();
            }
            Err(e) => match e.downcast_ref::<UnknownSenderError>() {
                Some(unknown) => {
                    self.pending_unknown = Some(unknown.clone());
                    self.status = "The sender is not in your contacts — choose how to continue below.".to_string();
                }
                None => {
                    self.pending_unknown = None;
                    self.status = format!("Decrypt error: {e:#}");
                }
            },
        }
    }

    /// A régi, egyben kirajzolt felület (a tesztek használják); a fülek külön hívják a részeit.
    #[allow(dead_code)]
    pub(crate) fn sharing_ui(&mut self, ui: &mut egui::Ui) {
        ui.add_space(16.0);
        ui.separator();
        ui.heading("Share with contacts");
        self.invite_ui(ui);
        self.unknown_sender_ui(ui);
        self.contacts_ui(ui);
        self.contact_picker_ui(ui);
        self.encrypt_contacts_ui(ui);
    }

    /// Visszavonási tanúsítvány készítése és importálása.
    fn revocation_ui(&mut self, ui: &mut egui::Ui) {
        if let Some(err) = self.revocation_error.clone() {
            ui.colored_label(BAD, format!("Revocation list problem — sending is blocked: {err}"));
            if ui.button("Re-seal the revocation list as it is now").clicked() {
                match accept_revocations_as_trusted(&self.device_dir) {
                    Ok(n) => {
                        self.status = format!("Revocation list accepted ({n} entries). Re-import any certificate you remember.");
                        self.refresh_sharing_state();
                    }
                    Err(e) => self.status = format!("Could not accept the revocation list: {e:#}"),
                }
            }
        }
        ui.collapsing("Revocation (lost or compromised keys)", |ui| {
            ui.weak(
                "A revocation certificate tells your contacts to stop trusting a key. Create yours \
                 now, while your device is safe, and keep it offline; import certificates your contacts give you.",
            );
            ui.horizontal(|ui| {
                ui.label("Reason (optional):");
                ui.add(egui::TextEdit::singleline(&mut self.revoke_reason).desired_width(240.0));
            });
            ui.horizontal(|ui| {
                if ui.button("Create my revocation certificate…").clicked() {
                    if self.master_password.is_empty() {
                        self.status = "Enter the master password first (it signs the certificate).".to_string();
                    } else if let Some(path) = FileDialog::new()
                        .add_filter("2BSecret revocation", &["2brevoke"])
                        .set_file_name("my-revocation.2brevoke")
                        .save_file()
                    {
                        let path = ensure_ext(path, "2brevoke");
                        match export_revocation(
                            &self.device_dir,
                            self.master_password.as_bytes(),
                            &self.revoke_reason,
                            &path,
                        ) {
                            Ok(()) => self.status = format!(
                                "Revocation certificate saved: {} — keep it offline; do not use it unless the key is lost.",
                                path.display()
                            ),
                            Err(e) => self.status = format!("Revocation error: {e:#}"),
                        }
                    }
                }
                if ui.button("Import a revocation…").clicked() {
                    if let Some(path) = FileDialog::new()
                        .add_filter("2BSecret revocation", &["2brevoke"])
                        .pick_file()
                    {
                        match import_revocation(&self.device_dir, &path) {
                            Ok((r, true)) => {
                                let own = self.own_fingerprint.as_deref() == Some(r.fingerprint.as_str());
                                self.status = if own {
                                    "This certificate revokes YOUR OWN identity. Stop using this identity.".to_string()
                                } else {
                                    format!("Revoked {}…: contacts with this key can no longer receive files from you.", &r.fingerprint[..8])
                                };
                            }
                            Ok((_, false)) => self.status = "That revocation was already imported.".to_string(),
                            Err(e) => self.status = format!("Import error: {e:#}"),
                        }
                        self.refresh_sharing_state();
                    }
                }
            });
        });
    }

    /// Pecsét-hiba: a lista megtekinthető, és kifejezett döntéssel elfogadható.
    fn contacts_seal_ui(&mut self, ui: &mut egui::Ui) {
        let Some((kind, preview)) = self.contacts_seal_issue.clone() else {
            return;
        };
        ui.group(|ui| {
            if kind == ContactsSeal::Mismatch {
                ui.colored_label(
                    BAD,
                    "The contact list changed outside 2BSecret. If you did not edit it yourself, \
                     someone or something may have swapped a contact's keys. Compare every entry below with a safety number before accepting.",
                );
            } else {
                ui.colored_label(
                    WARN,
                    "The contact list has no integrity seal yet (first start after an update). Check the entries, then accept the list once.",
                );
            }
            for c in &preview {
                ui.label(format!("{} — {}", c.label, short_fp(&c.fingerprint)));
            }
            if preview.is_empty() {
                ui.weak("(the list could not be read at all)");
            } else if ui.button("I checked the list — accept it").clicked() {
                match accept_contacts_as_trusted(&self.device_dir) {
                    Ok(n) => {
                        self.status = format!("Contact list accepted ({n} contacts).");
                        self.refresh_sharing_state();
                    }
                    Err(e) => self.status = format!("Could not accept the list: {e:#}"),
                }
            }
        });
    }

    /// Név, meghívó készítése/importálása, saját ujjlenyomat.
    pub(crate) fn invite_ui(&mut self, ui: &mut egui::Ui) {
        if let Some(err) = &self.contacts_error {
            ui.colored_label(
                BAD,
                format!("Your contact list could not be loaded and sharing is disabled: {err}"),
            );
        }
        self.contacts_seal_ui(ui);
        ui.horizontal(|ui| {
            ui.label("My name:");
            ui.add(
                egui::TextEdit::singleline(&mut self.display_name)
                    .hint_text("e.g. Alice")
                    .desired_width(180.0),
            );
            ui.weak("(contacts see this name; it is signed into your invite)");
        });
        ui.horizontal(|ui| {
            if ui.button("Create my invite…").clicked() {
                if !self.has_credential() {
                    self.status = "Unlock first (it signs your invite): PIN or master password, top of the window.".to_string();
                } else if self.display_name.trim().is_empty() {
                    self.status = "Enter your name first (field above the button).".to_string();
                } else if let Some(path) = FileDialog::new()
                    .add_filter("2BSecret invite", &["2binvite"])
                    .set_file_name("my-invite.2binvite")
                    .save_file()
                {
                    let path = ensure_ext(path, "2binvite");
                    let _ = save_display_name(&self.device_dir, &self.display_name);
                    if self.srv_connected() && self.srv_include_mailbox() {
                        // A saját postaládát is tartalmazó meghívó (háttérben készül).
                        let ctx = ui.ctx().clone();
                        self.start_invite_with_server(&ctx, path);
                    } else {
                        match export_invite_with(
                            &self.device_dir,
                            self.op_credential().as_cred(),
                            &self.display_name,
                            &path,
                        ) {
                            Ok(()) => {
                                self.status = format!(
                                    "Invite saved: {} — send it to your contact, then compare the safety number.",
                                    path.display()
                                )
                            }
                            Err(e) => self.status = format!("Invite error: {e:#}"),
                        }
                        self.refresh_sharing_state();
                    }
                }
            }
            if ui.button("Import an invite…").clicked() {
                // Szándékosan nincs kiterjesztés-szűrő: a kiterjesztés nélkül mentett
                // meghívó is látszik. A tartalmat az import úgyis ellenőrzi.
                if let Some(path) = FileDialog::new().pick_file() {
                    match import_invite(&self.device_dir, &path, None) {
                        Ok((c, true)) => {
                            self.status = format!(
                                "Added \"{}\" [{}]. Not verified yet: compare the safety number with them.",
                                c.label,
                                short_fp(&c.fingerprint)
                            );
                            self.safety_view = Some(c.fingerprint);
                        }
                        Ok((c, false)) => {
                            self.status = format!("\"{}\" is already in your contacts (unchanged).", c.label)
                        }
                        Err(e) => self.status = format!("Invite import error: {e:#}"),
                    }
                    self.refresh_sharing_state();
                }
            }
        });
        if let Some(fp) = self.own_fingerprint.clone() {
            ui.horizontal_wrapped(|ui| {
                ui.label("My fingerprint:");
                ui.monospace(format_fingerprint(&fp));
                if ui.small_button("Copy").clicked() {
                    ui.output_mut(|o| o.copied_text = fp.clone());
                }
            });
        } else {
            ui.weak("My fingerprint: appears after you unlock (enter the master password and press Unlock).");
        }
    }

    /// Az ismeretlen feladó párbeszéd (bármelyik fülön látszik, ha kell).
    pub(crate) fn unknown_sender_ui(&mut self, ui: &mut egui::Ui) {
        let mut choice: Option<UnknownChoice> = None;
        // Vállalati módban az ismeretlen feladó fájlja nem nyílik meg (roadmap: Refuse), hacsak a cég
        // aláírt házirendje (3c, `unknown_sender = warn`) nem engedi a figyelmeztetés utáni döntést.
        let company = self.pending_unknown.is_some() && crate::mailbox::is_enterprise(&self.device_dir);
        let enterprise = company && self.srv.policy.refuses_unknown_sender(true);
        if let Some(u) = self.pending_unknown.as_ref().filter(|_| enterprise) {
            {
                ui.add_space(6.0);
                ui.group(|ui| {
                    ui.colored_label(BAD, format!("Refused: unknown sender \"{}\"", u.claimed_name));
                    ui.label(format!("Fingerprint: {}", format_fingerprint(&u.fingerprint)));
                    ui.label(
                        "This device is in company mode: files are opened only from colleagues in the signed \
                         company directory and from contacts you added yourself. Update the company directory \
                         (Server tab); if the sender is still unknown, ask your administrator.",
                    );
                    if ui.button("Dismiss").clicked() {
                        choice = Some(UnknownChoice::Cancel);
                    }
                });
            }
        }
        if let Some(u) = self.pending_unknown.as_ref().filter(|_| !enterprise) {
            ui.add_space(6.0);
            ui.group(|ui| {
                ui.colored_label(WARN, format!("Unknown sender — claims to be \"{}\"", u.claimed_name));
                ui.label(format!("Fingerprint: {}", format_fingerprint(&u.fingerprint)));
                ui.label(
                    "The signature is checked, but nobody has confirmed that this key belongs to that \
                     person. Compare the fingerprint with them on another channel.",
                );
                if company {
                    ui.colored_label(
                        WARN,
                        "This sender is not in your company directory. Your company's policy lets you decide, \
                         but only open the file if you were expecting it.",
                    );
                }
                ui.horizontal(|ui| {
                    if ui.button("Add as contact and decrypt").clicked() {
                        choice = Some(UnknownChoice::AddAndDecrypt);
                    }
                    if ui.button("Decrypt once, don't add").clicked() {
                        choice = Some(UnknownChoice::DecryptOnce);
                    }
                    if ui.button("Cancel").clicked() {
                        choice = Some(UnknownChoice::Cancel);
                    }
                });
            });
        }
        match choice {
            Some(UnknownChoice::AddAndDecrypt) => {
                if let Some(u) = self.pending_unknown.clone() {
                    match add_contact(&self.device_dir, u.bundle, &u.claimed_name) {
                        Ok(_) => {
                            self.refresh_sharing_state();
                            self.decrypt_selected_file(SenderPolicy::ContactsOnly);
                        }
                        Err(e) => self.status = format!("Could not add the contact: {e:#}"),
                    }
                }
            }
            Some(UnknownChoice::DecryptOnce) => self.decrypt_selected_file(SenderPolicy::AcceptUnknown),
            Some(UnknownChoice::Cancel) => {
                self.pending_unknown = None;
                self.status = "Cancelled.".to_string();
            }
            None => {}
        }
    }

    /// A névjegyek kezelése: biztonsági szám, hitelesítés, törlés.
    pub(crate) fn contacts_ui(&mut self, ui: &mut egui::Ui) {
        ui.label(format!("Contacts ({}):", self.contacts.len()));
        if self.contacts.is_empty() {
            ui.weak("No contacts yet. Import an invite from someone you want to share files with.");
        }
        let mut to_toggle_verified: Option<(String, bool)> = None;
        let mut to_remove: Option<String> = None;
        let mut to_show_safety: Option<String> = None;
        let contacts = self.contacts.clone();
        for c in &contacts {
            ui.horizontal_wrapped(|ui| {
                ui.strong(&c.label);
                if c.verified {
                    ui.colored_label(GOOD, "[verified]");
                } else if c.org.is_some() {
                    ui.colored_label(GOOD, "[company]").on_hover_text(
                        "Approved by your company's administrator (signed organisation directory). \
                         You can still compare the safety number yourself.",
                    );
                } else {
                    ui.colored_label(WARN, "[not verified]");
                }
                ui.monospace(short_fp(&c.fingerprint));
                if self.revoked_fps.contains(&c.fingerprint) {
                    ui.colored_label(BAD, "[REVOKED by its owner — do not send]");
                }
                if c.mailbox.is_some() {
                    ui.label("[can receive via server]");
                }
                if ui.small_button("Safety number").clicked() {
                    to_show_safety = Some(c.fingerprint.clone());
                }
                if ui.small_button("Remove").clicked() {
                    to_remove = Some(c.fingerprint.clone());
                }
            });
        }
        self.revocation_ui(ui);
        if let Some(fp) = to_show_safety {
            self.safety_view = if self.safety_view.as_deref() == Some(fp.as_str()) { None } else { Some(fp) };
        }
        if let Some(fp) = to_remove {
            match remove_contact(&self.device_dir, &fp) {
                Ok(()) => self.status = "Contact removed.".to_string(),
                Err(e) => self.status = format!("Remove error: {e:#}"),
            }
            self.refresh_sharing_state();
        }

        // ── Biztonsági szám ──
        if let Some(fp) = self.safety_view.clone() {
            if let Some(c) = contacts.iter().find(|c| c.fingerprint == fp) {
                ui.add_space(6.0);
                ui.group(|ui| {
                    ui.label(format!("Safety number with {}:", c.label));
                    match &self.own_fingerprint {
                        Some(own) => {
                            let number = safety_number(own, &c.fingerprint);
                            let groups: Vec<&str> = number.split(' ').collect();
                            ui.monospace(groups[..6].join("  "));
                            ui.monospace(groups[6..].join("  "));
                            ui.label(
                                "Read this aloud or compare it in person / over a call. Both of you must see \
                                 exactly the same 60 digits. If they differ, do NOT trust this contact.",
                            );
                            ui.label(format!("Their fingerprint: {}", format_fingerprint(&c.fingerprint)));
                            ui.horizontal(|ui| {
                                if !c.verified && ui.button("They match — mark as verified").clicked() {
                                    to_toggle_verified = Some((c.fingerprint.clone(), true));
                                }
                                if c.verified && ui.button("Mark as NOT verified").clicked() {
                                    to_toggle_verified = Some((c.fingerprint.clone(), false));
                                }
                                if ui.button("Close").clicked() {
                                    self.safety_view = None;
                                }
                            });
                        }
                        None => {
                            ui.colored_label(
                                WARN,
                                "Your own fingerprint is not available yet: enter the master password at the top \
                                 and press Unlock (this adds the signing keys to your identity), then try again.",
                            );
                        }
                    }
                });
            }
        }
        if let Some((fp, verified)) = to_toggle_verified {
            match set_contact_verified(&self.device_dir, &fp, verified) {
                Ok(()) => {
                    self.status = if verified {
                        "Contact marked as verified.".to_string()
                    } else {
                        "Contact marked as not verified.".to_string()
                    }
                }
                Err(e) => self.status = format!("Verify error: {e:#}"),
            }
            self.refresh_sharing_state();
        }
    }

    /// Címzettek kijelölése (a Fájlok fülön).
    pub(crate) fn contact_picker_ui(&mut self, ui: &mut egui::Ui) {
        if self.contacts.is_empty() {
            ui.colored_label(WARN, "You have no contacts yet: go to the Contacts tab and import an invite first.");
            return;
        }
        self.org_people_picker_ui(ui);
        let contacts = self.contacts.clone();
        for c in &contacts {
            let mut selected = self.selected_contacts.contains(&c.fingerprint);
            let mut label = c.label.clone();
            if c.mailbox.is_some() {
                label.push_str("  (can receive via server)");
            }
            if c.org.is_some() && !c.verified {
                label.push_str("  (company)");
            } else if !c.verified {
                label.push_str("  (not verified)");
            }
            let mut revoked = self.revoked_fps.contains(&c.fingerprint);
            if revoked {
                label.push_str("  (REVOKED)");
            } else if let Some(reason) = self.srv.org_withdrawn.get(&c.fingerprint) {
                // A cégkönyvtár visszavonta (letiltott dolgozó, visszavont eszköz): nem jelölhető ki.
                label.push_str(&format!("  (removed from the company directory: {reason})"));
                revoked = true;
            }
            if revoked {
                selected = false;
                self.selected_contacts.remove(&c.fingerprint);
            }
            if ui.add_enabled(!revoked, egui::Checkbox::new(&mut selected, label)).changed() {
                if selected {
                    self.selected_contacts.insert(c.fingerprint.clone());
                } else {
                    self.selected_contacts.remove(&c.fingerprint);
                }
            }
        }
    }

    /// A kijelölt címzettek száma, ahogy a fájlba kerülnek: a saját identitás nélkül, plusz a saját
    /// példány, ha kérik.
    pub(crate) fn selected_recipient_count(&self) -> usize {
        let own = self.own_fingerprint.as_deref();
        self.selected_contacts.iter().filter(|f| Some(f.as_str()) != own).count() + usize::from(self.include_self)
    }

    /// 64-nél több címzettnél a fájl v8 lesz, amit csak a 0.9.0 és újabb olvas. A cégkönyvtárból jövő
    /// kollégák eszközei mind 0.9.0 vagy újabbak (a könyvtárba csak az kerül, aki a 0.9.0 identitás-igénylésével
    /// jelentkezett), ezért csak akkor figyelmeztet, ha van a kijelöltek között könyvtáron kívüli névjegy.
    /// Személyes módban (nincs cégkönyvtár) ez mindig így van.
    pub(crate) fn v8_warning_text(recipients: usize, outside_directory: bool) -> Option<String> {
        (outside_directory && recipients > crate::sharing::MAX_RECIPIENTS).then(|| {
            format!(
                "{recipients} recipients (more than {max}): the file will use the newer v8 format. Every recipient \
                 needs 2BSecret 0.9.0 or newer to open it; older versions show an error and cannot open the file. \
                 Ask them to update first, or send to groups of at most {max} (that keeps the older format).",
                max = crate::sharing::MAX_RECIPIENTS
            )
        })
    }

    /// A v8-figyelmeztetés a küldés és a fájlba titkosítás gombjai előtt (a Fájlok fülön).
    pub(crate) fn v8_recipient_warning_ui(&self, ui: &mut egui::Ui) {
        let outside = !self.srv.company_mode()
            || self
                .contacts
                .iter()
                .any(|c| c.org.is_none() && self.selected_contacts.contains(&c.fingerprint));
        if let Some(text) = Self::v8_warning_text(self.selected_recipient_count(), outside) {
            ui.colored_label(WARN, text);
        }
    }

    /// Titkosítás a kijelölt névjegyeknek (fájlba, szerver nélkül).
    pub(crate) fn encrypt_contacts_ui(&mut self, ui: &mut egui::Ui) {
        let contacts = self.contacts.clone();
        ui.checkbox(
            &mut self.include_self,
            "Also encrypt for myself (so I can open my own sent files)",
        );
        if self.include_self && self.srv.forward_secrecy_is_required() {
            ui.weak("Note: sending through the server with Forward secrecy = Required never includes a copy for you.");
        }
        if ui.button("Encrypt for selected contacts (save a file)").clicked() {
            let chosen: Vec<Contact> = contacts
                .iter()
                .filter(|c| self.selected_contacts.contains(&c.fingerprint))
                .cloned()
                .collect();
            if self.contacts_error.is_some() {
                self.status = "Fix the contact list problem shown on the Contacts tab first.".to_string();
            } else if self.selected_file.is_none() {
                self.status = "Select a file first.".to_string();
            } else if !self.has_credential() {
                self.status = "Unlock first (it signs the file): PIN or master password, top of the window.".to_string();
            } else if chosen.is_empty() && !self.include_self {
                self.status = "Tick at least one contact (or \"encrypt for myself\").".to_string();
            } else if let Some(path) = self.selected_file.clone() {
                let _ = save_display_name(&self.device_dir, &self.display_name);
                let unverified = chosen.iter().filter(|c| !c.verified && c.org.is_none()).count();
                let (dir, cred) = (self.device_dir.clone(), self.op_credential());
                let (include_self, name, delete) =
                    (self.include_self, self.display_name.clone(), self.securely_delete_original);
                self.start_job("Encrypting and signing…", move || JobResult::Encrypted {
                    result: crate::cli::encrypt_path_with(&path, &dir, cred.as_cred(), &chosen, include_self, &name, delete).map(|(p, _)| p),
                    unverified,
                    contacts: true,
                });
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::phase0_tests::{keystore_available, KEYSTORE_LOCK};

    /// Egy képkocka kirajzolása nagy képernyőn, és a ténylegesen kirajzolt szövegek összefűzve
    /// (a kirajzolási tesztek ezzel ellenőrzik, hogy egy figyelmeztetés valóban megjelenik).
    pub(crate) fn drawn_text(app: &mut App, draw: impl Fn(&mut App, &mut egui::Ui)) -> String {
        fn collect(shape: &egui::Shape, out: &mut String) {
            match shape {
                egui::Shape::Text(t) => {
                    out.push_str(t.galley.text());
                    out.push('\n');
                }
                egui::Shape::Vec(v) => v.iter().for_each(|s| collect(s, out)),
                _ => {}
            }
        }
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1600.0, 20000.0))),
            ..Default::default()
        };
        let out = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| draw(app, ui));
        });
        let mut text = String::new();
        for s in &out.shapes {
            collect(&s.shape, &mut text);
        }
        text
    }

    /// Kulcstár nélküli névjegy a választó tesztjeihez (a bundle-t a választó nem dekódolja).
    pub(crate) fn plain_contact(i: usize) -> Contact {
        Contact {
            fingerprint: format!("{i:064x}"),
            label: format!("friend {i}"),
            bundle: crate::sharing::PublicBundle {
                x25519_b64: String::new(),
                ml_kem_b64: String::new(),
                ed25519_b64: String::new(),
                ml_dsa_b64: String::new(),
            },
            verified: true,
            added_unix: 0,
            mailbox: None,
            mailbox_unix: 0,
            org: None,
        }
    }

    /// A cégkönyvtár által visszavont névjegy a választóban látszik, okkal, és nem marad kijelölve.
    #[test]
    fn picker_marks_withdrawn_company_contacts() {
        let mut app = App::default();
        app.contacts = (0..3).map(plain_contact).collect();
        app.contacts[1].org = Some("ab".repeat(32));
        for c in &app.contacts {
            app.selected_contacts.insert(c.fingerprint.clone());
        }
        let text = drawn_text(&mut app, |app, ui| app.contact_picker_ui(ui));
        assert!(!text.contains("removed from the company directory"), "{text}");
        let fp = app.contacts[1].fingerprint.clone();
        app.srv.org_withdrawn.insert(fp.clone(), "disabled".into());
        let text = drawn_text(&mut app, |app, ui| app.contact_picker_ui(ui));
        assert!(text.contains("friend 1  (removed from the company directory: disabled)"), "{text}");
        assert!(!app.selected_contacts.contains(&fp), "a withdrawn contact cannot stay selected");
        assert_eq!(app.selected_contacts.len(), 2);
    }

    fn run_frame(app: &mut App) {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.sharing_ui(ui));
        });
    }

    /// A felület minden állapotában (üres, névjegyekkel, biztonsági számmal,
    /// ismeretlen feladó párbeszéddel) egy képkockányi kirajzolás nem panikolhat.
    #[test]
    fn sharing_ui_renders_in_every_state() {
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let pw = b"correct horse battery staple 42";
        let me = root.path().join("me");
        let other = root.path().join("other");
        generate_device_identity(&me, pw).unwrap();
        generate_device_identity(&other, pw).unwrap();

        let mut app = App::default();
        app.device_dir = me.clone();
        app.refresh_sharing_state();
        run_frame(&mut app);

        let bundle = own_public_bundle(&other).unwrap();
        let fp = bundle.fingerprint().unwrap();
        add_contact(&me, bundle.clone(), "Other").unwrap();
        app.refresh_sharing_state();
        assert_eq!(app.contacts.len(), 1);
        assert!(app.own_fingerprint.is_some());
        run_frame(&mut app);

        app.selected_contacts.insert(fp.clone());
        app.safety_view = Some(fp.clone());
        run_frame(&mut app);

        app.pending_unknown = Some(UnknownSenderError {
            fingerprint: fp,
            claimed_name: "Someone".into(),
            bundle,
        });
        run_frame(&mut app);

        app.contacts_error = Some("broken".into());
        run_frame(&mut app);
    }
}
