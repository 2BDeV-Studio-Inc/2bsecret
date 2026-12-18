# 2BSecret: notes for Claude Code

Owner: Benyaa (2BDeV Studio), independent developer, Hungarian. **Reply in Hungarian**, concise:
outcome, files changed, caveats, one next step. Code, comments in existing files and commit messages
follow the style already in the repo (mixed Hungarian/English; keep what is there).

## What this is
Rust/egui file-encryption app (crate `twobsecret`, currently 0.8.5) with three more binaries:
`twobsecret-server` (E2E mailbox server), `twobsecret-admin` (egui admin panel for the server's
employee registry), `twobsecret-release` (maintainer tool: keygen|sign|verify|pubkeys).

Crypto: hybrid X25519 + ML-KEM-768, AES-256-GCM-SIV in 1 MiB chunks, Argon2id, hybrid signatures
Ed25519 + ML-DSA-65, file formats v5/v6/v7. Private keys are protected by DPAPI (Windows) or the OS
keyring. Server: TLS 1.3 with SPKI pinning, enrolment codes (`2bsrv1:`), prekeys, ALPN `2bsp/1`.

## Commands
- Build: `cargo build --release --locked` (features: default = gui + server; `gui` = eframe/egui/rfd/ureq + `keystore`).
- Server only, no desktop deps: `cargo build --release --locked --no-default-features --features server --bin twobsecret-server`
  (CI guards it; client identity code compiles but fails closed without `keystore`).
- Tests: `cargo test --release --locked` (about 106 lib + 36 integration; slow Argon2/ML-DSA tests, 4-5 min).
  Some tests need a real OS keyring. On a headless box run them under
  `dbus-run-session` with gnome-keyring unlocked (see `.github/workflows/ci.yml`).
- Server panel: `twobsecret-admin --dir <server-data-dir>`; CLI: `twobsecret-server --dir D staff list|add|code|disable|enable|remove`.
- Guided first setup: `twobsecret-server [--dir D] setup` (`src/server_setup.rs`, `server::setup`; interactive only,
  no terminal = exit 2, writes nothing; personal or business mode = init + org init + first admin). Temp sibling dir +
  rename, never overwrites, error path deletes only its own temp dir. Tests use `ScriptedPrompter`.
- Release: `bash release/kiadas.sh [--skip-tests] [--upload] [--no-transition]`. Run by the OWNER, not by you.

## Hard rules
- **Never read, print, copy or ask for release key files** (`~/release.key`, `~/release-old.key`, any `*.key`/`*.pem`).
  Do not run `release/kiadas.sh` or `release/release.sh` yourself in ANY form: not even `--help`, `--dry-run` or any
  other flag. Read the files instead. Prepare everything and tell the owner the command.
  (`release/build-old-glibc.sh` may be run: it builds in a container and never touches keys.)
- **Do not `git push`.** The owner pushes himself. Commits are fine when asked.
- Do not break public APIs used by `tests/cross_platform.rs` and `tests/tests_windows_gui.rs`.
- Password strength is enforced in the GUI and in CLI `init` only, not in the crypto API. The organisation (admin)
  password has a stricter rule, `check_admin_password_strength` (16 chars, 80 bits, no repeats): `org init`, key export/passwd, panel.
- Never put passwords on the command line; use prompt, `--password-file` or `TWOBSECRET_PASSWORD_FILE`.
- Fail closed on integrity problems (contacts seal, revocation list, manifests).
- Keep `Cargo.lock` in sync and build with `--locked`. RustSec exceptions (webbrowser RUSTSEC-2026-0257,
  curve25519-dalek AVX-512 RUSTSEC-2026-0620) are documented in `.cargo/audit.toml` / `deny.toml`.
- Binaries and release artefacts are not committed (`.gitignore`): no `*.deb`, `release-out/`, keys, `*.pem`.
- **Design rule (scaling):** new server-side state (file, marker, in-memory table, cache, counter) goes into the
  "Megosztott állapot" table of `docs/SCALING.md` in the SAME commit, all four columns filled; if it cannot be shared
  between instances, say so there with the way out. Multi-instance work itself is phase 5 (roadmap), owner approval only.

## Update signing key (important state)
- `src/update_keys.rs` (`UPDATE_KEYS`) holds only the NEW public key since 0.8.4. The old release key leaked
  via the public repo (commit history), so it is being retired.
- Installed 0.8.2 clients trust only the old key. Releases made while `~/release-old.key` exists are
  **transitional**: `latest.json` is signed with the old key, the app embeds only the new key.
  After a grace period of a few weeks the owner makes a release with `--no-transition` and destroys the old key.
- A manifest is valid if ANY entry of `UPDATE_KEYS` verifies both signatures; the version in `latest.json`
  must equal the version in `Cargo.toml`. Never publish the same version twice with different hashes.

## Business mode (phase 1 done in 0.8.5; phase 2 done 2026-12-12, uncommitted at time of writing)
Phase 1, `src/server_staff.rs` (child of `server.rs`): employees added by name, one-time enrolment
code bound to the employee, devices (max 5), disable/enable via a `disabled` marker file in the mailbox
dir, `admin.lock` file lock for `staff.json`/`enroll.json`. UI: `src/staff_ui.rs`, binary `src/bin/twobsecret-admin.rs`.
The admin panel has no own login; whoever can write the data dir is admin.

Phase 2 follows the roadmap's OrgCert design (owner decided 2026-12-12: KEEP it). Facts are in the code; docs:
`docs/BUSINESS-MODE.md`, status per item in `docs/BUSINESS-ROADMAP.md`.
- `src/org.rs`: org key (`org.key.json`, separate admin password, running server never unlocks it), `IdentityClaim`,
  per-device `OrgCert v1` (12 months, serial, role member|admin, renewed in last 30 days), signed snapshot with
  revocation list, strictly increasing version, roots list (`MAX_ROOTS` = 4, cross-signing supported).
- `src/server_org.rs`: approve by fingerprint, revoke device, publish (re-sign); `org init|status|devices|certs|approve|revoke|publish`.
- Client (`src/mailbox.rs`): pins org fp from `v2` codes; `org.json` sealed (`ORG_SEAL_DOMAIN`); auto-sync every 15 min;
  stale after `max_age_secs` (7 days) = WARNING + explicit confirmation before sending to colleagues, NEVER rejection;
  phase-1 devices migrate via `adopt_server_org` = TOFU from the server (`pin_source = server`, permanent UI warning,
  admin must compare the fingerprint; documented in SECURITY.md threat model). Unknown sender refused in GUI company mode.
- Member uploads use an empty token + owner auth (no `OrgUploadBegin`); guest tokens still work.
- `Ping` returns `caps` (additive; `proto::SERVER_CAPS`, `CAP_ORG` = "org-v1"); clients check it before org ops.
  New op groups in phase 3+ get a new cap. CLI `decrypt --allow-unknown` is refused in company mode.
- Intentionally not done: `fetch_staff_certs` (DirGet) is NOT wired into the UI (full sync gives the same data);
  no delegated issuing key.
- Root rotation TOOLING (second root key file, dual-signing command) is phase 4; the format already supports it.

Phase 3 (all of it ships as 0.9.0; do not bump the version per part, tell the owner when it is release-ready).
Plan: `docs/PHASE3-PLAN.md`. Stop points: report after each part; permission matrix before 3d; byte-level v8 plan before 3e.
- 3a TOTP DONE 2026-12-12: `src/totp.rs`, `src/server_twofa.rs` (server::twofa), cap
  `totp-v1`, ops TotpStatus/TotpEnrollBegin/TotpEnrollFinish/TotpVerify/AuthTicket, error `totp_required`; marker
  `totp/required`; secrets encrypted with a key HKDF-derived from the server TLS key (`kid` detects key change);
  tickets in memory only (server and client), 12 h absolute; 5 fails → 15 min lock (code not checked while locked);
  an already-used valid code answers `totp_code_used` and is not counted as a failure.
- 3b PIN DONE 2026-12-12: `src/pin.rs`. Second wrapping `HKDF(Argon2id(PIN,salt) ‖ pepper)`, pepper only in keyring
  (`pin-pepper-<fp>`) / DPAPI file; counter `pin_state.json` (HMAC from pepper) + keyring mirror (`pin-fails-<fp>`),
  max wins, incremented before the attempt; 10 fails → PIN wrap + pepper erased, master password still works.
  No global state: `unlock_with_pin` returns an explicit `UnlockedIdentity` (Zeroizing); the GUI holds it and passes
  `Credential::Unlocked` to the `*_with` functions. The old password functions wrap `*_with(Credential::Password)` and
  still fail on an empty password (tested). Auto-lock: typed passwords 5 min, unlocked identity 15 min idle (3c: policy `autolock_minutes`).
  Change password / backup / revocation still need the real master password (`unlock_identity_secret`).
  Default in company mode, optional in personal mode.
- 3c POLICY DONE 2026-12-13: `src/org_policy.rs` (`crate::org::policy`), separate signed `policy.json` (NOT in the v1
  snapshot), domain `2BSecret-OrgPolicy-v1`, strictly increasing version (+ `policy.version` high-water mark), op
  `PolicyGet { since }`, cap `policy-v1`, error `policy_denied`, `Response.policy_version`. Every directory re-sign also
  re-signs the policy (staleness = defence against withholding); policy `max_directory_age_days` goes into the snapshot
  `max_age_secs` too. Server enforces `allow_guests` (token uploads/FetchPrekey/AddToken), `max_file_mb` and
  `retention_days` (min with config.json), `totp_every_hours` (ticket TTL) via `server::org::PolicyCache` (re-reads on
  file change; invalid/rollback/missing → last valid, else `PolicySettings::strict()`, which must exclude nothing that
  works: guests on, fs preferred, retention/size = config.json, autolock 5). Unknown fields reject the whole doc; header
  (`format`,`v`) is read after the signature, unknown `v` → `UnsupportedPolicyVersion`, last valid kept. Shorter
  `retention_days` deletes old messages: CLI/admin show the count first (`server::files_expiring_with_retention`), CLI
  `--yes` needs `--delete-expired`, admin needs a checkbox. Both say what gets signed (directory re-sign = policy too). Client: `org.json` v2
  (`policy_version`, `policy`, `policy_fault`; v1 migrates one-way), `sync_org_policy` runs after each directory sync,
  `mailbox::effective_policy` / `EffectivePolicy` (fault → keep last valid, else strict; never loosens). Client-enforced:
  unknown_sender, fs_policy (clamp), unlock_min (master_password disables PIN; keystore_only behaves as pin, mode not
  offered yet), autolock_minutes, secure_delete_original default, max_directory_age_days, min_client_version (no send).
  CLI `twobsecret-server org policy [show|set K=V… --yes]`; admin panel *Company policy*. Honest clients, not DLP.
- 3d remote admin: matrix APPROVED (`docs/PHASE3D-PERMISSIONS.md`, commit 7c10922), built in three stops.
  3d-1 DONE 2026-12-13 (commits 35e52eb password rule, da1fbc9 code): `src/server_admin.rs` (`server::admin`): one gate for every `Admin*` op
  (login → active → admin in `staff.json` AND in the device's signed cert → TOTP session bound to the secret's
  generation → remote mode on and key NOT on server, else `admin_disabled` → quota 120/10 min); first four fail as
  `unauthorized`. Read ops only (AdminStaffList/Devices/PolicyGet/RetentionPreview), cap `admin-v1`. `staff role`,
  cert role from `staff.json` (`role: admin|member` pending change), `org.pub.json`, `org key export|remove-from-server|passwd`,
  `--org-key FILE` (`OrgKeySource`), `admin remote on|off|status`, `check_admin_password_strength` (16 chars, 80 bits,
  no repeats). No log: anonymous counts in `admin-counters.json`. Local panel: role button, key-file field, remote status.
  3d-2 DONE 2026-12-13: mutating `Admin*` ops (StaffAdd/Code/Approve = S: code entered ≤5 min ago, ticket carries
  `fresh_until`; SetDisabled/Remove/SetRole/2faReset/PublishDirectory/PublishPolicy = Ú: `totp_code` in the request,
  consumed), plus J read op `AdminPublishInputs`. Every mutation has `request_id` (idempotency, in memory 10 min, ok
  replies only, `admin_request_reused`). Not on self (`admin_self`), never the last active admin (`admin_last`), remove
  only when disabled; disable+remove rate 5/h/admin, 10/24h total (`admin_rate_limited`, in memory). Signing happens
  on the admin's machine via the shared planner `server::org::build_publication`; the server's `accept_remote` checks
  signature/root, version > current (policy > high water), ≤1 h old, and `check_against_state` (kept certs byte-equal,
  new serials higher, certs match staff.json, no dropped revocations) → `admin_document_rejected` / `admin_stale`.
  Fuzz target `admin_formats`.
  3d-3 DONE 2026-12-14: `twobsecret-admin --server [--device-dir D]` = `src/remote_admin_ui.rs` (GUI) +
  `src/mailbox_remote_admin.rs` (`mailbox::remote_admin`, client). Address + pinned server key from the device profile
  (no address argument), new connection per op with the cached TOTP ticket, worker thread, retry once with the same
  `request_id`. S: 5-min window shown; Ú: separate new-code field. Signing only with the locally unlocked key whose fp
  equals the pinned org fp; unlocked key + typed password at most 5 min (absolute). Admin error texts in `check_ok`
  (rate limit names the local panel/CLI for mass exits). Shared `staff_ui::policy_editor`. No server change.
  Pin: the panel never pins and never writes the device dir; header shows full org fp + source. `pin_source = server`
  (TOFU) → `Phase::ConfirmPin` at EVERY start, no network before the admin ticks + confirms (not saved; reasons in
  BUSINESS-MODE.md). `code` → unchanged. Signing key must be one of the anchor roots.
  3e plan APPROVED 2026-12-14 with owner amendments: `docs/PHASE3E-V8-PLAN.md` (section 0 = decisions). Work on branch
  `phase3e`; stops 3e-0 → 3e-1 (timing first) → 3e-2 → 3e-3 (fan-out + SCALING row), report after each; f1/f2 (3f) decided 2026-12-15: both (i).
  3e-0 DONE: frozen v5/v6/v7 vectors in `tests/fixtures/formats/` with PUBLIC TEST KEYS (`TEST-ONLY-*`; gitleaks
  allowlist only for `tests/fixtures/formats/[RS]/TEST-ONLY-*` files, 5a8cd58), test `frozen_format_vectors_still_decrypt` (no keyring, pinned SHA-256 of every file).
  Never regenerate or edit these files; v5/v6/v7 code stays untouched in 3e (only version dispatch lines may change).
  3e-1 DONE 2026-12-15: gitleaks in CI (`.github/workflows/gitleaks.yml`, image pinned by digest, full history;
  allowlist path is RELATIVE, run from the repo root). v8 = `src/sharing_v8.rs` (`sharing::v8`), tests
  `src/sharing_v8_tests.rs`, vectors `tests/fixtures/v8/` (pinned, no keys; never regenerate), fuzz `v8_header`.
  Writer: >64 distinct recipients → v8 (dispatch in `encrypt_for_contacts_to_with` / `encrypt_forward_secret_with`),
  `encrypt_v8_with` forces v8 for any count; >256 = error with the number, no output. Reader: `decrypt_v6_with`
  dispatches version 8; header cap 371 536 exactly, alloc only after the formula matches. `forward_secret` comes
  from the header (all entries 0x02). Timing (i3-1005G1): 256 seal 34 ms, worst trial 28 ms, verify_prekey 75 ms.
  3e-2 DONE 2026-12-15 (branch `phase3e`): `src/org_groups.rs` (`org::groups`), signed `groups.json` (domain
  `2BSecret-OrgGroups-v1`, strictly increasing, `groups.version` high-water), re-signed with every directory re-sign
  (removed staff pruned), members must be in `staff.json`; cap `groups-v1`, ops `GroupsGet { since }`, `FetchPrekeys`
  (≤256, batch), `AdminPublishGroups` (Ú); CLI `org groups …`; client `org.json` v3, `resolve_group` once per send,
  `send_to_group_with` (>256 refused with real numbers, `max_file_mb` before encrypting); group name in v8 is
  sender-signed only. UI: Files tab group picker + confirmation; group editor shared by both admin panels
  (`staff_ui::groups_editor`). Fuzz `groups_doc`.
  3e-3 (server-side fan-out) POSTPONED 2026-12-15 (D1), NOT in 0.9.0: client-side repeated upload is enough; plan kept in
  `docs/PHASE3E3-FANOUT-PLAN.md` (variant B = hard links, later, based on measurements). Parallel client upload =
  later, non-blocking.
  3f-1 DONE 2026-12-15 (branch `phase3e`): local CSV import, no network. `src/server_staff_import.rs`
  (`server::staff::csv_import`), tests `src/server_staff_import_tests.rs`, fuzz `csv_import`. CLI `staff import FILE.csv
  [--yes --codes-out FILE] [--hours N]`, dry run by default. Strict RFC 4180, UTF-8 (BOM, CRLF ok), comma only, one
  column `name` (`role` refused: everyone member), 1 MiB / 1000 rows, names = `clean_name` + no invisible format chars,
  duplicates case-insensitive in file and vs staff.json, MAX_STAFF checked first. Bad file writes nothing (codes file
  not created). 50-row batches, each under `admin.lock`, all-or-nothing (enroll.json restored if staff.json fails),
  re-checked per batch. f1 = (i): codes only up to the 256 open-code limit, the rest without code (status `no valid
  code`, was `code expired`). Codes file `<F>.partial` (0600, create_new) written per batch, hard-linked to `<F>` only
  on success; formula guard `'` + quotes for =,+,-,@,tab,CR. `CodeCtx` (load once, `make`) shared with
  `create_enroll_code_locked`. `*.csv` in `.gitignore`. No new server state (no SCALING row).
  Resume (2026-12-15): a stopped import lists the added rows BY NAME + the `.partial` path; a leftover `.partial` of
  the same `--codes-out` is reported by name at the next run (never overwritten); `--skip-existing` (never default)
  skips existing names and always lists them with line + status (`SkippedRow`). Names checked by one function
  `check_names` (CSV and remote batches). `apply_batch` returns `BatchRefusal` (no names: safe for the server log).
  3f-2a DONE 2026-12-15 (branch `phase3e`, protocol + server + client driver, NO UI): op `AdminStaffImport { request_id,
  run_id, totp_code, hours, names ≤50 }`, cap `staff-import-v1`, error `admin_import_limit`, body `AdminImportBody`.
  Level `ImportRun` (stricter than S): the first batch of a run carries a NEW code (consumed), which opens a 5-min
  window bound to the admin's staff_id; later batches go without a code inside it; expired → `totp_required`, a new
  code re-opens the same run. Session `fresh_until` is ignored. Server limits: 256 codes per run (`apply_batch`
  `max_codes`), 500 rows / 24 h (`admin.imports.day`, memory, reset on restart; local import not counted), MAX_STAFF,
  everyone member, names via `check_batch_names` (same code as local). Idem cache bodies are `Zeroizing`; `admin_purge`
  runs every 60 s in the accept loop. Client `RemoteAdmin::import_csv` (caps check first: old server = clear error,
  nothing sent), `<out>.partial` 0600 + `<out>.import-journal` (0600, no codes, `pending` before each send),
  `resume_import` (≤10 min same request_id, else names: need new code / not created). SCALING rows `admin.imports.*`.
  3f-2b DONE 2026-12-16 (branch `phase3e`): `src/import_ui.rs` (`import_ui`, gui) = shared import UI for both panels
  (`ImportDraft`, `import_editor`, `ImportJob` worker thread + events, `start_local`/`start_remote`/`start_resume`);
  NO rules in the UI: preview from `csv_import::plan_import` / `RemoteAdmin::plan_import`, out path via shared
  `codes_out_problem` / `remote_codes_out_problem`, run via `apply_import_with` (progress) / `run_import`. Skip box
  `PANEL_SKIP_LABEL`, off by default; after a resume that leaves rows the panel offers it (`offer_rest`). Codes are
  wiped after writing (`wipe_codes`, `Zeroizing`), never shown or copied. Remote import test hooks live in
  `RemoteAdmin::hooks` (worker thread), not thread-locals. Tests: `src/import_ui_tests.rs`,
  `src/mailbox_import_panel_tests.rs`.
  Phase 3 close 2026-12-16: readiness report `docs/RELEASE-READINESS-0.9.0.md` (closing checks, fuzz, protocol and
  compat changes, manual test list, notes/warnings draft, release steps, merge plan: 0.8.6 → main, then phase3e → main;
  semantic conflict in `decrypt_on_this_device_with` = keep `> 8`, adapt the 0.8.6 test to [9, 255]). Version NOT bumped.
  Next: owner decides; phase 4 only after separate approval.
Planned: 0.9.0 release (owner); later: parallel client upload, fan-out variant B; phase 4 hash-chained
metadata log, optional company recovery (Shamir), hardware keys/passkeys, root rotation tooling, packaging, threat model, SBOM.
Recovery key for the company is OPTIONAL and must be visible in the UI when on (it breaks zero-trust).

## Open items
- SECURITY.md leaked-key notice: DONE (draft 2026-12-12). Affected: 0.8.2 AND 0.8.3 (0.8.3 still embeds the old key). Transition end date 2027-01-31 (owner moved it from 2027-01-15 on 2026-12-15) (may be pushed out if many old installs remain; keep SECURITY.md in sync).
- glibc: host builds need glibc 2.43. Release with `bash release/kiadas.sh --old-glibc` (Debian 12 container via
  `release/build-old-glibc.sh`, verified GLIBC_2.35 with objdump on 2026-12-12). The kiadas.sh post-check now FAILS above 2.36.
- Desktop icon for the `.desktop` file; OpenSSF badge; external audit; ESP32 server demo (HiLetgo ESP-WROOM-32,
  needs TLS 1.3 exporter support in mbedTLS); real Windows updater and rsync upload paths are untested.

2. fázis (KÉSZ, 2026-12-12), cégkönyvtár: a cég hibrid gyökérkulcsa (jelszóval titkosítva, a futó szerver nem oldja fel) aláírja a dolgozók tanúsítványait. A szerver nem tud kulcsot hamisítani. A dolgozók névvel keresnek egymásra, importálás és ujjlenyomat-egyeztetés nélkül. Az új dolgozót az admin hagyja jóvá. A visszavonás a fázis 1 letiltással össze van kötve. Ez a legnagyobb darab.
3. fázis, belépés és kezelés: TOTP, PIN-es helyi feloldás, aláírt házirend, csoportok, távoli admin műveletek, CSV-import. A csoportokhoz új v8 fájlformátum kell, mert a v6 legfeljebb 64 címzettet enged.
4. fázis, érettség: hash-láncolt metaadat-napló, opcionális és látható vállalati helyreállítás (Shamir-féle küszöbös megosztással), hardveres kulcsok, gyökérkulcs-váltás, szerver-csomagolás, fenyegetésmodell, SBOM és külső audit előkészítése. A régi glibc-re épülő kiadás itt kötelező.
