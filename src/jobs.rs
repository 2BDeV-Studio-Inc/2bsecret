//! Háttérben futó helyi fájlműveletek (titkosítás/visszafejtés) haladásjelzéssel és
//! megszakítással. A felület nem fagy le nagy fájlnál, a `Cancel` gomb pedig a
//! következő chunk-határon tisztán leállítja a műveletet.

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;

pub(crate) enum JobResult {
    /// Titkosítás kész. `contacts`: névjegyeknek készült (újratölti az állapotot).
    Encrypted {
        result: Result<PathBuf>,
        unverified: usize,
        contacts: bool,
    },
    DecryptedLegacy(Result<PathBuf>),
    DecryptedV6(Result<V6Outcome>),
}

enum JobMsg {
    Progress(u64, u64),
    Done(JobResult),
}

struct Running {
    label: String,
    progress: (u64, u64),
    cancel: Arc<AtomicBool>,
    rx: Receiver<JobMsg>,
}

#[derive(Default)]
pub(crate) struct JobState {
    ctx: Option<egui::Context>,
    current: Option<Running>,
}

impl App {
    pub(crate) fn job_running(&self) -> bool {
        self.job.current.is_some()
    }

    /// Elindítja a műveletet háttérszálon. Egyszerre csak egy fut.
    pub(crate) fn start_job<F>(&mut self, label: &str, f: F)
    where
        F: FnOnce() -> JobResult + Send + 'static,
    {
        if self.job_running() {
            self.status = "Another file operation is still running — wait for it or cancel it.".to_string();
            return;
        }
        let (tx, rx) = channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = self.job.ctx.clone();
        let (tx2, ctx2) = (tx.clone(), ctx.clone());
        let cancel2 = cancel.clone();
        std::thread::spawn(move || {
            let hook = Box::new(move |a: u64, b: u64| {
                let _ = tx2.send(JobMsg::Progress(a, b));
                if let Some(c) = &ctx2 {
                    c.request_repaint();
                }
            });
            let result = progress::with_hook(hook, cancel2, f);
            let _ = tx.send(JobMsg::Done(result));
            if let Some(c) = &ctx {
                c.request_repaint();
            }
        });
        self.job.current = Some(Running {
            label: label.to_string(),
            progress: (0, 0),
            cancel,
            rx,
        });
    }

    /// Minden képkockán: üzenetek feldolgozása, előrehaladás-sáv rajzolása.
    pub(crate) fn poll_job(&mut self, ctx: &egui::Context) {
        self.job.ctx = Some(ctx.clone());
        let mut done: Option<JobResult> = None;
        let mut lost = false;
        if let Some(run) = &mut self.job.current {
            loop {
                match run.rx.try_recv() {
                    Ok(JobMsg::Progress(a, b)) => run.progress = (a, b),
                    Ok(JobMsg::Done(r)) => {
                        done = Some(r);
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        lost = true;
                        break;
                    }
                }
            }
        }
        if lost {
            self.job.current = None;
            self.status = "The file operation stopped unexpectedly.".to_string();
        }
        if let Some(r) = done {
            self.job.current = None;
            self.finish_job(r);
        }
        if let Some(run) = &self.job.current {
            let (a, b) = run.progress;
            let frac = if b == 0 { 0.0 } else { (a as f32 / b as f32).clamp(0.0, 1.0) };
            let label = run.label.clone();
            let cancelling = run.cancel.load(Ordering::Relaxed);
            let mut cancel_clicked = false;
            egui::TopBottomPanel::bottom("job_panel").show(ctx, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(&label);
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .desired_width(260.0)
                            .text(if b == 0 {
                                "starting…".to_string()
                            } else {
                                format!("{}%  (part {a} of {b})", (frac * 100.0) as u32)
                            }),
                    );
                    if cancelling {
                        ui.weak("cancelling…");
                    } else if ui.button("Cancel").clicked() {
                        cancel_clicked = true;
                    }
                });
                ui.add_space(4.0);
            });
            if cancel_clicked {
                if let Some(run) = &self.job.current {
                    run.cancel.store(true, Ordering::Relaxed);
                }
            }
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }

    fn finish_job(&mut self, r: JobResult) {
        match r {
            JobResult::Encrypted { result, unverified, contacts } => {
                match result {
                    Ok(out) => {
                        self.status = if contacts {
                            format!("Encrypted and signed: {}", out.display())
                        } else {
                            format!("Encrypted to: {}", out.display())
                        };
                        if unverified > 0 {
                            self.status.push_str(&format!(
                                " | Note: {unverified} recipient(s) are not verified yet (compare their safety number)."
                            ));
                        }
                    }
                    Err(e) if progress::is_cancelled(&e) => {
                        self.status = "Encryption cancelled: no output file was kept and the original is untouched.".to_string();
                    }
                    Err(e) => self.status = format!("Encrypt error: {e:#}"),
                }
                if contacts {
                    self.refresh_sharing_state();
                }
            }
            JobResult::DecryptedLegacy(res) => match res {
                Ok(out) => self.status = format!("Decrypted to: {}", out.display()),
                Err(e) if progress::is_cancelled(&e) => {
                    self.status = "Decryption cancelled: no output file was kept.".to_string();
                }
                Err(e) => self.status = format!("Decrypt error: {e:#}"),
            },
            JobResult::DecryptedV6(res) => self.finish_decrypt_v6(res),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait(app: &mut App, ctx: &egui::Context) {
        for _ in 0..600 {
            app.poll_job(ctx);
            if !app.job_running() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("job did not finish");
    }

    fn frame(app: &mut App, ctx: &egui::Context) {
        let _ = ctx.run(egui::RawInput::default(), |ctx| app.poll_job(ctx));
    }

    #[test]
    fn job_reports_progress_finishes_and_second_job_is_refused_while_running() {
        let mut app = App::default();
        let ctx = egui::Context::default();
        frame(&mut app, &ctx);
        app.start_job("test", || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            JobResult::DecryptedLegacy(Ok(PathBuf::from("/x/out.bin")))
        });
        assert!(app.job_running());
        app.start_job("second", || JobResult::DecryptedLegacy(Ok(PathBuf::from("/never"))));
        assert!(app.status.contains("still running"));
        for _ in 0..600 {
            frame(&mut app, &ctx);
            if !app.job_running() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!app.job_running());
        assert!(app.status.contains("/x/out.bin"), "{}", app.status);
    }

    #[test]
    fn cancel_stops_a_real_encryption_cleanly() {
        use crate::phase0_tests::{keystore_available, KEYSTORE_LOCK};
        let _g = KEYSTORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !keystore_available() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let dev = root.path().join("me");
        let pw = b"correct horse battery staple 42".to_vec();
        generate_device_identity(&dev, &pw).unwrap();
        let input = root.path().join("big.bin");
        fs::write(&input, vec![5u8; 24 * CHUNK_SIZE]).unwrap();

        let mut app = App::default();
        let ctx = egui::Context::default();
        frame(&mut app, &ctx);
        let (d2, i2, p2) = (dev.clone(), input.clone(), pw.clone());
        app.start_job("enc", move || JobResult::Encrypted {
            result: encrypt_for_contacts(&i2, &d2, &p2, &[], true, "Me", true),
            unverified: 0,
            contacts: false,
        });
        // Azonnali megszakítás.
        app.job.current.as_ref().unwrap().cancel.store(true, Ordering::Relaxed);
        wait(&mut app, &ctx);
        assert!(app.status.contains("cancelled"), "{}", app.status);
        assert!(input.exists(), "az eredeti fájl érintetlen marad");
        let leftovers: Vec<_> = fs::read_dir(root.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".2brecip") || e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "nem maradhat félkész kimenet: {leftovers:?}");

        // Megszakítás nélkül ugyanez lefut, és a haladás eléri a végét.
        let (d2, i2, p2) = (dev.clone(), input.clone(), pw.clone());
        app.start_job("enc", move || JobResult::Encrypted {
            result: encrypt_for_contacts(&i2, &d2, &p2, &[], true, "Me", false),
            unverified: 0,
            contacts: false,
        });
        wait(&mut app, &ctx);
        assert!(app.status.contains("Encrypted"), "{}", app.status);
    }
}
