//! Haladásjelzés és megszakítás a hosszú műveletekhez (titkosítás/visszafejtés).
//!
//! A kriptófüggvények nyilvános jelölése változatlan: a chunk-ciklusok a szál
//! saját "horgát" hívják (`tick`). Horog nélkül (CLI, tesztek) a hívás szinte ingyen van.
//! Megszakításkor `Cancelled` hiba keletkezik; a hívott függvények a félkész
//! kimenetet a már meglévő hibaúton törlik, és a prekey nem használódik el.

use anyhow::{anyhow, Result};
use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A felhasználó megszakította a műveletet.
#[derive(Debug)]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Cancelled by the user")
    }
}

impl std::error::Error for Cancelled {}

/// Igaz, ha a hiba megszakítás.
pub fn is_cancelled(e: &anyhow::Error) -> bool {
    e.downcast_ref::<Cancelled>().is_some()
}

struct Hook {
    cb: Box<dyn FnMut(u64, u64)>,
    cancel: Arc<AtomicBool>,
    last: Instant,
}

thread_local! {
    static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

/// Az `f` futásának idejére beállítja a szál horgát; utána mindig eltávolítja.
pub fn with_hook<T>(cb: Box<dyn FnMut(u64, u64)>, cancel: Arc<AtomicBool>, f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            HOOK.with(|h| *h.borrow_mut() = None);
        }
    }
    HOOK.with(|h| {
        *h.borrow_mut() = Some(Hook {
            cb,
            cancel,
            last: Instant::now() - Duration::from_secs(1),
        })
    });
    let _reset = Reset;
    f()
}

/// A ciklusok hívják minden chunk után: `done` / `total`. Megszakításnál hibát ad.
pub(crate) fn tick(done: u64, total: u64) -> Result<()> {
    HOOK.with(|h| {
        let mut h = h.borrow_mut();
        let Some(hook) = h.as_mut() else { return Ok(()) };
        if hook.cancel.load(Ordering::Relaxed) {
            return Err(anyhow!(Cancelled));
        }
        if done >= total || hook.last.elapsed() >= Duration::from_millis(80) {
            hook.last = Instant::now();
            (hook.cb)(done, total);
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn tick_without_hook_is_a_noop_and_hook_is_removed_afterwards() {
        assert!(tick(1, 10).is_ok());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        with_hook(Box::new(move |a, b| s2.lock().unwrap().push((a, b))), cancel.clone(), || {
            tick(1, 3).unwrap();
            tick(3, 3).unwrap(); // az utolsó mindig jelentve van
        });
        assert_eq!(seen.lock().unwrap().last(), Some(&(3, 3)));
        // Eltávolítva: megszakítás sem hat már.
        cancel.store(true, Ordering::Relaxed);
        assert!(tick(1, 3).is_ok());
    }

    #[test]
    fn cancel_flag_yields_cancelled_error_and_hook_resets_on_panic() {
        let cancel = Arc::new(AtomicBool::new(true));
        let r = with_hook(Box::new(|_, _| {}), cancel.clone(), || tick(1, 2));
        assert!(is_cancelled(&r.unwrap_err()));
        let c2 = cancel.clone();
        let _ = std::panic::catch_unwind(move || {
            with_hook(Box::new(|_, _| {}), c2, || panic!("boom"));
        });
        assert!(tick(1, 2).is_ok());
    }
}
