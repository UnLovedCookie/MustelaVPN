//! Wakes the app when a background thread or the tray has something for it: the window, if one is
//! open, or the loop that runs the app while it sits in the tray without a window.
use eframe::egui::Context;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

#[derive(Clone, Default)]
pub struct Waker(Arc<Inner>);

#[derive(Default)]
struct Inner {
    ctx: Mutex<Option<Context>>,
    pending: Mutex<bool>,
    signal: Condvar,
}

impl Waker {
    /// The window's context while there is one.
    pub fn set_context(&self, ctx: Option<Context>) {
        if let Ok(mut current) = self.0.ctx.lock() { *current = ctx; }
    }

    pub fn wake(&self) {
        if let Ok(mut pending) = self.0.pending.lock() { *pending = true; }
        self.0.signal.notify_all();
        if let Some(ctx) = self.0.ctx.lock().ok().and_then(|c| c.clone()) { ctx.request_repaint(); }
    }

    /// Waits for a wake or the timeout, whichever comes first.
    pub fn wait(&self, timeout: Duration) {
        let Ok(pending) = self.0.pending.lock() else { return };
        if let Ok((mut pending, _)) = self.0.signal.wait_timeout_while(pending, timeout, |pending| !*pending) {
            *pending = false;
        }
    }
}
