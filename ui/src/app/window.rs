//! Showing, hiding and quitting the window, the tray, and the timers that run
//! with or without a window.
use super::*;

impl App {

    pub(super) fn open_logs(&mut self) {
        let contents = self.log_path.as_ref().ok_or_else(|| "no log file".to_owned()).and_then(|path| {
            use std::io::{Read, Seek, SeekFrom};
            let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
            const TAIL: u64 = 256 * 1024;
            let size = file.metadata().map(|m| m.len()).unwrap_or(0);
            let mut skip_line = false;
            if size > TAIL { file.seek(SeekFrom::Start(size - TAIL)).map_err(|e| e.to_string())?; skip_line = true; }
            let mut bytes = Vec::new();
            file.take(TAIL).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
            let mut text = String::from_utf8_lossy(&bytes).into_owned();
            if skip_line { text = text.split_once('\n').map(|(_, rest)| rest.to_owned()).unwrap_or_default(); }
            Ok(text)
        });
        match contents {
            Ok(text) => { self.logs = Some(text); self.show_window(); }
            Err(e) => self.error(&format!("Could not read the application log: {e}")),
        }
    }

    pub(super) fn show_window(&mut self) {
        self.window_visible = true;
        // Without a window, `run_windowless` returns and main.rs opens one.
        if self.windowless { self.waker.wake(); return; }
        self.ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        self.ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        self.ctx.send_viewport_cmd(ViewportCommand::Focus);
    }

    pub(super) fn hide_window(&mut self) {
        self.window_visible = false;
        // Wayland cannot hide a window, so it is closed, and main.rs keeps the app running in the tray
        // and opens a new window when it is wanted again.
        if platform::wayland_window() {
            self.closing_window = true;
            self.ctx.send_viewport_cmd(ViewportCommand::Close);
        } else {
            self.ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }
    }

    pub fn quit(&mut self) {
        self.quitting = true;
        if self.windowless { self.waker.wake(); } else { self.ctx.send_viewport_cmd(ViewportCommand::Close); }
    }

    pub fn window_wanted(&self) -> bool { self.window_visible }
    /// Nothing is in flight that restarting the app would cut short.
    pub fn idle(&self) -> bool {
        self.jobs_running.load(std::sync::atomic::Ordering::Relaxed) == 0 && !self.operation_busy
            && self.intent == Intent::None && !self.active_transition() && !self.picking && !self.enrolling_warp
            && !self.restart_after_disconnect && self.modals.is_empty() && self.reconnect_at.is_none()
            && self.auto_connect_retry_at.is_none()
    }

    /// Continues after a restart in the tray: it is not a new login, so no auto-connect.
    pub fn resume(&mut self) {
        self.cancel_auto_connect();
    }

    /// Continues after an update: connects only if the app was connected or about to connect.
    pub fn resume_updated(&mut self, connect: bool) {
        self.cancel_auto_connect();
        self.auto_connect_pending = connect;
    }
    pub fn quitting(&self) -> bool { self.quitting }
    /// Whether the last window closed to go to the tray rather than to quit.
    pub fn closed_to_tray(&self) -> bool { self.closing_window && !self.quitting }

    /// Moves the app to a new window's context: textures, fonts and style belong to one context.
    pub fn attach(&mut self, ctx: &egui::Context) {
        (self.palette, self.images) = prepare_context(ctx);
        self.burrow = Burrow::load(ctx);
        self.ctx = ctx.clone();
        self.waker.set_context(Some(ctx.clone()));
        self.closing_window = false;
    }

    /// Runs the app in the tray with no window until one is wanted or the app quits,
    /// or with `until_idle`, until nothing is in flight.
    pub fn run_windowless(&mut self, until_idle: bool) {
        self.windowless = true;
        self.waker.set_context(None);
        while !self.window_visible && !self.quitting && !(until_idle && self.idle()) {
            self.tick();
            self.waker.wait(self.next_tick);
        }
        self.windowless = false;
    }

    /// Timers, background results and tray clicks. Runs even while the window is hidden.
    pub fn tick(&mut self) {
        while let Ok(job) = self.jobs.1.try_recv() { job(self); }
        if !self.windowless { self.window_tick(); }
        let events = self.tray.as_ref().map(Tray::poll).unwrap_or_default();
        for event in events {
            match event {
                tray::Event::Activate if self.window_visible => self.hide_window(),
                tray::Event::Activate | tray::Event::Open => { self.show_window(); self.poll(); }
                tray::Event::Toggle => self.toggle_vpn(false),
                tray::Event::Logs => self.open_logs(),
                tray::Event::Quit => self.quit(),
            }
        }
        self.background_tick();
    }

    /// The part of `tick` that reads the window's input.
    pub(super) fn window_tick(&mut self) {
        // eframe makes the window visible once its first frame is painted, so hide it again right after.
        if self.hide_after_first_frame {
            if self.ctx.cumulative_pass_nr() > 0 {
                self.hide_after_first_frame = false;
                if !self.window_visible { self.hide_window(); }
            } else { self.ctx.request_repaint(); }
        }
        // The window came back without the tray, for example from the taskbar.
        if self.ctx.input(|i| i.events.contains(&egui::Event::WindowFocused(true))) { self.window_visible = true; }
        if self.ctx.input(|i| i.viewport().close_requested()) && !self.quitting && !self.closing_window {
            // Clicking the close button or pressing Alt+F4 focuses the window first, so a close request for a window
            // in the tray or in the background comes from the system: the desktop ending the session (on Wayland,
            // KWin closes every window at logout and reboot, then lists the ones that stayed open), an installer, or
            // taskkill. Quit instead of blocking it. The service keeps the tunnel and kill switch as they are.
            let from_user = self.window_visible && self.ctx.input(|i| i.viewport().focused) != Some(false);
            if self.settings.on(CLOSE_TO_TRAY) && self.tray.is_some() && from_user {
                self.ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                self.hide_window();
            } else {
                info("Closing on a window close request");
                self.quitting = true;
            }
        }
    }

    /// Timers and polling, with or without a window.
    pub(super) fn background_tick(&mut self) {
        if self.smoke { return; }
        let now = Instant::now();
        if self.startup_at.is_some_and(|t| now >= t) {
            self.startup_at = None;
            self.poll();
            self.refresh_regions();
        }
        if self.reconnect_at.is_some_and(|t| now >= t) { self.reconnect_at = None; self.refresh_connection(); }
        if self.auto_connect_retry_at.is_some_and(|t| now >= t) {
            self.auto_connect_retry_at = None;
            self.auto_connect_pending = true;
            self.poll();
        }
        if self.update_tick_at.is_some_and(|t| now >= t) {
            self.update_tick_at = Some(now + Duration::from_secs(60));
            self.auto_update_tick();
        }
        let view = self.view();
        if view.interval != self.poll_interval {
            self.poll_interval = view.interval;
            self.poll_at = Some(now + view.interval);
        }
        if self.poll_at.is_some_and(|t| now >= t) {
            self.poll_at = Some(now + self.poll_interval);
            self.poll();
        }
        if let Some(tray) = self.tray.as_mut() {
            tray.update(&format!("Mustela VPN · {}", view.text), view.tray_action, view.power_enabled);
        }
        let mut next = [self.poll_at, self.reconnect_at, self.update_tick_at, self.startup_at, self.auto_connect_retry_at].into_iter().flatten()
            .min().map_or(Duration::from_secs(60), |t| t.saturating_duration_since(now));
        // The connected-for clock ticks every second, but only the window shows it.
        if let Some(clock) = self.connected_clock.filter(|_| view.show_duration && self.window_visible) {
            next = next.min(Duration::from_millis(1005 - u64::from(clock.elapsed().subsec_millis())));
        }
        self.next_tick = next.max(Duration::from_millis(20));
        if !self.windowless { self.ctx.request_repaint_after(self.next_tick); }
    }

    /// After a system window move the button release never arrives, so egui
    /// would keep treating the button as held and stop showing hover effects.
    pub fn release_after_drag(&mut self, raw: &mut egui::RawInput) {
        if !std::mem::take(&mut self.drag_release) { return; }
        let pos = self.ctx.input(|i| i.pointer.latest_pos()).unwrap_or_default();
        raw.events.push(egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed: false,
            modifiers: Default::default() });
    }
}

impl eframe::App for App {
    fn logic(&mut self, _ctx: &egui::Context, _frame: &mut eframe::Frame) { self.tick(); }
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) { self.draw(ui); }
    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw_input: &mut egui::RawInput) { self.release_after_drag(raw_input); }
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        if title_bar::ROUNDED > 0.0 { [0.0; 4] } else { self.palette.ground.to_normalized_gamma_f32() }
    }
}

/// One window of the app. The app itself is shared, so it lives on after the window closes.
pub struct Window(pub std::rc::Rc<std::cell::RefCell<App>>);

impl eframe::App for Window {
    fn logic(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) { self.0.borrow_mut().logic(ctx, frame); }
    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) { eframe::App::ui(&mut *self.0.borrow_mut(), ui, frame); }
    fn raw_input_hook(&mut self, ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        self.0.borrow_mut().raw_input_hook(ctx, raw_input);
    }
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] { self.0.borrow().clear_color(visuals) }
}
