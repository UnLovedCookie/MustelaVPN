//! Mustela VPN desktop app, built with egui.
#![cfg_attr(windows, windows_subsystem = "windows")]
mod app;
mod burrow;
mod diagnostics;
mod platform;
mod settings;
mod smoke;
mod theme;
mod tray;
mod wake;
mod widgets;

use eframe::egui;
use std::cell::RefCell;
use std::fs::OpenOptions;
use std::rc::Rc;

fn fail(title: &str, body: &str) -> std::process::ExitCode {
    diagnostics::warn(&format!("{title}: {body}"));
    std::process::ExitCode::FAILURE
}

/// Takes the per-user instance lock. A previous build holding the same file
/// also holds an OS lock on it, so it is detected too.
fn lock(path: &std::path::Path) -> Option<std::fs::File> {
    let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path).ok()?;
    file.try_lock().ok()?;
    Some(file)
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() > 1 && args.len() < 5 && args[0] == "--request" {
        // Diagnostics and CI: run one controller request as this user and print its JSON reply.
        let get = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
        let reply = app::invoke(get(1), get(2), get(3));
        println!("{}", serde_json::Value::Object(reply.clone()));
        return if reply.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) { 0.into() } else { 1.into() };
    }
    if args.iter().any(|a| a == "--version") { println!("{}", app::VERSION); return std::process::ExitCode::SUCCESS; }
    if args.iter().any(|a| a == "--smoke-test") { return smoke::run(); }
    #[cfg(windows)]
    if args.len() > 2 && args[0] == platform::FINISH_UPDATE {
        return if platform::finish_update(&args[1], &args[2], &args[3..]) { 0.into() } else { 1.into() };
    }
    #[cfg(unix)]
    if mustela_core::is_admin() {
        eprintln!("Run Mustela VPN as your regular user.");
        return std::process::ExitCode::FAILURE;
    }

    let Some(data) = mustela_core::data_directory() else {
        return run_message("Couldn’t open Mustela VPN", "The Mustela VPN data directory could not be opened safely.");
    };
    // A restart after an update waits for the previous copy to quit.
    let restarted = args.iter().any(|a| a == platform::UPDATED);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(if restarted { 15 } else { 0 });
    let instance = loop {
        match lock(&data.join("instance.lock")) {
            Some(file) => break Some(file),
            None if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(250)),
            None => break None,
        }
    };
    let Some(_lock) = instance else {
        eprintln!("Mustela VPN is already running in the tray.");
        return std::process::ExitCode::SUCCESS;
    };
    let settings = settings::Settings::open(data.join("settings.ini"));
    let log_path = diagnostics::initialize();
    mustela_core::set_logger(diagnostics::append);
    diagnostics::info(&format!("Mustela VPN {} started; PID {} log: {}", app::VERSION, std::process::id(),
        log_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default()));

    let in_tray = args.iter().any(|a| a == "--tray");
    #[cfg(windows)]
    platform::clean_up_update();
    #[cfg(not(windows))]
    if !platform::app_image().is_empty() && !mustela_core::service_current() {
        if let Some(code) = setup_service(restarted, in_tray) { return code; }
    }

    if let Some(version) = mustela_core::service_version().filter(|version| version != app::VERSION) {
        diagnostics::warn(&format!("This app is {} and the VPN service is {version}", app::VERSION));
    }

    let logo = theme::decode(theme::LOGO);
    let tray = start_tray(&logo, in_tray);
    #[cfg(not(windows))]
    if args.iter().any(|a| a == RESTARTED) { tray::Placeholder::release(); }
    let visible = !(in_tray && tray.is_some());
    let icon = std::sync::Arc::new(egui::IconData { width: logo.width(), height: logo.height(), rgba: logo.into_raw() });
    // The app outlives its window: on Wayland, where a window cannot be hidden, going to the tray closes the
    // window and the app keeps running in `run_windowless` until the tray asks for a new one.
    let app = Rc::new(RefCell::new(app::App::new(&egui::Context::default(), settings, log_path, tray, visible, false)));
    if args.iter().any(|a| a == RESTARTED) { app.borrow_mut().resume(); }
    if restarted { app.borrow_mut().resume_updated(args.iter().any(|a| a == "--connect")); }
    let mut result = Ok(());
    let mut graphics_loaded = false;
    loop {
        if !app.borrow().window_wanted() && platform::wayland_window() {
            app.borrow_mut().run_windowless(graphics_loaded);
            if graphics_loaded && !app.borrow().window_wanted() && !app.borrow().quitting() {
                // The graphics driver stays loaded after its window closes, about 100 MB on a laptop
                // with two GPUs. Once idle, start over in the tray, which loads none.
                restart_in_tray();
                graphics_loaded = false;
                continue;
            }
        }
        if app.borrow().quitting() { break; }
        let viewport = app::title_bar::viewport("Mustela VPN", [app::WIDTH, app::HEIGHT])
            .with_visible(app.borrow().window_wanted())
            .with_icon(icon.clone());
        let options = eframe::NativeOptions { viewport, centered: true, ..Default::default() };
        let window_app = app.clone();
        result = eframe::run_native("Mustela VPN", options, Box::new(move |cc| {
            window_app.borrow_mut().attach(&cc.egui_ctx);
            Ok(Box::new(app::Window(window_app)))
        }));
        graphics_loaded = true;
        if result.is_err() || !app.borrow().closed_to_tray() { break; }
    }
    diagnostics::info(&format!("Application exiting: {}", if result.is_ok() { 0 } else { 1 }));
    if let Err(error) = result { return fail("Could not open the window", &error.to_string()); }
    std::process::ExitCode::SUCCESS
}

const RESTARTED: &str = "--restarted-in-tray";

/// Replaces this process with a fresh copy in the tray. Returns only if that failed.
fn restart_in_tray() {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        diagnostics::info("Restarting in the tray to unload the graphics driver");
        let placeholder = tray::Placeholder::new()
            .inspect_err(|error| diagnostics::warn(&format!("The tray icon will flicker during the restart: {error}")));
        let stdin = placeholder.as_ref().ok().and_then(|p| p.stdin().ok()).unwrap_or_else(std::process::Stdio::null);
        // Files open with close-on-exec, so the new copy can take the instance lock.
        let error = match std::env::current_exe() {
            Ok(exe) => std::process::Command::new(exe).args(["--tray", RESTARTED]).stdin(stdin).exec(),
            Err(error) => error,
        };
        diagnostics::warn(&format!("Could not restart in the tray: {error}"));
    }
}

/// At login the desktop's tray can come up after the app, so a start in the tray waits a little for it.
fn start_tray(logo: &image::RgbaImage, in_tray: bool) -> Option<tray::Tray> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(if in_tray { 20 } else { 0 });
    loop {
        if let Some(tray) = tray::Tray::new(logo) { return Some(tray); }
        if std::time::Instant::now() >= deadline {
            diagnostics::info("No system tray is available, so the window opens.");
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

/// A small window with one message, for failures before the main window opens.
fn run_message(title: &str, body: &str) -> std::process::ExitCode {
    let (title, body) = (title.to_owned(), body.to_owned());
    let _ = dialog::show(&title, &body, None);
    fail(&title, &body)
}

/// The AppImage installs or updates the system service before the window opens.
#[cfg(not(windows))]
fn setup_service(restarted: bool, in_tray: bool) -> Option<std::process::ExitCode> {
    let upgrade = std::path::Path::new(platform::INSTALLED_SERVICE).exists();
    let (title, body, action) = if upgrade {
        ("Update VPN service", "Update the separate VPN service. Any active Mustela VPN connection will disconnect.", "Update")
    } else {
        ("Set up Mustela VPN", "Install the separate system service for connections, DNS, and the kill switch.", "Set up")
    };
    // An app update brings its service along without asking.
    if !(upgrade && restarted) && dialog::show(title, body, Some(action)) != Some(true) {
        return Some(std::process::ExitCode::SUCCESS);
    }
    // A running service of an older release updates itself without an
    // administrator prompt. Otherwise the installer asks for approval.
    let mut reason = None;
    if upgrade && mustela_core::service_version().is_some() {
        match if restarted && in_tray { update_service() } else { dialog::update_service() } {
            Ok(()) => return None,
            Err(message) => {
                diagnostics::warn(&format!("Service self-update failed: {message}"));
                reason = Some(message);
            }
        }
    }
    match dialog::install(reason.as_deref()) {
        Ok(()) => None,
        Err(message) => {
            let _ = dialog::show("Installation stopped", &message, None);
            Some(std::process::ExitCode::FAILURE)
        }
    }
}

/// Asks the running service to update itself to this release.
#[cfg(not(windows))]
fn update_service() -> Result<(), String> {
    let reply = app::invoke("service_update", "", "");
    if reply.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) { return Ok(()); }
    Err(reply.get("message").and_then(|v| v.as_str()).unwrap_or("The service did not update.").to_owned())
}

/// Stand-alone dialogs, shown in their own small window.
mod dialog {
    use crate::app::title_bar;
    use crate::theme::{self, Palette};
    use crate::widgets;
    use eframe::egui::{self, vec2};
    use std::sync::{Arc, Mutex};

    struct Dialog {
        title: String,
        body: String,
        action: Option<String>,
        answer: Arc<Mutex<Option<bool>>>,
        work: Option<std::sync::mpsc::Receiver<Result<(), String>>>,
        palette: Option<Palette>,
    }

    const WIDTH: f32 = 384.0;

    impl Dialog {
        /// Draws the dialog and returns the height it needs.
        fn draw(&mut self, ui: &mut egui::Ui) -> f32 {
            let palette = *self.palette.get_or_insert_with(|| theme::palette(ui.ctx().theme() == egui::Theme::Dark, 0.0));
            let window = ui.max_rect();
            title_bar::background(ui, palette.ground);
            title_bar::move_window(ui, window, "window-drag");
            let height = egui::Frame::NONE.inner_margin(16.0).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 12.0;
                ui.label(egui::RichText::new(&self.title).font(theme::semibold(17.0)).color(palette.text));
                ui.add(egui::Label::new(egui::RichText::new(&self.body).font(theme::regular(theme::REGULAR)).color(palette.text)).wrap());
                if self.work.is_some() { return widgets::busy_bar(ui, &palette); }
                let decline = self.action.is_some().then_some("Cancel");
                if let Some(answer) = widgets::dialog_buttons(ui, self.action.as_deref().unwrap_or("Done"), decline, &palette) {
                    *self.answer.lock().unwrap() = Some(answer);
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }).response.rect.height().ceil();
            title_bar::buttons(ui, window, true, false, &palette);
            height
        }

        /// The height the dialog needs, measured without a window so that it opens at the right size.
        fn height(&mut self) -> f32 {
            let ctx = egui::Context::default();
            theme::install_fonts(&ctx);
            let screen_rect = Some(egui::Rect::from_min_size(egui::Pos2::ZERO, vec2(WIDTH, 1000.0)));
            let mut height = 0.0;
            ctx.run_ui(egui::RawInput { screen_rect, ..Default::default() }, |ui| height = self.draw(ui)).textures_delta.clear();
            self.palette = None;
            height
        }
    }

    impl eframe::App for Dialog {
        fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
            if let Some(result) = self.work.as_ref().and_then(|w| w.try_recv().ok()) {
                *self.answer.lock().unwrap() = Some(result.is_ok());
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            }
            self.draw(ui);
        }
        fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] { [0.0; 4] }
    }

    fn run(mut dialog: Dialog, title: &str) -> Option<bool> {
        let answer = dialog.answer.clone();
        let viewport = title_bar::viewport(title, [WIDTH, dialog.height()]);
        let options = eframe::NativeOptions { viewport, centered: true, ..Default::default() };
        eframe::run_native(title, options, Box::new(move |cc| {
            theme::install_fonts(&cc.egui_ctx);
            Ok(Box::new(dialog))
        })).ok()?;
        let result = *answer.lock().unwrap();
        result
    }

    /// Shows a message, or a question with `action` and Cancel. Returns the answer.
    pub fn show(title: &str, body: &str, action: Option<&str>) -> Option<bool> {
        run(Dialog { title: title.into(), body: body.into(), action: action.map(Into::into),
            answer: Default::default(), work: None, palette: None }, title)
    }

    /// Runs `work` behind a progress window and returns its result.
    #[cfg(not(windows))]
    fn progress(title: &str, body: &str, work: impl FnOnce() -> Result<(), String> + Send + 'static) -> Option<Result<(), String>> {
        let (sender, receiver) = std::sync::mpsc::channel();
        let error = Arc::new(Mutex::new(String::new()));
        let saved = error.clone();
        std::thread::spawn(move || {
            let result = work();
            if let Err(message) = &result { *saved.lock().unwrap() = message.clone(); }
            let _ = sender.send(result);
        });
        let finished = run(Dialog { title: title.into(), body: body.into(), action: None,
            answer: Default::default(), work: Some(receiver), palette: None }, title);
        let message = error.lock().unwrap().clone();
        match finished {
            Some(true) => Some(Ok(())),
            _ if !message.is_empty() => Some(Err(message)),
            _ => None,
        }
    }

    /// Runs the AppImage's service installer behind a progress window.
    #[cfg(not(windows))]
    pub fn install(self_update_error: Option<&str>) -> Result<(), String> {
        let prompt = "Approve the system service change in your desktop’s authorization prompt.";
        // Say why a password is needed when the service could not update itself.
        let body = match self_update_error {
            Some(error) => format!("The VPN service could not update itself: {error}\n\n{prompt}"),
            None => prompt.to_owned(),
        };
        progress("Setting up Mustela VPN", &body, crate::platform::install_app_image)
            .unwrap_or_else(|| Err("Installation was cancelled or administrator authorization was unavailable.".into()))
    }

    /// `update_service` behind a progress window.
    #[cfg(not(windows))]
    pub fn update_service() -> Result<(), String> {
        progress("Updating Mustela VPN", "Updating the VPN service…", super::update_service)
            .unwrap_or_else(|| Err("The service update was interrupted.".into()))
    }
}
