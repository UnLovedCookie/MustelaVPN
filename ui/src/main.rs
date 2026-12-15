//! Mustela VPN desktop app, built with egui.
#![cfg_attr(windows, windows_subsystem = "windows")]
mod app;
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
use std::ffi::{c_char, CStr};
use std::fs::OpenOptions;
use std::rc::Rc;

/// The core reports its diagnostics here; they go to app.log.
///
/// # Safety
/// Both pointers must be null or valid NUL-terminated strings.
#[no_mangle]
pub unsafe extern "C" fn mustela_log_backend(level: *const c_char, message: *const c_char) {
    if level.is_null() || message.is_null() { return; }
    let (level, message) = unsafe { (CStr::from_ptr(level), CStr::from_ptr(message)) };
    let _ = std::panic::catch_unwind(|| diagnostics::append(&level.to_string_lossy(), &message.to_string_lossy()));
}

// Only the service runs the Go MASQUE transport. These definitions satisfy the
// shared Rust core, so the desktop process carries no Go runtime.
#[cfg(unix)]
mod masque_stubs {
    use std::ffi::{c_char, c_int};
    extern "C" { fn strdup(text: *const c_char) -> *mut c_char; }
    #[no_mangle]
    pub extern "C" fn mustela_masque_endpoint() -> *mut c_char { std::ptr::null_mut() }
    #[no_mangle]
    pub extern "C" fn mustela_masque_start(_: c_int) -> *mut c_char {
        unsafe { strdup(c"MASQUE runs in the Mustela VPN service.".as_ptr()) }
    }
    #[no_mangle]
    pub extern "C" fn mustela_masque_stop() {}
}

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
    #[cfg(windows)]
    if args.len() > 1 && args.len() < 5 && args[0] == "--request" {
        // Diagnostics and CI: run one controller request as this user and print its JSON reply.
        let get = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
        let reply = app::invoke(get(1), get(2), get(3));
        println!("{}", serde_json::Value::Object(reply.clone()));
        return if reply.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) { 0.into() } else { 1.into() };
    }
    if args.iter().any(|a| a == "--version") { println!("{}", app::VERSION); return std::process::ExitCode::SUCCESS; }
    if args.iter().any(|a| a == "--smoke-test") { return smoke::run(); }
    #[cfg(unix)]
    {
        extern "C" { fn geteuid() -> u32; }
        if unsafe { geteuid() } == 0 {
            eprintln!("Run Mustela VPN as your regular user.");
            return std::process::ExitCode::FAILURE;
        }
    }

    let Some(data) = diagnostics::data_directory().filter(|d| diagnostics::prepare_data_directory(d)) else {
        return run_message("Couldn’t open Mustela VPN", "The Mustela VPN data directory could not be opened safely.");
    };
    // A restart after an update waits for the previous copy to quit.
    let restarted = args.iter().any(|a| a == "--update-service");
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
    if let Some(previous) = platform::legacy_lock().filter(|p| p.exists()) {
        if lock(&previous).is_none() {
            return run_message("Mustela VPN is running", "Quit the previous Mustela VPN from the tray before opening this copy.");
        }
    }
    let mut settings = settings::Settings::open(data.join("settings.ini"));
    platform::migrate(&data, &mut settings);
    let log_path = diagnostics::initialize();
    diagnostics::info(&format!("Mustela VPN {} started; PID {} log: {}", app::VERSION, std::process::id(),
        log_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default()));

    #[cfg(not(windows))]
    if !platform::app_image().is_empty() && platform::service_version().as_deref() != Some(app::VERSION) {
        if let Some(code) = setup_service(restarted) { return code; }
    }

    let logo = theme::decode(theme::LOGO);
    let in_tray = args.iter().any(|a| a == "--tray");
    let tray = start_tray(&logo, in_tray);
    let visible = !(in_tray && tray.is_some());
    let icon = std::sync::Arc::new(egui::IconData { width: logo.width(), height: logo.height(), rgba: logo.into_raw() });
    // The app outlives its window: on Wayland, where a window cannot be hidden, going to the tray closes the
    // window and the app keeps running in `run_windowless` until the tray asks for a new one.
    let app = Rc::new(RefCell::new(app::App::new(&egui::Context::default(), settings, log_path, tray, visible, false)));
    let mut result = Ok(());
    loop {
        if !app.borrow().window_wanted() && platform::wayland_window() { app.borrow_mut().run_windowless(); }
        if app.borrow().quitting() { break; }
        let viewport = egui::ViewportBuilder::default()
            .with_title("Mustela VPN")
            .with_app_id("mustela")
            .with_inner_size([app::WIDTH, app::HEIGHT])
            .with_resizable(false)
            .with_maximize_button(false)
            .with_visible(app.borrow().window_wanted())
            .with_icon(icon.clone());
        let options = eframe::NativeOptions { viewport, centered: true, ..Default::default() };
        let window_app = app.clone();
        result = eframe::run_native("Mustela VPN", options, Box::new(move |cc| {
            window_app.borrow_mut().attach(&cc.egui_ctx);
            Ok(Box::new(app::Window(window_app)))
        }));
        if result.is_err() || !app.borrow().closed_to_tray() { break; }
    }
    diagnostics::info(&format!("Application exiting: {}", if result.is_ok() { 0 } else { 1 }));
    if let Err(error) = result { return fail("Could not open the window", &error.to_string()); }
    std::process::ExitCode::SUCCESS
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
fn setup_service(restarted: bool) -> Option<std::process::ExitCode> {
    let upgrade = std::path::Path::new(platform::INSTALLED_SERVICE).exists();
    let (title, body, action) = if upgrade {
        ("Update VPN service", "Update the separate VPN service. Any active Mustela VPN connection will disconnect.", "Update")
    } else {
        ("Set up Mustela VPN", "Install the separate system service for connections, DNS, and the kill switch.", "Set up")
    };
    // A restart from the update prompt was already approved.
    if !(upgrade && restarted) && dialog::show(title, body, Some(action)) != Some(true) {
        return Some(std::process::ExitCode::SUCCESS);
    }
    // A running service of an older release updates itself without an
    // administrator prompt. Otherwise the installer asks for approval.
    let mut reason = None;
    if upgrade && platform::service_version().is_some() {
        match dialog::update_service() {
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

/// Stand-alone dialogs, shown in their own small window.
mod dialog {
    use crate::theme::{self, Palette};
    use eframe::egui::{self, vec2, Color32, Stroke, StrokeKind};
    use std::sync::{Arc, Mutex};

    struct Dialog {
        title: String,
        body: String,
        action: Option<String>,
        answer: Arc<Mutex<Option<bool>>>,
        work: Option<std::sync::mpsc::Receiver<Result<(), String>>>,
        palette: Option<Palette>,
    }

    impl eframe::App for Dialog {
        fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
            let palette = *self.palette.get_or_insert_with(|| {
                theme::install_fonts(ui.ctx());
                Palette::new(ui.ctx().theme() == egui::Theme::Dark)
            });
            if let Some(result) = self.work.as_ref().and_then(|w| w.try_recv().ok()) {
                *self.answer.lock().unwrap() = Some(result.is_ok());
                if let Err(message) = result { self.body = message; }
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            }
            egui::Frame::NONE.fill(palette.window).inner_margin(egui::Margin::symmetric(18, 16)).show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                ui.spacing_mut().item_spacing.y = 12.0;
                ui.label(egui::RichText::new(&self.title).font(theme::semibold(17.0)).color(palette.text));
                ui.add(egui::Label::new(egui::RichText::new(&self.body).font(theme::regular(theme::REGULAR)).color(palette.text)).wrap());
                if self.work.is_some() {
                    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 6.0), egui::Sense::hover());
                    ui.painter().rect_filled(rect, 4.0, palette.alternate);
                    let t = (ui.input(|i| i.time) * 0.8).fract() as f32;
                    let chunk = rect.width() * 0.3;
                    let x = rect.min.x - chunk + (rect.width() + chunk) * t;
                    let bar = egui::Rect::from_min_max(egui::pos2(x.max(rect.min.x), rect.min.y), egui::pos2((x + chunk).min(rect.max.x), rect.max.y));
                    ui.painter().rect_filled(bar, 4.0, theme::ACCENT);
                    ui.ctx().request_repaint();
                    return;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let button = |ui: &mut egui::Ui, text: &str, primary: bool| {
                        let font = theme::regular(theme::REGULAR);
                        let width = ui.fonts_mut(|f| f.layout_no_wrap(text.to_owned(), font.clone(), Color32::WHITE).size().x) + 28.0;
                        let (rect, response) = ui.allocate_exact_size(vec2(width, 30.0), egui::Sense::click());
                        let (fill, ink, border) = if primary { (theme::ACCENT, theme::ACCENT_INK, theme::ACCENT) }
                            else { (palette.alternate, palette.text, if response.hovered() { theme::ACCENT } else { palette.mid }) };
                        ui.painter().rect(rect.shrink(0.5), 10.0, fill, Stroke::new(1.0, border), StrokeKind::Middle);
                        ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, text, font, ink);
                        response.clicked()
                    };
                    let primary = self.action.clone().unwrap_or_else(|| "Done".into());
                    if button(ui, &primary, true) {
                        *self.answer.lock().unwrap() = Some(true);
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    if self.action.is_some() && button(ui, "Cancel", false) {
                        *self.answer.lock().unwrap() = Some(false);
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
        }
    }

    fn run(dialog: Dialog, title: &str) -> Option<bool> {
        let answer = dialog.answer.clone();
        // About 50 characters fit on a line; grow for longer messages, such as errors.
        let lines = dialog.body.split('\n').map(|line| line.chars().count().div_ceil(50).max(1)).sum::<usize>();
        let height = (170.0 + lines.saturating_sub(3) as f32 * 20.0).min(360.0);
        let viewport = egui::ViewportBuilder::default().with_title(title).with_app_id("mustela")
            .with_inner_size([384.0, height]).with_resizable(false).with_maximize_button(false);
        let options = eframe::NativeOptions { viewport, centered: true, ..Default::default() };
        eframe::run_native(title, options, Box::new(move |_| Ok(Box::new(dialog)))).ok()?;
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

    /// Asks the running service to update itself to this release.
    #[cfg(not(windows))]
    pub fn update_service() -> Result<(), String> {
        progress("Updating Mustela VPN", "Updating the VPN service…", || {
            let reply = crate::app::invoke("service_update", "", "");
            if reply.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) { return Ok(()); }
            Err(reply.get("message").and_then(|v| v.as_str()).unwrap_or("The service did not update.").to_owned())
        }).unwrap_or_else(|| Err("The service update was interrupted.".into()))
    }
}
