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
use std::rc::Rc;

fn fail(title: &str, body: &str) -> std::process::ExitCode {
    diagnostics::warn(&format!("{title}: {body}"));
    std::process::ExitCode::FAILURE
}

fn main() -> std::process::ExitCode {
    mustela_core::start_app();
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Runs one controller request and prints its JSON reply, in test builds only: any program could use it.
    #[cfg(feature = "test-requests")]
    if args.first().is_some_and(|arg| arg == "--request") {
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

    // A restart after an update waits for the previous copy to quit.
    let restarted = args.iter().any(|a| a == platform::UPDATED);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(if restarted { 15 } else { 0 });
    let instance = loop {
        match platform::instance() {
            Some(instance) => break Some(instance),
            None if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(250)),
            None => break None,
        }
    };
    let Some(_instance) = instance else {
        eprintln!("Mustela VPN is already running in the tray.");
        return std::process::ExitCode::SUCCESS;
    };
    mustela_core::set_logger(diagnostics::append);
    diagnostics::info(&format!("Mustela VPN {} started; PID {}", app::VERSION, std::process::id()));
    let in_tray = args.iter().any(|a| a == "--tray");
    if !mustela_core::is_installed_app() {
        #[cfg(unix)]
        return run_message("Open the installed app", &format!("Only the installed Mustela VPN may control the VPN service. Open it from the application menu, or run {}", mustela_core::APP));
    }
    // At login the service can still be starting.
    let settings = match settings::Settings::load(std::time::Duration::from_secs(if in_tray { 60 } else { 10 })) {
        Ok(settings) => settings,
        Err(error) => return run_message("Couldn’t open Mustela VPN", &error),
    };
    if settings.on(diagnostics::SAVE) {
        if let Err(error) = diagnostics::save_to_file(true) { diagnostics::warn(&format!("Could not save the log: {error}")); }
    }
    #[cfg(unix)]
    diagnostics::handover::take(&args);
    #[cfg(windows)]
    platform::clean_up_update();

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
    let app = Rc::new(RefCell::new(app::App::new(&egui::Context::default(), settings, tray, visible, false)));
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
                app.borrow().finish();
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
    app.borrow().finish();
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
        let log = diagnostics::handover::pass()
            .inspect_err(|error| diagnostics::warn(&format!("The log starts over: {error}"))).ok();
        // Files open with close-on-exec, so the new copy can take the instance lock.
        let error = match std::env::current_exe() {
            Ok(exe) => std::process::Command::new(exe).args(["--tray", RESTARTED]).args(log.as_ref().map(|(_, argument)| argument)).stdin(stdin).exec(),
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
    dialog::show(&title, &body);
    fail(&title, &body)
}

/// A stand-alone message, shown in its own small window.
mod dialog {
    use crate::app::title_bar;
    use crate::theme::{self, Palette};
    use crate::widgets;
    use eframe::egui::{self, vec2};

    struct Dialog {
        title: String,
        body: String,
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
                if widgets::dialog_buttons(ui, "Done", None, &palette).is_some() { ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close); }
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
        fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) { self.draw(ui); }
        fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] { [0.0; 4] }
    }

    pub fn show(title: &str, body: &str) {
        let mut dialog = Dialog { title: title.into(), body: body.into(), palette: None };
        let viewport = title_bar::viewport(title, [WIDTH, dialog.height()]);
        let options = eframe::NativeOptions { viewport, centered: true, ..Default::default() };
        let _ = eframe::run_native(title, options, Box::new(move |cc| {
            theme::install_fonts(&cc.egui_ctx);
            Ok(Box::new(dialog))
        }));
    }
}
