//! Checking for, downloading and installing app updates.
use super::*;

impl App {

    pub(super) fn auto_update_tick(&mut self) {
        #[cfg(windows)]
        if self.updating { return; }
        if !self.auto_update || !self.updates_enabled { return; }
        if self.update_checked.is_none_or(|t| t.elapsed() > Duration::from_secs(6 * 60 * 60)) { self.check_updates(false); }
    }

    pub(super) fn check_updates(&mut self, manual: bool) {
        self.update_checked = Some(Instant::now());
        self.updates_enabled = false;
        self.updates_label = "Checking…".into();
        self.background(|| invoke("check_updates", "", ""), move |app, reply| {
            app.updates_enabled = true;
            app.updates_label = "Check for updates".into();
            let release = text(&reply, "mustela");
            let version = release.strip_prefix('v').and_then(parse_version)
                .filter(|v| v.iter().all(|part| *part < 1_000_000_000));
            let Some(version) = version else {
                if manual {
                    let message = text(&reply, "message");
                    app.error(if message.is_empty() { "The release check is unavailable." } else { &message });
                }
                return;
            };
            if Some(version) <= parse_version(VERSION) {
                if manual { app.tell("Up to date", "You’re running the latest version of Mustela VPN."); }
                return;
            }
            app.offer_update(release, manual);
        });
    }

    #[cfg(windows)]
    pub(super) fn offer_update(&mut self, release: String, manual: bool) {
        // Asked automatically once per release; Check for updates always asks.
        if !manual && self.settings.string("declinedUpdate") == Some(release.as_str()) {
            self.updates_label = "Update available".into();
            return;
        }
        if self.updating { return; }
        let body = format!("Mustela VPN {} is available. You have {VERSION}.\n\nDownload and install it now? The VPN disconnects while it updates.", &release[1..]);
        self.prompt("Update available", &body, Some("Update"), "Cancel", move |app, accepted| {
            if !accepted {
                app.settings.set("declinedUpdate", release);
                app.updates_label = "Update available".into();
                return;
            }
            app.install_update(release);
        });
    }

    #[cfg(windows)]
    pub(super) fn install_update(&mut self, release: String) {
        self.updating = true;
        let progress = self.progress("Updating Mustela VPN", &format!("Downloading Mustela VPN {}…", &release[1..]));
        self.background(move || invoke("download_update", &release, "windows"), move |app, reply| {
            app.close_modal(progress);
            app.updating = false;
            let path = text(&reply, "path");
            if !flag(&reply, "ok") || path.is_empty() {
                let message = text(&reply, "message");
                app.error(if message.is_empty() { "The update could not be downloaded." } else { &message });
                return;
            }
            let Some(dir) = crate::diagnostics::data_directory() else { return };
            let source = PathBuf::from(&path);
            let installer = dir.join(source.file_name().unwrap_or_default());
            if !platform::save_update(&source, &installer, None) {
                app.error(&format!("Could not save the update to {}.", installer.display()));
                return;
            }
            if !platform::run_installer(&installer) {
                app.error("The update was downloaded but not started. Approve the administrator prompt to install it.");
                return;
            }
            app.quit();
        });
    }

    #[cfg(not(windows))]
    pub(super) fn offer_update(&mut self, release: String, manual: bool) {
        // Asked automatically once per release; Check for updates always asks.
        if !manual && self.settings.string("declinedUpdate") == Some(release.as_str()) {
            self.updates_label = "Update available".into();
            return;
        }
        let image = platform::app_image();
        let body = if image.is_empty() {
            format!("Mustela VPN {} is available. You have {VERSION}.\n\nDownload it now?", &release[1..])
        } else {
            format!("Mustela VPN {} is available. You have {VERSION}.\n\nUpdate now? The AppImage keeps its name and location, \
                and the VPN disconnects while the service updates.", &release[1..])
        };
        self.prompt("Update available", &body, Some(if image.is_empty() { "Download" } else { "Update" }), "Cancel",
            move |app, accepted| {
                if accepted { app.download_app_image(release); return; }
                app.settings.set("declinedUpdate", release);
                app.updates_label = "Update available".into();
            });
    }

    #[cfg(not(windows))]
    pub(super) fn download_app_image(&mut self, release: String) {
        let image = platform::app_image();
        if !image.is_empty() {
            match std::fs::canonicalize(&image) {
                Ok(destination) => self.download_to(release, destination, true),
                Err(_) => self.error("The installed AppImage could not be found."),
            }
            return;
        }
        let filename = format!("MustelaVPN-{release}-x86_64.AppImage");
        let (sender, waker) = (self.jobs.0.clone(), self.waker.clone());
        std::thread::spawn(move || {
            let mut dialog = rfd::FileDialog::new().set_title("Save Mustela VPN update").set_file_name(&filename)
                .add_filter("AppImage", &["AppImage"]);
            if let Some(home) = std::env::var_os("HOME") { dialog = dialog.set_directory(PathBuf::from(home).join("Downloads")); }
            let destination = dialog.save_file();
            let _ = sender.send(Box::new(move |app: &mut App| {
                if let Some(destination) = destination { app.download_to(release, destination, false); }
            }));
            waker.wake();
        });
    }

    #[cfg(not(windows))]
    pub(super) fn download_to(&mut self, release: String, destination: PathBuf, replace: bool) {
        let image = platform::app_image();
        let metadata = |path: &str| std::fs::metadata(path).ok().map(|m| (m.len(), m.modified().ok()));
        let previous = metadata(&image);
        let mode = if replace { platform::file_mode(&destination) } else { Some(0o700) };
        self.updates_enabled = false;
        self.updates_label = "Downloading…".into();
        self.background(move || invoke("download_update", &release, "appimage"), move |app, reply| {
            app.updates_enabled = true;
            app.updates_label = "Check for updates".into();
            if !flag(&reply, "ok") { app.error(&text(&reply, "message")); return; }
            if replace && (std::fs::canonicalize(&image).ok() != Some(destination.clone()) || metadata(&image) != previous) {
                app.error("The installed AppImage changed during the download.");
                return;
            }
            if !platform::save_update(&PathBuf::from(text(&reply, "path")), &destination, mode) {
                app.error(&format!("Could not save the update to {}.", destination.display()));
                return;
            }
            if !replace {
                app.tell("Update ready", &format!("Open the AppImage to install or update the system service.\n\n{}", destination.display()));
                return;
            }
            app.prompt("Update ready", "Mustela VPN was updated. Restart it now to finish? The VPN service updates itself after the restart.",
                Some("Restart now"), "Later", move |app, restart| {
                    if !restart { return; }
                    // The new copy updates the service without asking again.
                    if platform::restart_app_image(&destination) { app.quit(); }
                    else { app.error("Could not restart Mustela VPN. Quit and reopen it to finish the update."); }
                });
        });
    }
}
