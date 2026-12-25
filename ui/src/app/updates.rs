//! Checking for app updates and installing them. With Auto update on, an update
//! installs and the app restarts into it with no question asked, but never while
//! the VPN is connected: it waits for a disconnect, or for the next connect.
use super::*;

/// The settings key that keeps a found release across restarts.
const READY: &str = "readyUpdate";
/// The last release whose installation started. If it failed, Auto update does not try it over and over.
const TRIED: &str = "triedUpdate";

/// `release` when it is a tag newer than this build.
fn newer(release: &str) -> Option<String> {
    let version = release.strip_prefix('v').and_then(parse_version).filter(|v| v.iter().all(|part| *part < 1_000_000_000))?;
    (Some(version) > parse_version(VERSION)).then(|| release.to_owned())
}

/// The release an earlier run found but could not install yet.
pub(super) fn ready(settings: &Settings) -> Option<String> {
    let installed = cfg!(windows) || !platform::app_image().is_empty();
    settings.string(READY).filter(|_| installed).and_then(newer)
}

impl App {

    pub(super) fn auto_update_tick(&mut self) {
        if !self.settings.on(AUTO_UPDATE) || !self.updates_enabled || self.install_ready_update(false) { return; }
        if self.update_checked.is_none_or(|t| t.elapsed() > Duration::from_secs(6 * 60 * 60)) { self.check_updates(false); }
    }

    /// The Updates button: installs a found update now, even while connected, or looks for one.
    pub(super) fn update_clicked(&mut self) {
        match self.update_ready.clone() {
            Some(release) => self.install_update(release, true, false),
            None => self.check_updates(true),
        }
    }

    pub(super) fn check_updates(&mut self, manual: bool) {
        self.update_checked = Some(Instant::now());
        self.updates_enabled = false;
        self.updates_label = "Checking…".into();
        self.background(|| invoke("check_updates", "", ""), move |app, reply| {
            app.set_update_ready(app.update_ready.clone());
            let release = text(&reply, "mustela");
            if release.is_empty() {
                if manual {
                    let message = text(&reply, "message");
                    app.error(if message.is_empty() { "The release check is unavailable." } else { &message });
                }
                return;
            }
            let Some(release) = newer(&release) else {
                if manual { app.tell("Up to date", "You’re running the latest version of Mustela VPN."); }
                return;
            };
            #[cfg(not(windows))]
            if platform::app_image().is_empty() {
                // Built from source: there is no AppImage to replace.
                app.updates_label = "Update available".into();
                if manual { app.offer_download(release); }
                return;
            }
            app.set_update_ready(Some(release.clone()));
            if manual && app.can_update(false) { app.install_update(release, true, false); }
            else { app.install_ready_update(false); }
        });
    }

    fn set_update_ready(&mut self, release: Option<String>) {
        self.updates_enabled = true;
        self.updates_label = if release.is_some() { "Update now" } else { "Check for updates" }.into();
        match &release { Some(tag) => self.settings.set(READY, tag), None => self.settings.remove(READY) }
        self.update_ready = release;
    }

    /// Whether restarting now cuts nothing short. `connected` allows an open connection, which is restored after.
    fn can_update(&self, connected: bool) -> bool {
        !self.operation_busy && self.intent == Intent::None && self.modals.is_empty()
            && (self.vpn_state == "disconnected" || connected && self.vpn_state == "connected")
    }

    /// Installs an update that waited, if Auto update is on and nothing is in the way.
    /// `connect` connects after the restart.
    pub(super) fn install_ready_update(&mut self, connect: bool) -> bool {
        if !self.settings.on(AUTO_UPDATE) || !self.updates_enabled || !self.can_update(false) || !mustela_core::online() { return false; }
        let Some(release) = self.update_ready.clone().filter(|tag| self.settings.string(TRIED) != Some(tag)) else { return false };
        self.install_update(release, false, connect);
        true
    }

    /// Downloads and installs `release`, then restarts into it as the app is now: in the tray
    /// or with its window, and connected again if it was.
    fn install_update(&mut self, release: String, manual: bool, connect: bool) {
        self.updates_enabled = false;
        self.updates_label = "Downloading…".into();
        info(&format!("Downloading Mustela VPN {release}"));
        let tag = release.clone();
        self.background(move || invoke("download_update", &tag, platform::UPDATE_PACKAGE), move |app, reply| {
            if !flag(&reply, "ok") { return app.update_failed(&text(&reply, "message"), manual, connect); }
            // A connection made during the download is not cut: the update waits again.
            if !app.can_update(manual) {
                app.set_update_ready(Some(release));
                app.auto_connect_pending |= connect;
                return;
            }
            app.updates_label = "Installing…".into();
            app.settings.set(TRIED, &release);
            let mut args = vec![platform::UPDATED];
            if !app.window_visible { args.push("--tray"); }
            if connect || app.vpn_state == "connected" { args.push("--connect"); }
            let path = PathBuf::from(text(&reply, "path"));
            app.background(move || match platform::install_update(&release, &path, &args) {
                Ok(()) => Object::new(),
                Err(message) => Object::from_iter([("message".to_owned(), message.into())]),
            }, move |app, reply| {
                let message = text(&reply, "message");
                if message.is_empty() { app.quit(); } else { app.update_failed(&message, manual, connect); }
            });
        });
    }

    /// Forgets the release until the next check, so a failing update cannot hold up connecting.
    fn update_failed(&mut self, message: &str, manual: bool, connect: bool) {
        self.set_update_ready(None);
        self.auto_connect_pending |= connect;
        let message = format!("The update could not be installed: {message}");
        if manual { self.error(&message); } else { warn(&message); }
    }

    #[cfg(not(windows))]
    fn offer_download(&mut self, release: String) {
        let body = format!("Mustela VPN {} is available. You have {VERSION}.\n\nDownload it now?", &release[1..]);
        self.prompt("Update available", &body, Some("Download"), "Cancel", move |app, accepted| {
            if accepted { app.download_app_image(release); }
        });
    }

    #[cfg(not(windows))]
    fn download_app_image(&mut self, release: String) {
        let filename = format!("MustelaVPN-{release}-x86_64.AppImage");
        let (sender, waker) = (self.jobs.0.clone(), self.waker.clone());
        std::thread::spawn(move || {
            let mut dialog = rfd::FileDialog::new().set_title("Save Mustela VPN update").set_file_name(&filename)
                .add_filter("AppImage", &["AppImage"]);
            if let Some(home) = std::env::var_os("HOME") { dialog = dialog.set_directory(PathBuf::from(home).join("Downloads")); }
            let destination = dialog.save_file();
            let _ = sender.send(Box::new(move |app: &mut App| {
                if let Some(destination) = destination { app.download_to(release, destination); }
            }));
            waker.wake();
        });
    }

    #[cfg(not(windows))]
    fn download_to(&mut self, release: String, destination: PathBuf) {
        self.updates_enabled = false;
        self.updates_label = "Downloading…".into();
        self.background(move || invoke("download_update", &release, platform::UPDATE_PACKAGE), move |app, reply| {
            app.set_update_ready(None);
            if !flag(&reply, "ok") { app.error(&text(&reply, "message")); return; }
            if !platform::save_update(&PathBuf::from(text(&reply, "path")), &destination, Some(0o700)) {
                app.error(&format!("Could not save the update to {}.", destination.display()));
                return;
            }
            app.tell("Update ready", &format!("Open the AppImage to install or update the system service.\n\n{}", destination.display()));
        });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_newer_release_tags_are_updates() {
        assert_eq!(super::newer("v999.0.0").as_deref(), Some("v999.0.0"));
        for tag in ["v0.0.1", "999.0.0", "latest", ""] { assert_eq!(super::newer(tag), None); }
        assert_eq!(super::newer(&format!("v{}", super::VERSION)), None);
    }
}
