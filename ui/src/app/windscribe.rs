//! Windscribe: the hashed (anonymous) account, its captcha, data use and
//! region list. The account lives in the service; this only shows it and
//! passes the user's answers on.
use super::*;

/// How often the account's data use is checked while it is shown or connected.
const CHECK_EVERY: Duration = Duration::from_secs(60);

impl App {
    /// Whether a hashed account is saved and signed in.
    pub(crate) fn windscribe_ready(&self) -> bool { flag(&self.windscribe, "account") && flag(&self.windscribe, "signed_in") }

    /// The account row's text: data use, or what is missing.
    pub(crate) fn windscribe_summary(&self) -> String {
        if self.windscribe_busy { return "Setting up…".into(); }
        if self.windscribe.is_empty() { return "Checking…".into(); }
        if !flag(&self.windscribe, "account") { return "No account yet".into(); }
        if !flag(&self.windscribe, "signed_in") { return "Signed out".into(); }
        if flag(&self.windscribe, "out_of_data") {
            let reset = text(&self.windscribe, "reset");
            return if reset.is_empty() { "Free data used up".into() } else { format!("Data used up · resets {reset}") };
        }
        if flag(&self.windscribe, "premium") { return "Pro account".into(); }
        let number = |key: &str| text(&self.windscribe, key).parse::<f64>().ok();
        match (number("used"), number("max")) {
            (Some(used), Some(max)) if max > 0.0 => format!("{} of {} used", gigabytes(used), gigabytes(max)),
            _ => "Signed in".into(),
        }
    }

    /// The tooltip of the account row.
    pub(crate) fn windscribe_tip(&self) -> String {
        let hint = text(&self.windscribe, "hint");
        let mut tip = String::from("A hashed Windscribe account: a random hash is the whole login, with no email or username. \
            Mustela VPN keeps it in the system service. Daily rotation changes the saved free account on the first connection after 24 hours. \
            Right-click the button for more.");
        tip.push_str(if flag(&self.windscribe, "daily") { " Daily rotation enabled." } else { " Daily rotation off." });
        if !hint.is_empty() { tip.push_str(&format!(" Account {hint}.")); }
        let blocked = text(&self.windscribe, "blocked");
        if !blocked.is_empty() { tip = format!("{blocked} {tip}"); }
        tip
    }

    /// Asks the service for the account's summary, at most every minute
    /// unless `now`.
    pub(crate) fn refresh_windscribe(&mut self, now: bool) {
        if self.smoke || self.windscribe_checking || self.windscribe_busy
            || (!now && self.windscribe_checked.is_some_and(|at| at.elapsed() < CHECK_EVERY)) { return; }
        self.windscribe_checking = true;
        self.windscribe_checked = Some(Instant::now());
        self.background(|| invoke("windscribe_account", "", ""), |app, reply| {
            app.windscribe_checking = false;
            if !flag(&reply, "ok") {
                let message = format!("Windscribe account: {}", text(&reply, "message"));
                if std::mem::take(&mut app.windscribe_connect_after) { app.error(&message); } else { warn(&message); }
                return;
            }
            let had_account = flag(&app.windscribe, "signed_in");
            app.windscribe = reply;
            if app.windscribe_ready() && (!had_account || app.windscribe_regions.len() <= 1) {
                app.windscribe_regions_refreshed = None;
                app.refresh_windscribe_regions();
            }
            app.windscribe_data_check();
            // A connect that was waiting to learn whether an account exists.
            if std::mem::take(&mut app.windscribe_connect_after) && app.provider() == "windscribe" {
                app.start_windscribe(false);
                return;
            }
            // First visit with no account: make one, as Windscribe's own apps
            // do on first start. Only the captcha needs the user.
            if app.selected_provider == "windscribe" && !flag(&app.windscribe, "account") && !app.windscribe_offered {
                app.windscribe_offered = true;
                app.create_windscribe_account(false);
            }
        });
    }

    /// While Windscribe is connected and the free data runs out, its servers
    /// stop carrying traffic. Disconnect and say why; Automatic connects to
    /// the next fastest provider instead.
    fn windscribe_data_check(&mut self) {
        if self.active_provider != "windscribe" || !flag(&self.windscribe, "out_of_data")
            || self.operation_busy || self.intent != Intent::None { return; }
        let reason = text(&self.windscribe, "blocked");
        info(&format!("Windscribe data is used up; disconnecting: {reason}"));
        self.error(if reason.is_empty() { WINDSCRIBE_OUT_OF_DATA } else { &reason });
        if self.auto() {
            // Compare again without Windscribe once the tunnel is down.
            self.auto_pick = None;
            self.auto_failed = vec!["windscribe".into()];
            self.restart_after_disconnect = true;
        }
        self.request_vpn(true);
    }

    /// Makes a new hashed account. `connect` connects once it is ready.
    pub(crate) fn create_windscribe_account(&mut self, connect: bool) {
        if self.windscribe_busy || self.smoke { return; }
        self.windscribe_busy = true;
        self.windscribe_connect_after = connect;
        self.background(|| invoke("windscribe_signup", "", ""), |app, reply| app.windscribe_answer(true, reply));
    }

    /// Signs in with `hash`, or with the saved hash when it is empty.
    pub(crate) fn windscribe_sign_in(&mut self, hash: String, connect: bool) {
        if self.windscribe_busy || self.smoke { return; }
        self.windscribe_busy = true;
        self.windscribe_connect_after = connect;
        self.background(move || invoke("windscribe_login", &hash, ""), |app, reply| app.windscribe_answer(false, reply));
    }

    /// Asks for an existing account hash and signs in with it.
    pub(crate) fn ask_windscribe_hash(&mut self) {
        self.ask("Use a Windscribe account", "Paste the account hash of a hashed Windscribe account (0x followed by 32 characters).",
            None, "", "Sign in", |app, hash| {
                if let Some(hash) = hash.map(|hash| hash.trim().to_owned()).filter(|hash| !hash.is_empty()) { app.windscribe_sign_in(hash, false); }
            });
    }

    pub(super) fn set_windscribe_daily(&mut self, enabled: bool) {
        if self.windscribe_busy || self.smoke { return; }
        self.windscribe_busy = true;
        self.background(move || invoke(if enabled { "windscribe_daily" } else { "windscribe_keep" }, "", ""),
            |app, reply| {
                app.windscribe_busy = false;
                if !flag(&reply, "ok") { app.error(&text(&reply, "message")); }
                app.refresh_windscribe(true);
            });
    }

    /// Removes the saved account after the user confirms.
    pub(crate) fn forget_windscribe(&mut self) {
        self.prompt("Remove the Windscribe account?",
            "Mustela VPN signs out and deletes the saved account hash. Without a copy of the hash, you cannot sign in to this account again.",
            Some("Remove"), "Keep", |app, remove| {
                if !remove || app.windscribe_busy { return; }
                app.windscribe_busy = true;
                app.background(|| invoke("windscribe_forget", "", ""), |app, reply| {
                    app.windscribe_busy = false;
                    if !flag(&reply, "ok") { app.error(&format!("Windscribe: {}", text(&reply, "message"))); }
                    app.windscribe_regions = vec![("Automatic".into(), "auto".into())];
                    app.windscribe_region_index = 0;
                    app.refresh_windscribe(true);
                });
            });
    }

    /// Handles a sign-up, sign-in or captcha reply: asks for the captcha, or
    /// shows the new hash, then connects when that was asked for.
    pub(super) fn windscribe_answer(&mut self, signup: bool, reply: Object) {
        if !flag(&reply, "ok") {
            self.windscribe_busy = false;
            self.windscribe_connect_after = false;
            self.error(&format!("Windscribe: {}", text(&reply, "message")));
            self.refresh_windscribe(true);
            return;
        }
        let captcha = text(&reply, "captcha");
        if !captcha.is_empty() {
            let body = if signup {
                "Mustela VPN is creating an anonymous Windscribe account for you. Type the characters you see to continue."
            } else { "Windscribe asks you to type the characters you see to sign in." };
            self.ask("Windscribe captcha", body, Some(&captcha), "", "Continue", move |app, solution| {
                match solution.map(|text| text.trim().to_owned()).filter(|text| !text.is_empty()) {
                    Some(solution) => app.background(move || invoke("windscribe_captcha", &solution, ""),
                        move |app, reply| app.windscribe_answer(signup, reply)),
                    None => { app.windscribe_busy = false; app.windscribe_connect_after = false; }
                }
            });
            return;
        }
        self.windscribe_busy = false;
        let hash = text(&reply, "hash");
        if !hash.is_empty() {
            info("Windscribe hashed account created.");
            self.ask("Windscribe account created",
                "This hash is your whole Windscribe login. Mustela VPN saved it, and it is the only way back into this account, \
                so keep a copy somewhere safe. Mustela replaces this free account after 24 hours on your next connection. Right-click the account button to turn rotation off.",
                None, &hash, "Done", |_, _| {});
        }
        // Do not inspect a stale pre-signup summary here. The service
        // already saved the new session, so request its profile directly.
        let connect = std::mem::take(&mut self.windscribe_connect_after);
        self.windscribe_checked = None;
        self.windscribe_regions_refreshed = None;
        self.refresh_windscribe(true);
        if connect && self.provider() == "windscribe" {
            self.enrolling_warp = true;
            let region = self.windscribe_region();
            self.run("windscribe_enroll", &region, "");
        }
    }

    /// Connects to Windscribe: first the account when there is none (with the
    /// captcha), then a fresh WireGuard profile for the chosen region.
    pub(crate) fn start_windscribe(&mut self, another: bool) {
        // Not known yet whether an account exists: ask, then come back here.
        if self.windscribe.is_empty() {
            if self.smoke { return; }
            self.windscribe_connect_after = true;
            self.refresh_windscribe(true);
            return;
        }
        if !flag(&self.windscribe, "account") {
            self.create_windscribe_account(true);
            return;
        }
        if flag(&self.windscribe, "account") && !flag(&self.windscribe, "signed_in") {
            self.windscribe_sign_in(String::new(), true);
            return;
        }
        self.enrolling_warp = true;
        let region = self.windscribe_region();
        self.run("windscribe_enroll", &region, if another { "another" } else { "" });
    }

    /// The selected Windscribe region id ("auto", or a 2-letter country code).
    pub(crate) fn windscribe_region(&self) -> String {
        self.auto_pick_region().unwrap_or_else(|| self.windscribe_regions.get(self.windscribe_region_index).map_or_else(
            || self.settings.text("windscribeRegion", "auto"), |r| r.1.clone()))
    }

    pub(crate) fn set_windscribe_region(&mut self, index: usize) {
        if index == self.windscribe_region_index { return; }
        self.windscribe_region_index = index;
        if let Some((_, id)) = self.windscribe_regions.get(index) { let id = id.clone(); self.settings.set("windscribeRegion", id); }
        if self.active_provider == "windscribe" && active(&self.vpn_state) && !self.operation_busy {
            self.restart_after_disconnect = true;
            self.request_vpn(true);
        } else {
            self.queue_refresh();
        }
    }

    /// The countries the account's servers are in.
    pub(crate) fn refresh_windscribe_regions(&mut self) {
        if self.selected_provider != "windscribe" || self.smoke || self.windscribe_regions_requested || !self.windscribe_ready()
            || self.windscribe_regions_refreshed.is_some_and(|t| t.elapsed() < Duration::from_secs(1800)) { return; }
        self.windscribe_regions_requested = true;
        self.background(|| invoke("windscribe_regions", "", ""), |app, reply| {
            app.windscribe_regions_requested = false;
            app.windscribe_regions_refreshed = Some(Instant::now());
            if !flag(&reply, "ok") { warn(&format!("Windscribe regions: {}", text(&reply, "message"))); return; }
            let previous = app.settings.text("windscribeRegion", "");
            app.windscribe_regions = vec![("Automatic".into(), "auto".into())];
            app.windscribe_region_index = 0;
            for entry in reply.get("regions").and_then(Value::as_array).into_iter().flatten() {
                let Some(item) = entry.as_object() else { continue };
                let id = text(item, "id");
                app.windscribe_regions.push((text(item, "name"), id.clone()));
                if id == previous { app.windscribe_region_index = app.windscribe_regions.len() - 1; }
            }
        });
    }
}

/// Bytes as Windscribe's apps show them: "1.4 GB", "350 MB".
fn gigabytes(bytes: f64) -> String {
    let gb = bytes / 1_073_741_824.0;
    if gb >= 1.0 { format!("{:.1} GB", gb).replace(".0 GB", " GB") } else { format!("{:.0} MB", bytes / 1_048_576.0) }
}

#[cfg(test)]
mod tests {
    #[test]
    fn data_use_reads_like_windscribe() {
        assert_eq!(super::gigabytes(2_147_483_648.0), "2 GB");
        assert_eq!(super::gigabytes(1_610_612_736.0), "1.5 GB");
        assert_eq!(super::gigabytes(367_001_600.0), "350 MB");
    }
}
