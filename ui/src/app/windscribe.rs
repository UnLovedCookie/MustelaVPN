//! Windscribe: the hashed (anonymous) account, its captcha, data use and
//! region list. The account lives in the service; this only shows it and
//! passes the user's answers on.
use super::*;

/// How often the account's data use is checked while it is shown or connected.
const CHECK_EVERY: Duration = Duration::from_secs(60);

impl App {
    /// Whether a hashed account is saved and signed in.
    pub(crate) fn windscribe_ready(&self) -> bool { flag(&self.windscribe, "account") && flag(&self.windscribe, "signed_in") }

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

    /// Renew through normal enrollment after teardown so the replacement
    /// key, routes and firewall rules are installed together.
    fn windscribe_data_check(&mut self) {
        if self.active_provider != "windscribe" || self.operation_busy || self.windscribe_busy
            || self.intent != Intent::None || self.vpn_state != "connected" { return; }
        if flag(&self.windscribe, "replace") && self.provider() == "windscribe" {
            self.restart_after_disconnect = true;
            self.request_vpn(true);
            return;
        }
        if !flag(&self.windscribe, "out_of_data") { return; }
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
            let signup = flag(&reply, "signup") || signup;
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
        // Do not inspect a stale pre-signup summary here. The service
        // already saved the new session, so request its profile directly.
        let connect = std::mem::take(&mut self.windscribe_connect_after);
        self.windscribe_checked = None;
        self.windscribe_regions_refreshed = None;
        self.refresh_windscribe(true);
        if connect && self.provider() == "windscribe" {
            self.enrolling_warp = true;
            let region = self.windscribe_region();
            self.run("windscribe_enroll", &region, if flag(&reply, "rotated") { "resume" } else { "reauth" });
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
