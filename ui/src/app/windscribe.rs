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
            // A sign-up began meanwhile; it asks for a new summary when it ends.
            if app.windscribe_busy { return; }
            if !flag(&reply, "ok") {
                let message = format!("Windscribe account: {}", text(&reply, "message"));
                if std::mem::take(&mut app.windscribe_connect_after) { app.error(&message); } else { warn(&message); }
                return;
            }
            let had_account = flag(&app.windscribe, "signed_in");
            app.windscribe = reply;
            if app.windscribe_ready() && (!had_account || app.menus("windscribe").listed.is_empty()) {
                app.menus_mut("windscribe").expire();
                app.refresh_regions();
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

    /// Whether Windscribe carries the connection and nothing is changing it.
    fn windscribe_connected(&self) -> bool {
        self.active_provider == "windscribe" && !self.operation_busy && self.intent == Intent::None && self.vpn_state == "connected"
    }

    /// Replaces a used-up account. The service moves the running tunnel to the new one, so the VPN stays connected.
    pub(crate) fn windscribe_data_check(&mut self) {
        if !self.windscribe_connected() || self.windscribe_busy { return; }
        if flag(&self.windscribe, "replace") { self.renew_windscribe(); }
        else if flag(&self.windscribe, "out_of_data") { self.leave_windscribe(); }
    }

    fn renew_windscribe(&mut self) {
        info("Windscribe's account is used up; replacing it while connected");
        (self.windscribe_busy, self.windscribe_renewing) = (true, true);
        if self.smoke { return; }
        self.background(|| invoke("windscribe_renew", "", ""), |app, reply| app.windscribe_renewed(reply));
    }

    pub(crate) fn windscribe_renewed(&mut self, reply: Object) {
        // Automatic goes on with another provider instead of asking for a captcha.
        let captcha = flag(&reply, "ok") && reply.contains_key("captcha");
        if captcha && !self.auto() && self.windscribe_connected() { self.windscribe_answer(true, reply); return; }
        (self.windscribe_busy, self.windscribe_renewing) = (false, false);
        if !self.windscribe_connected() { return; }
        if captcha { self.leave_windscribe(); return; }
        if !flag(&reply, "ok") {
            // Connect anew instead, which also makes the account if it is still missing.
            warn(&format!("Windscribe's account could not change while connected; reconnecting: {}", text(&reply, "message")));
            self.restart_after_disconnect = true;
            self.request_vpn(true);
            return;
        }
        info("Windscribe's account was replaced without disconnecting");
        self.menus_mut("windscribe").expire();
        self.refresh_windscribe(true);
    }

    /// Disconnects from an account with no data left. Automatic then connects to another provider.
    fn leave_windscribe(&mut self) {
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
        self.notice = None;
        self.windscribe_busy = true;
        self.windscribe_connect_after = connect;
        self.background(|| invoke("windscribe_signup", "", ""), |app, reply| app.windscribe_answer(true, reply));
    }

    pub(super) fn windscribe_answer(&mut self, signup: bool, reply: Object) {
        if !flag(&reply, "ok") {
            (self.windscribe_busy, self.windscribe_connect_after, self.windscribe_renewing) = (false, false, false);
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
                    None => {
                        (app.windscribe_busy, app.windscribe_connect_after) = (false, false);
                        if std::mem::take(&mut app.windscribe_renewing) && app.windscribe_connected() { app.leave_windscribe(); }
                    }
                }
            });
            return;
        }
        self.windscribe_busy = false;
        // The service saved the account. Note that now: until the new summary
        // arrives, the old one would start a second sign-up.
        for field in ["account", "signed_in"] { self.windscribe.insert(field.into(), true.into()); }
        if self.windscribe_renewing {
            if self.windscribe_connected() { self.renew_windscribe(); return; }
            self.windscribe_renewing = false;
        }
        let connect = std::mem::take(&mut self.windscribe_connect_after);
        self.windscribe_checked = None;
        self.menus_mut("windscribe").expire();
        // Automatic's region menu gains the account's countries.
        self.menus_mut(AUTO).expire();
        self.refresh_windscribe(true);
        if connect && self.provider() == "windscribe" {
            self.enrolling_warp = true;
            let region = self.region("windscribe");
            self.windscribe_enroll(&region, if flag(&reply, "rotated") { "resume" } else { "reauth" });
        }
    }

    /// Asks for a profile, with the Daily Accounts setting.
    pub(super) fn windscribe_enroll(&mut self, region: &str, ask: &str) {
        let daily = if self.on(DAILY_ACCOUNTS) { "daily" } else { "" };
        self.run("windscribe_enroll", region, format!("{ask} {daily}").trim());
    }

    /// Connects to Windscribe: first the account when there is none (with the
    /// captcha), then a fresh WireGuard profile for the chosen region.
    pub(crate) fn start_windscribe(&mut self, another: bool) {
        // Automatic only picks Windscribe with an account the service has signed in to.
        let known = self.auto();
        // Not known yet whether an account exists: ask, then come back here.
        if !known && self.windscribe.is_empty() {
            if self.smoke { return; }
            self.windscribe_connect_after = true;
            self.refresh_windscribe(true);
            return;
        }
        if !known && !flag(&self.windscribe, "account") {
            self.create_windscribe_account(true);
            return;
        }
        self.enrolling_warp = true;
        let region = self.region("windscribe");
        self.windscribe_enroll(&region, if another { "another" } else { "" });
    }
}
