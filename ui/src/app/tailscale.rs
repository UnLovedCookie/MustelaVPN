//! The Tailscale page, to the right of Settings. The service runs Tailscale and checks and keeps what
//! is set here (core/src/tailnet.rs); this shows its status and passes changes on.
use super::*;

/// How often the status is read while it is shown: with Tailscale on, and off.
const FOLLOW: Duration = Duration::from_secs(1);
const LOOK: Duration = Duration::from_secs(10);

impl App {
    pub(super) fn tailscale_on(&self, id: &str) -> bool {
        if id == TAILSCALE { !matches!(text(&self.tailscale, "state").as_str(), "" | "off") } else { flag(&self.tailscale, "block_incoming") }
    }

    /// The state in a word or two, and what there is to say about it.
    pub(super) fn tailscale_state(&self) -> (&'static str, String) {
        match text(&self.tailscale, "state").as_str() {
            "waiting" => ("VPN is off", "Tailscale connects when the VPN is on.".into()),
            "connecting" => ("Connecting…", "Connecting to Tailscale through the VPN.".into()),
            "sign_in" => ("Sign in", "Open Tailscale's sign-in page in your browser.".into()),
            "connected" => ("Connected", format!("This computer is {} in your Tailscale network. Use your devices' 100.x.y.z addresses or, with an encrypted DNS provider, their names, such as laptop.",
                text(&self.tailscale, "address"))),
            "failed" => ("Not connected", text(&self.tailscale, "message")),
            _ => ("Off", String::new()),
        }
    }

    /// Reads the status now and then. Call it while something shows it.
    pub(super) fn refresh_tailscale(&mut self) {
        if self.smoke { return; }
        let every = if self.tailscale_on(TAILSCALE) { FOLLOW } else { LOOK };
        self.ctx.request_repaint_after(every);
        if self.tailscale_checking || self.tailscale_checked.is_some_and(|at| at.elapsed() < every) { return; }
        self.ask_tailscale("", "");
    }

    /// Changes one of the options, or a switch ("on" or "off").
    pub(super) fn set_tailscale(&mut self, id: &'static str, value: &str) {
        info(&format!("Tailscale: changing {id}"));
        self.ask_tailscale(id, value);
    }

    fn ask_tailscale(&mut self, id: &'static str, value: &str) {
        self.tailscale_checking = true;
        let asked = Some(Instant::now());
        self.tailscale_checked = asked;
        let value = value.to_owned();
        self.background(move || invoke("tailscale", id, &value), move |app, reply| {
            // A newer question makes this answer an old one.
            let newest = app.tailscale_checked == asked;
            if newest { app.tailscale_checking = false; }
            if flag(&reply, "ok") { if newest { app.tailscale = reply; } }
            else if !id.is_empty() { app.error(&text(&reply, "message")); }
        });
    }

    pub(super) fn tailscale_screen(&mut self, ui: &mut Ui, screen: Rect) {
        self.refresh_tailscale();
        let palette = self.palette;
        if self.back(ui, screen) { self.tailscale_open = false; }
        widgets::label(ui, screen.min + vec2(60.0, 32.0), Align2::LEFT_CENTER, "Tailscale", theme::semibold(17.0), palette.text, 1.0);
        let page = Rect::from_min_max(screen.min + vec2(16.0, 60.0), screen.max - vec2(16.0, 16.0));
        let phase = text(&self.tailscale, "state");
        let [main, block] = switches::TAILSCALE_PAGE else { return };
        let mut down = 0.0;

        let on = self.on(TAILSCALE);
        let mut row = self.settings_card(ui, page, &mut down, 1 + usize::from(on), pages::ROW);
        if self.switch(ui, &mut row, main, true) { self.flip(main.id); }
        let (state, detail) = self.tailscale_state();
        if on && self.link(ui, &mut row, "Status", state, &detail) {
            let url = text(&self.tailscale, "url");
            if phase != "sign_in" { self.tell("Tailscale", &detail); }
            // It comes from the login server.
            else if url.starts_with("https://") { platform::open_url(&url); }
            else { self.error("The login server gave no usable sign-in address."); }
        }

        let address = text(&self.tailscale, "address");
        let mut row = self.settings_card(ui, page, &mut down, 3 + usize::from(!address.is_empty()), pages::ROW);
        let name = text(&self.tailscale, "default_name");
        self.tailscale_option(ui, &mut row, "Device name", "name", &name, "What this computer is called in your Tailscale network. Leave it empty for the default.");
        if !address.is_empty() && self.link(ui, &mut row, "Address", &address, "This computer's address in your Tailscale network.") {
            self.prompt("Address", &detail, Some("Copy"), "Close", move |app, copy| if copy { app.ctx.copy_text(address) });
        }
        self.tailscale_option(ui, &mut row, "Home networks", "networks", "None",
            "Networks to reach through one of your devices, such as 192.168.1.0/24. Separate several with commas. The device has to share the network as a subnet route, and you have to approve it in Tailscale.");
        if self.switch(ui, &mut row, block, true) { self.flip(block.id); }

        let key = matches!(phase.as_str(), "sign_in" | "failed");
        let sign_out = matches!(phase.as_str(), "waiting" | "connected" | "failed");
        let mut row = self.settings_card(ui, page, &mut down, 1 + usize::from(key) + usize::from(sign_out), pages::ROW);
        self.tailscale_option(ui, &mut row, "Login server", "server", "Tailscale",
            "The address of your own control server, such as Headscale. Leave it empty for Tailscale's. Changing it signs this computer out.");
        if key {
            self.tailscale_option(ui, &mut row, "Auth key", "key", "", "Signs in without the browser. Create a key in Tailscale's admin console. It is used once and not saved.");
        }
        if sign_out && self.link(ui, &mut row, "Sign out", "", "") {
            self.prompt("Sign out", "This computer forgets its Tailscale identity. The old entry stays in your list of devices until you remove it there.",
                Some("Sign out"), "Cancel", |app, yes| if yes { app.set_tailscale("sign_out", "") });
        }
    }

    /// A row for something to type, which shows `standard` while it is empty.
    fn tailscale_option(&mut self, ui: &Ui, row: &mut Rect, name: &'static str, id: &'static str, standard: &str, note: &str) {
        let value = text(&self.tailscale, id);
        let shown = value.trim_start_matches("https://").trim_end_matches('/');
        if !self.link(ui, row, name, if shown.is_empty() { standard } else { shown }, note) { return; }
        self.ask(name, note, None, &value, "Save", move |app, typed| if let Some(typed) = typed { app.set_tailscale(id, &typed) });
        if let Some(modal) = self.modals.back_mut() { modal.secret = id == "key"; }
    }
}
