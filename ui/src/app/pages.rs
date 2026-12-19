//! Drawing: the header, the four pages, modals and the log viewer.
// Row helpers take the painter, the layout position and the control's state.
#![allow(clippy::too_many_arguments)]
use super::*;

impl App {
    fn provider_spacing(&self) -> (f32, f32) {
        // Keep both settings pages within the fixed window when a notice is visible.
        if self.notice.is_some() { (8.0, 4.0) } else { (12.0, 8.0) }
    }

    pub(super) fn place(&mut self, rect: Rect, name: &'static str) -> Rect { self.placed.push((self.tab, name, rect)); rect }

    pub fn draw(&mut self, ui: &mut Ui) {
        self.placed.clear();
        // Follow the system when it switches between light and dark.
        let palette = Palette::new(ui.ctx().theme() == egui::Theme::Dark);
        if palette != self.palette { self.palette = palette; apply_style(ui.ctx(), &palette); }
        let palette = self.palette;
        let full = ui.max_rect();
        ui.painter().rect_filled(full, 0.0, palette.window);
        // Only empty space moves the window, so presses on controls always reach them.
        let background = ui.interact(full, Id::unique("window-drag"), Sense::click());
        if background.hovered() && ui.input(|i| i.pointer.primary_pressed()) && self.modals.is_empty() {
            ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
            self.drag_release = true;
        }
        let content = Rect::from_min_max(full.min + vec2(18.0, 14.0), full.max - vec2(18.0, 12.0));
        let view = self.view();
        self.draw_header(ui, content);
        let mut top = content.min.y + 36.0 + 8.0;
        if self.notice.is_some() {
            let rect = Rect::from_min_size(pos2(content.min.x, top), vec2(content.width(), 52.0));
            self.draw_notice(ui, rect);
            top += 52.0 + 8.0;
        }
        let page = Rect::from_min_max(pos2(content.min.x, top), content.max);
        self.page_rect = page;
        let offset = widgets::tween(ui.ctx(), Id::unique("page-offset"), 0.0, 0.145);
        let dim = widgets::tween(ui.ctx(), Id::unique("settings-dim"), if view.changing { 0.55 } else { 1.0 }, 0.155);
        let tab = self.tab;
        ui.scope_builder(egui::UiBuilder::new().max_rect(page.translate(vec2(offset, 0.0))), |ui| {
            ui.set_clip_rect(page.expand2(vec2(18.0, 0.0)));
            if tab > 0 { ui.multiply_opacity(dim); }
            let page = ui.max_rect();
            match tab {
                0 => self.connection_page(ui, page, &view),
                1 => self.provider_page(ui, page, &view),
                2 => self.dns_page(ui, page, &view),
                _ => self.settings_page(ui, page, &view),
            }
        });
        let offset = vec2(offset, 0.0);
        for entry in &mut self.placed { entry.2 = entry.2.translate(-offset); }
        self.draw_modal(ui.ctx());
        self.draw_logs(ui.ctx());
    }

    pub(super) fn draw_header(&mut self, ui: &mut Ui, content: Rect) {
        let palette = self.palette;
        let y = content.min.y;
        let logo = Rect::from_min_size(pos2(content.min.x, y + 6.0), vec2(24.0, 24.0));
        ui.painter().image(self.images.mustela.id(), logo, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), Color32::WHITE);
        let title = ["Mustela VPN", "VPN Settings", "DNS Settings", "Settings"][self.tab];
        let opacity = widgets::tween(ui.ctx(), Id::unique("title-fade"), 1.0, 0.145);
        widgets::label(ui, pos2(logo.max.x + 10.0, y + 18.0), Align2::LEFT_CENTER, title, theme::bold(23.0), palette.text, opacity);
        let width = widgets::pill_width(ui, &TABS) + 6.0;
        let pill = Rect::from_min_size(pos2(content.max.x - width, y), vec2(width, 36.0));
        ui.painter().rect_filled(pill, 17.0, palette.alternate);
        let mut tab = self.tab;
        if widgets::pill_tabs(ui, pill.shrink(3.0), &TABS, &mut tab, &palette) { self.set_tab(tab); }
    }

    pub(super) fn draw_notice(&mut self, ui: &mut Ui, rect: Rect) {
        let palette = self.palette;
        let (short, full) = self.notice.clone().unwrap_or_default();
        ui.painter().rect(rect, 10.0, palette.alternate, Stroke::new(1.0, theme::NOTICE_BORDER), StrokeKind::Inside);
        let logs_width = widgets::button_width(ui, "Logs");
        let logs_at = pos2(rect.max.x - 8.0 - logs_width, rect.center().y - 15.0);
        if widgets::button(ui, logs_at, Id::unique("logs"), "Logs", true, &palette)
            .on_hover_text("Open the Mustela VPN diagnostic log.").clicked() { self.open_logs(); }
        let area = Rect::from_min_max(rect.min + vec2(12.0, 8.0), pos2(logs_at.x - 6.0, rect.max.y - 8.0));
        let galley = ui.painter().layout(short, theme::regular(theme::REGULAR), palette.muted, area.width());
        let at = pos2(area.min.x, area.center().y - galley.size().y.min(area.height()) / 2.0);
        ui.painter().with_clip_rect(area).galley(at, galley, palette.muted);
        widgets::tip(ui, area, Id::unique("notice-text"), &full);
    }

    pub(super) fn connection_page(&mut self, ui: &mut Ui, page: Rect, view: &View) {
        let palette = self.palette;
        let inner = Rect::from_min_max(page.min + vec2(12.0, 12.0 + 8.0), page.max - vec2(12.0, 8.0));
        let state_font = theme::semibold(25.0);
        let muted_font = theme::regular(theme::REGULAR);
        let state_h = widgets::text_height(ui, &state_font);
        let line = widgets::text_height(ui, &muted_font);
        let ctx = ui.ctx().clone();
        let location_reveal = widgets::tween(&ctx, Id::unique("reveal-location"), if view.location.is_empty() { 0.0 } else { 1.0 }, 0.145);
        let duration_reveal = widgets::tween(&ctx, Id::unique("reveal-duration"), if view.show_duration { 1.0 } else { 0.0 }, 0.145);
        let location_text = if view.location.is_empty() {
            ctx.data(|d| d.get_temp::<String>(Id::unique("last-location"))).unwrap_or_default()
        } else { ctx.data_mut(|d| d.insert_temp(Id::unique("last-location"), view.location.clone())); view.location.clone() };
        let rows = [(line, 1.0), (line, location_reveal), (line, duration_reveal), (line, if view.profile_missing { 1.0 } else { 0.0 })];
        let mut total = 108.0 + 26.0 + state_h + 6.0 + line;
        for (height, factor) in &rows[1..] { total += (height + 6.0) * factor; }
        let mut y = inner.min.y + ((inner.height() - total) / 2.0).max(0.0);
        let cx = inner.center().x;
        let power = self.place(Rect::from_center_size(pos2(cx, y + 54.0), vec2(108.0, 108.0)), "power");
        let response = widgets::power_button(ui, power, view.phase, view.power_enabled, &palette).on_hover_text(&view.power_tip);
        if response.clicked() { self.toggle_vpn(false); }
        if view.wireguard_setup_visible {
            let enabled = view.wireguard_setup_enabled;
            let mut choose = false;
            response.context_menu(|ui| {
                if ui.add_enabled(enabled, egui::Button::new("WireGuard setup…")).clicked() { choose = true; ui.close(); }
            });
            if choose { self.choose_wireguard_profile(); }
        }
        y += 108.0 + 26.0;
        let opacity = fade(&ctx, "state", &view.text);
        let rect = widgets::label(ui, pos2(cx, y), Align2::CENTER_TOP, &view.text, state_font, palette.text, opacity);
        self.place(rect, "state");
        widgets::tip(ui, rect, Id::unique("state-tip"), &view.state_tip);
        y += state_h + 6.0;
        let opacity = fade(&ctx, "endpoint", &view.endpoint);
        let rect = widgets::label(ui, pos2(cx, y), Align2::CENTER_TOP, &view.endpoint, muted_font.clone(), palette.muted, opacity);
        self.place(rect, "endpoint");
        widgets::tip(ui, rect, Id::unique("endpoint-tip"), &view.endpoint_tip);
        y += line;
        let reveal = |app: &mut App, ui: &mut Ui, y: &mut f32, factor: f32, text: &str, tip: &str, color: Color32, name: &'static str| {
            if factor <= 0.0 { return; }
            *y += 6.0 * factor;
            let rect = widgets::label(ui, pos2(cx, *y), Align2::CENTER_TOP, text, muted_font.clone(), color, factor);
            app.place(rect, name);
            widgets::tip(ui, rect, Id::unique(name), tip);
            *y += line * factor;
        };
        reveal(self, ui, &mut y, location_reveal, &location_text, "Where your traffic leaves the VPN", palette.muted, "location");
        let duration = self.duration_text();
        reveal(self, ui, &mut y, duration_reveal, &duration, "Time since the current VPN tunnel connected.", palette.muted, "duration");
        if view.profile_missing {
            reveal(self, ui, &mut y, 1.0, "WireGuard Profile Missing", "", theme::PROFILE_NOTICE, "profile-notice");
        }
    }

    pub(super) fn cards(&mut self, ui: &mut Ui, page: Rect, y: &mut f32, cards: &[(&'static str, &'static str, &[&'static str], &str)], selected: &str, enabled: bool, dimmed: bool) -> Option<&'static str> {
        let palette = self.palette;
        let mut chosen = None;
        // VPN and DNS providers share one row size so both lists look the same.
        let (height, gap) = (42.0, 6.0);
        for (id, title, tags, tip) in cards {
            let rect = self.place(Rect::from_min_size(pos2(page.min.x, *y), vec2(page.width(), height)), "card");
            let image = match *id {
                "riseup" => Some(&self.images.riseup), "warp" => Some(&self.images.warp), "proton" => Some(&self.images.proton),
                "windscribe" => Some(&self.images.windscribe),
                "vpngate" => Some(&self.images.vpngate),
                "quad9" => Some(&self.images.quad9), "adguard" => Some(&self.images.adguard),
                "controld" => Some(&self.images.controld), "cloudflare" => Some(&self.images.cloudflare),
                _ => None,
            };
            let response = widgets::card(ui, rect, Card { id, title, tags, policy: privacy_policy(id), image,
                selected: selected == *id, enabled, dimmed }, &palette);
            let choice = if tip.is_empty() { response.choice } else { response.choice.on_hover_text(*tip) };
            if choice.clicked() { chosen = Some(*id); }
            if response.policy.is_some_and(|p| p.clicked()) {
                if let Some(url) = privacy_policy(id) { platform::open_url(url); }
            }
            *y += height + gap;
        }
        chosen
    }

    /// A settings row: the name on the left, with the control's tooltip, and the control on the right.
    pub(super) fn row_label(&mut self, ui: &mut Ui, left: f32, center_y: f32, name: &str, tip: &str) {
        let rect = widgets::label(ui, pos2(left, center_y), Align2::LEFT_CENTER, name, theme::regular(theme::REGULAR), self.palette.text, 1.0);
        self.place(rect, "label");
        widgets::tip(ui, rect.expand2(vec2(0.0, 4.0)), Id::unique(("row-label", name)), tip);
    }

    pub(super) fn combo_row(&mut self, ui: &mut Ui, panel: Rect, y: &mut f32, name: &'static str, items: &[String], current: usize, enabled: bool, tip: &str) -> Option<usize> {
        self.combo_row_with(ui, panel, y, name, items, current, enabled, tip, &[])
    }

    /// A combo row whose `unavailable` items are shown dimmed and cannot be picked.
    pub(super) fn combo_row_with(&mut self, ui: &mut Ui, panel: Rect, y: &mut f32, name: &'static str, items: &[String], current: usize, enabled: bool, tip: &str, unavailable: &[usize]) -> Option<usize> {
        self.row_label(ui, panel.min.x, *y + 16.0, name, tip);
        let rect = self.place(Rect::from_min_size(pos2(panel.max.x - 180.0, *y), vec2(180.0, 32.0)), "combo");
        let (_, chosen) = widgets::combo(ui, rect, Id::unique(("combo", name, self.selected_provider.as_str())), items, current, enabled, &self.palette, tip, unavailable);
        *y += 32.0 + 6.0;
        chosen
    }

    pub(super) fn switch_row(&mut self, ui: &mut Ui, panel: Rect, y: &mut f32, name: &'static str, on: bool, enabled: bool, tip: &str) -> bool {
        self.row_label(ui, panel.min.x, *y + 14.0, name, tip);
        let rect = self.place(Rect::from_min_size(pos2(panel.max.x - 48.0, *y), vec2(48.0, 28.0)), "switch");
        let clicked = widgets::switch(ui, rect, Id::unique(("switch", name)), on, enabled, &self.palette).on_hover_text(tip).clicked();
        *y += 28.0 + 6.0;
        clicked && enabled
    }

    /// "Route through": runs the connection inside Warp MASQUE or Proton
    /// Stealth, or directly.
    /// Every provider has it; choices that cannot carry this provider are shown
    /// but cannot be picked.
    pub(super) fn route_row(&mut self, ui: &mut Ui, panel: Rect, y: &mut f32, view: &View, benefit: &str) {
        let labels: Vec<String> = ROUTES.iter().map(|r| r.1.to_owned()).collect();
        let unavailable: Vec<usize> = (0..ROUTES.len()).filter(|index| !self.route_usable(*index)).collect();
        let current = if self.layer_entry().is_empty() { 0 } else { self.route(&self.selected_provider) };
        let tip = format!("Run this VPN inside another one, such as You → Proton Stealth → VPN. {benefit}");
        if let Some(index) = self.combo_row_with(ui, panel, y, "Route through", &labels, current, view.protocol_enabled, &tip, &unavailable) {
            self.set_route(index);
        }
    }

    /// "Speed benchmark": connects with each of Automatic's pairs in turn and
    /// measures it; the tooltip lists the last run's results.
    pub(super) fn benchmark_row(&mut self, ui: &mut Ui, panel: Rect, y: &mut f32) {
        let palette = self.palette;
        let running = self.benchmark.is_some();
        let mut tip = String::from("Connects with each provider and protocol Automatic compares (about a minute in all) and measures download, upload and round trip through each. Automatic then picks by those speeds on this network.");
        if !self.benchmark_summary.is_empty() { tip.push_str("\n\nLast run:\n"); tip.push_str(&self.benchmark_summary); }
        self.row_label(ui, panel.min.x, *y + 15.0, "Speed benchmark", &tip);
        let stopping = self.benchmark.as_ref().is_some_and(|bench| bench.stopping);
        let text = if running { "Stop" } else { "Benchmark now" };
        let enabled = if running { !stopping } else { self.can_benchmark() };
        let width = widgets::button_width(ui, text);
        let rect = self.place(Rect::from_min_size(pos2(panel.max.x - width, *y), vec2(width, 30.0)), "button");
        if widgets::button(ui, rect.min, Id::unique("benchmark"), text, enabled, &palette).on_hover_text(&tip).clicked() && enabled {
            if running { self.stop_benchmark(); } else { self.start_benchmark(); }
        }
        *y += 30.0 + 6.0;
    }

    /// The "VPN protocol" row. Automatic is first in every provider's list.
    pub(super) fn protocol_row(&mut self, ui: &mut Ui, panel: Rect, y: &mut f32, view: &View, protocols: &[(&str, &str)], current: usize, tip: &str) -> Option<usize> {
        let labels: Vec<String> = protocols.iter().map(|p| p.1.to_owned()).collect();
        self.combo_row(ui, panel, y, "VPN protocol", &labels, current, view.protocol_enabled, tip)
    }

    pub(super) fn provider_page(&mut self, ui: &mut Ui, page: Rect, view: &View) {
        let (list_top, settings_gap) = self.provider_spacing();
        let mut y = page.min.y + list_top;
        let selected = self.selected_provider.clone();
        let cards: [(&'static str, &'static str, &[&'static str], &str); 6] = [
            ("auto", "Automatic", &["Fastest Provider"], "Compare every provider and connect to the fastest, in its fastest region, with its fastest protocol."),
            ("riseup", "Riseup VPN", &["Open Source", "No Logs"], ""),
            ("warp", "Cloudflare WARP", &["Closed Source", "Minimal Logs"], ""),
            ("proton", "Proton VPN", &["Open Source", "No Logs"], ""),
            ("windscribe", "Windscribe", &["Open Source", "No Logs", "2 GB Free"],
                "Mustela creates a free hashed account and rotates it after 24 hours on the next connection. Windscribe may request a captcha. Right-click the account button for options."),
            ("vpngate", "VPN Gate", &["Keeps logs for 3 Months"], VPNGATE_WARNING),
        ];
        if let Some(id) = self.cards(ui, page, &mut y, &cards, &selected, view.providers_enabled, !view.changing && !view.providers_enabled) {
            if view.providers_enabled { self.select_provider(id); }
        }
        let panel = Rect::from_min_max(pos2(page.min.x + 12.0, y + settings_gap), pos2(page.max.x - 12.0, page.max.y));
        let mut y = panel.min.y;
        // Every provider shows the same rows in the same order: VPN region
        // (where the provider has regions), VPN protocol, Route through.
        match self.selected_provider.as_str() {
            "auto" => {
                let regions: Vec<String> = self.auto_regions.iter().map(|r| r.0.clone()).collect();
                if let Some(index) = self.combo_row(ui, panel, &mut y, "VPN region", &regions, self.auto_region_index,
                    view.protocol_enabled && regions.len() > 1,
                    "Countries any provider serves. Automatic compares every provider's fastest server anywhere. A country leaves out Cloudflare WARP, which has no regions.") {
                    self.set_auto_region(index);
                }
                if let Some(index) = self.protocol_row(ui, panel, &mut y, view, &AUTO_PROTOCOLS, self.auto_protocol_index,
                    "Automatic times every provider's protocols on this network and connects with the fastest, then moves to the next fastest if it fails. Stealth / MASQUE (Proton Stealth or Warp MASQUE) gets through networks that block VPNs. Choosing a protocol compares only the providers that offer it.") {
                    self.set_auto_protocol(index);
                }
                self.benchmark_row(ui, panel, &mut y);
            }
            "riseup" => {
                let regions: Vec<String> = self.regions.iter().map(|r| r.0.clone()).collect();
                let tip = self.region_tip.clone();
                if let Some(index) = self.combo_row(ui, panel, &mut y, "VPN region", &regions, self.region_index, view.region_enabled, &tip) {
                    self.set_region(index);
                }
                if let Some(index) = self.protocol_row(ui, panel, &mut y, view, &RISEUP_PROTOCOLS, self.protocol_index,
                    "Automatic uses UDP and retries over TCP when this network blocks UDP. Through Warp MASQUE it keeps to UDP.") {
                    self.set_protocol(index);
                }
                self.route_row(ui, panel, &mut y, view, "Riseup then sees the entry VPN's address instead of yours.");
            }
            "vpngate" => {
                let regions: Vec<String> = self.vpngate_regions.iter().map(|r| r.0.clone()).collect();
                if let Some(index) = self.combo_row(ui, panel, &mut y, "VPN region", &regions, self.vpngate_region_index,
                    view.protocol_enabled && regions.len() > 1, "Regions VPN Gate lists servers in right now. Automatic picks the best-rated servers anywhere.") {
                    self.set_vpngate_region(index);
                }
                if let Some(index) = self.protocol_row(ui, panel, &mut y, view, &VPNGATE_PROTOCOLS, self.vpngate_protocol_index,
                    "Each VPN Gate server offers one protocol. Automatic tries either, or UDP only through Warp MASQUE.") {
                    self.set_vpngate_protocol(index);
                }
                self.route_row(ui, panel, &mut y, view, "Recommended for VPN Gate: the volunteer server then sees the entry VPN's address instead of yours.");
            }
            "warp" => {
                if let Some(index) = self.protocol_row(ui, panel, &mut y, view, &WARP_PROTOCOLS, self.warp_protocol_index,
                    "Automatic uses WireGuard and retries over MASQUE when this network blocks WireGuard.") {
                    self.set_warp_protocol(index);
                }
                self.route_row(ui, panel, &mut y, view, "WARP already is Cloudflare, and runs on the same WireGuard engine as Proton Stealth, so neither is offered here.");
            }
            "windscribe" => {
                let regions: Vec<String> = self.windscribe_regions.iter().map(|r| r.0.clone()).collect();
                if let Some(index) = self.combo_row(ui, panel, &mut y, "VPN region", &regions, self.windscribe_region_index,
                    view.providers_enabled && regions.len() > 1, "Countries your Windscribe account's servers are in. Automatic picks the fastest server anywhere.") {
                    self.set_windscribe_region(index);
                }
                self.windscribe_row(ui, panel, &mut y, view);
                self.route_row(ui, panel, &mut y, view, "Through Warp MASQUE, Windscribe sees Cloudflare's address instead of yours.");
            }
            _ => {
                let regions: Vec<String> = self.proton_regions.iter().map(|r| r.0.clone()).collect();
                if let Some(index) = self.combo_row(ui, panel, &mut y, "VPN region", &regions, self.proton_region_index,
                    view.providers_enabled && regions.len() > 1, "Free Proton guest regions. Automatic picks an available server anywhere.") {
                    self.set_proton_region(index);
                }
                if let Some(index) = self.protocol_row(ui, panel, &mut y, view, &PROTON_PROTOCOLS, self.proton_protocol_index,
                    "Automatic uses WireGuard and retries over Stealth (WireGuard over TLS, which looks like HTTPS) when this network blocks WireGuard.") {
                    self.set_proton_protocol(index);
                }
                self.route_row(ui, panel, &mut y, view, "Through Warp MASQUE, Proton sees Cloudflare's address instead of yours. For Proton Stealth, choose Stealth as the VPN protocol.");
            }
        }
    }

    /// Windscribe's "Account" row: data use on the left of a button that
    /// creates the account, signs in again, or (right-click) uses another
    /// hash or removes the account.
    pub(super) fn windscribe_row(&mut self, ui: &mut Ui, panel: Rect, y: &mut f32, view: &View) {
        let palette = self.palette;
        let tip = self.windscribe_tip();
        self.row_label(ui, panel.min.x, *y + 16.0, "Account", &tip);
        let account = flag(&self.windscribe, "account");
        let signed_in = flag(&self.windscribe, "signed_in");
        let label = if !account { "Create" } else if !signed_in { "Sign in" } else { "Remove" };
        let width = widgets::button_width(ui, label);
        let rect = self.place(Rect::from_min_size(pos2(panel.max.x - width, *y + 1.0), vec2(width, 30.0)), "button");
        let enabled = view.providers_enabled && !self.windscribe_busy && !self.windscribe.is_empty();
        let response = widgets::button(ui, rect.min, Id::unique("windscribe-account"), label, enabled, &palette).on_hover_text(&tip);
        if response.clicked() && enabled {
            match label {
                "Create" => { self.windscribe_offered = true; self.create_windscribe_account(false); }
                "Sign in" => self.windscribe_sign_in(String::new(), false),
                _ => self.forget_windscribe(),
            }
        }
        let daily = flag(&self.windscribe, "daily");
        let mut change_daily = false;
        let mut use_hash = false;
        response.context_menu(|ui| {
            if signed_in && (daily || !flag(&self.windscribe, "premium")) {
                let label = if daily { "Keep this account" } else { "Rotate account every 24 hours…" };
                if ui.add_enabled(enabled, egui::Button::new(label)).clicked() { change_daily = true; ui.close(); }
            }
            if ui.add_enabled(enabled, egui::Button::new("Use an existing account hash…")).clicked() { use_hash = true; ui.close(); }
        });
        if use_hash { self.ask_windscribe_hash(); }
        if change_daily {
            if daily { self.set_windscribe_daily(false); }
            else {
                self.prompt("Rotate Windscribe accounts?",
                    "Save your current hash first. After 24 hours, the next connection will replace the saved login with a new free account. Windscribe may request a captcha each time.",
                    Some("Enable rotation"), "Cancel", |app, yes| { if yes { app.set_windscribe_daily(true); } });
            }
        }
        let summary = self.windscribe_summary();
        let color = if flag(&self.windscribe, "out_of_data") { theme::PROFILE_NOTICE } else { palette.muted };
        let text = widgets::label(ui, pos2(rect.min.x - 10.0, *y + 16.0), Align2::RIGHT_CENTER, &summary, theme::regular(theme::REGULAR), color, 1.0);
        self.place(text, "label");
        widgets::tip(ui, text, Id::unique("windscribe-summary"), &tip);
        *y += 32.0 + 6.0;
    }

    pub(super) fn dns_page(&mut self, ui: &mut Ui, page: Rect, view: &View) {
        let (list_top, settings_gap) = self.provider_spacing();
        let mut y = page.min.y + list_top;
        let selected = self.dns_provider.clone();
        let providers: [(&str, &[&str], &str); 6] = [
            (DEFAULT_DNS_PROVIDER, &["Fastest Response"], "Choose the fastest compatible encrypted DNS configuration when connecting."),
            ("quad9", &["No Logs"], "Use Quad9’s encrypted resolver on the Mustela VPN connection."),
            ("adguard", &["Minimal Logs"], "Use AdGuard’s encrypted resolver on the Mustela VPN connection."),
            ("controld", &["No Logs"], "Use one of Control D’s free encrypted DNS configurations."),
            ("cloudflare", &["Minimal Logs"], "Use the standard or Families configuration of Cloudflare’s encrypted resolver."),
            ("default", &[], "Use DNS from the VPN profile."),
        ];
        let cards = providers.map(|(id, tags, tip)| (id, super::dns_title(id), tags, tip));
        if let Some(id) = self.cards(ui, page, &mut y, &cards, &selected, view.dns_editable, !view.changing && !view.dns_editable) {
            self.select_dns(id);
        }
        if !self.custom_dns() { return; }
        let panel = Rect::from_min_max(pos2(page.min.x + 12.0, y + settings_gap), pos2(page.max.x - 12.0, page.max.y));
        let mut y = panel.min.y;
        let modes = DNS_PROTOCOLS.map(|(_, label)| label.to_owned());
        let unavailable: Vec<usize> = (0..DNS_PROTOCOLS.len()).filter(|index| !self.dns_protocol_available(*index)).collect();
        if let Some(index) = self.combo_row_with(ui, panel, &mut y, "DNS protocol", &modes, self.dns_protocol_index(), view.dns_editable,
            "Automatic times every protocol the resolver offers on each connection and keeps the fastest, falling back to a TCP protocol if UDP stops working. Over Proton Stealth it only uses DoH2 and DoT. DoQ is unavailable for Cloudflare, and DNSCrypt is only offered by Quad9 and AdGuard.", &unavailable) {
            self.set_dns_mode(index);
        }

        let configurations: Vec<_> = mustela_core::dns_configurations(&self.dns_provider).collect();
        if !configurations.is_empty() {
            let labels: Vec<_> = configurations.iter().map(|(_, label)| (*label).to_owned()).collect();
            let selected = self.dns_configuration();
            let current = configurations.iter().position(|(id, _)| *id == selected).unwrap_or(0);
            let tip = match self.dns_provider.as_str() {
                DEFAULT_DNS_PROVIDER => "Choose a filtering policy, or let Automatic use the fastest resolver of any of the three policies.",
                "quad9" => "Choose Quad9’s filtering policy. The ECS presets share part of your VPN exit’s subnet with authoritative DNS servers for closer CDN answers.",
                _ => "Choose the provider’s filtering policy.",
            };
            if let Some(index) = self.combo_row(ui, panel, &mut y, "DNS filtering", &labels, current, view.dns_editable, tip) {
                self.set_dns_configuration(configurations[index].0);
            }
        }
    }

    pub(super) fn settings_page(&mut self, ui: &mut Ui, page: Rect, view: &View) {
        let palette = self.palette;
        let panel = Rect::from_min_max(pos2(page.min.x, page.min.y + 12.0), page.max);
        let mut y = panel.min.y;
        if self.switch_row(ui, panel, &mut y, "Kill switch", self.offline_lock, view.offline_lock_enabled,
            "Block internet access even after disconnecting and at startup.") {
            self.run(if self.offline_lock { "lock_off" } else { "lock_on" }, "", "");
        }
        if self.switch_row(ui, panel, &mut y, "Use Tor in app", self.tor_setup, view.tor_enabled,
            "Send everything Mustela VPN fetches itself through Tor: provider setup and server and region lists. Update checks and downloads go directly to GitHub, which blocks Tor. Your VPN traffic does not use Tor.") {
            self.run(if self.tor_setup { "tor_setup_off" } else { "tor_setup_on" }, "", "");
        }
        if self.switch_row(ui, panel, &mut y, "Auto-connect at login", self.auto_connect, true,
            "Start Mustela VPN when you log in and connect to the selected VPN.") {
            let enabled = !self.auto_connect;
            // Auto-connect owns the login item: turning it on adds one and turning it off removes it.
            if !self.smoke && !platform::set_start_at_login(enabled) {
                self.error("Could not update the Mustela VPN login item.");
            } else {
                if !enabled { self.cancel_auto_connect(); }
                self.auto_connect = enabled;
                self.settings.set_flag("autoConnect", enabled);
            }
        }
        let update_tip = if cfg!(windows) {
            "Check for new versions automatically and offer to install them. Administrator approval is still required."
        } else { "Check for new versions automatically and offer to install them. The VPN service updates itself." };
        if self.switch_row(ui, panel, &mut y, "Auto update", self.auto_update, true, update_tip) {
            self.auto_update = !self.auto_update;
            self.settings.set_flag("autoUpdate", self.auto_update);
            if self.auto_update { self.update_checked = None; self.update_tick_at = Some(Instant::now()); }
        }
        if self.switch_row(ui, panel, &mut y, "Close to tray", self.close_to_tray, true,
            "Keep Mustela VPN in the system tray when the window is closed.") {
            self.close_to_tray = !self.close_to_tray;
            self.settings.set_flag("closeToTray", self.close_to_tray);
        }
        y += 8.0 - 6.0;
        let label = widgets::label(ui, pos2(panel.min.x, y + 15.0), Align2::LEFT_CENTER, &format!("Mustela VPN {VERSION}"),
            theme::regular(theme::REGULAR), palette.text, 1.0);
        self.place(label, "version");
        let text = self.updates_label.clone();
        let rect = self.place(Rect::from_min_size(pos2(panel.max.x - widgets::button_width(ui, &text), y), vec2(widgets::button_width(ui, &text), 30.0)), "button");
        if widgets::button(ui, rect.min, Id::unique("updates"), &text, self.updates_enabled, &palette).clicked() && self.updates_enabled {
            self.check_updates(true);
        }
    }

    pub(super) fn draw_modal(&mut self, ctx: &egui::Context) {
        let palette = self.palette;
        let Some(modal) = self.modals.front() else { return };
        let (id, progress) = (modal.id, modal.progress);
        let (title, body, action, decline) = (modal.title.clone(), modal.body.clone(), modal.action.clone(), modal.decline.clone());
        let art = modal.art.clone();
        let mut input = modal.input.clone();
        let mut answer = None;
        let frame = egui::Frame::NONE.fill(palette.window).stroke(Stroke::new(1.0, palette.card_border))
            .corner_radius(12.0).inner_margin(egui::Margin::symmetric(18, 16));
        let response = egui::Modal::new(Id::unique(("modal", id))).frame(frame).backdrop_color(Color32::from_black_alpha(90)).show(ctx, |ui| {
            ui.set_width(384.0 - 36.0);
            ui.spacing_mut().item_spacing.y = 12.0;
            ui.label(egui::RichText::new(&title).font(theme::semibold(17.0)).color(palette.text));
            ui.add(egui::Label::new(egui::RichText::new(&body).font(theme::regular(theme::REGULAR)).color(palette.text)).wrap());
            if let Some(art) = &art {
                egui::ScrollArea::both().max_height(180.0).auto_shrink([false, true]).show(ui, |ui| {
                    ui.add(egui::Label::new(egui::RichText::new(art).monospace().size(9.0).color(palette.text)).extend());
                });
            }
            if let Some(value) = input.as_mut() {
                let field = ui.add(egui::TextEdit::singleline(value).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace));
                if field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) { answer = Some(true); }
                else if !field.has_focus() && art.is_some() && value.is_empty() { field.request_focus(); }
            }
            if progress {
                let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 6.0), Sense::hover());
                ui.painter().rect_filled(rect, 4.0, palette.alternate);
                let t = (ui.input(|i| i.time) * 0.8).fract() as f32;
                let chunk = rect.width() * 0.3;
                let x = rect.min.x - chunk + (rect.width() + chunk) * t;
                let bar = Rect::from_min_max(pos2(x.max(rect.min.x), rect.min.y), pos2((x + chunk).min(rect.max.x), rect.max.y));
                ui.painter().rect_filled(bar, 4.0, theme::ACCENT);
                ui.ctx().request_repaint();
                return;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let primary = action.clone().unwrap_or_else(|| "Done".into());
                if dialog_button(ui, &primary, true, &palette).clicked() { answer = Some(true); }
                if action.is_some() && dialog_button(ui, &decline, false, &palette).clicked() { answer = Some(false); }
            });
        });
        if !progress && answer.is_none() && response.should_close() { answer = Some(false); }
        if let (Some(value), Some(modal)) = (input, self.modals.front_mut()) { modal.input = Some(value); }
        if let Some(accepted) = answer {
            self.modal_text = self.modals.front().and_then(|modal| modal.input.clone());
            if let Some(mut modal) = self.modals.pop_front() {
                if let Some(callback) = modal.answer.take() { callback(self, accepted); }
            }
        }
    }

    pub(super) fn draw_logs(&mut self, ctx: &egui::Context) {
        let Some(contents) = self.logs.as_ref() else { return };
        let palette = self.palette;
        let mut close = false;
        ctx.show_viewport_immediate(egui::ViewportId::from_hash_of("mustela-logs"),
            egui::ViewportBuilder::default().with_title("Mustela VPN logs").with_inner_size([720.0, 440.0]),
            |ui, _| {
                egui::Frame::NONE.fill(palette.window).inner_margin(10).show(ui, |ui| {
                    ui.set_min_size(ui.available_size());
                    egui::Frame::NONE.fill(palette.base).stroke(Stroke::new(1.0, palette.card_border)).inner_margin(6).show(ui, |ui| {
                        egui::ScrollArea::both().stick_to_bottom(true).auto_shrink(false).show(ui, |ui| {
                            ui.add(egui::Label::new(egui::RichText::new(contents.as_str()).monospace().color(palette.text)).extend());
                        });
                    });
                });
                if ui.input(|i| i.viewport().close_requested()) { close = true; }
            });
        if close { self.logs = None; }
    }
}

pub(super) fn prepare_context(ctx: &egui::Context) -> (Palette, Images) {
    theme::install_fonts(ctx);
    if let Ok(choice) = std::env::var("MUSTELA_THEME") {
        ctx.set_theme(if choice == "light" { egui::Theme::Light } else { egui::Theme::Dark });
    }
    let palette = Palette::new(ctx.theme() == egui::Theme::Dark);
    let images = Images::load(ctx);
    apply_style(ctx, &palette);
    (palette, images)
}

pub(super) fn apply_style(ctx: &egui::Context, palette: &Palette) {
    let palette = *palette;
    ctx.global_style_mut(move |style| {
        style.interaction.tooltip_delay = 0.5;
        style.visuals.window_fill = palette.base;
        style.visuals.panel_fill = palette.window;
        style.visuals.override_text_color = Some(palette.text);
        style.visuals.window_stroke = Stroke::new(1.0, palette.card_border);
        style.visuals.window_corner_radius = 8.into();
        style.visuals.menu_corner_radius = 8.into();
    });
}


/// Fades text back in from 45% opacity whenever it changes.
pub(super) fn fade(ctx: &egui::Context, name: &str, value: &str) -> f32 {
    let id = Id::unique(("fade", name));
    let previous = ctx.data(|d| d.get_temp::<String>(id.with("text")));
    if previous.as_deref() != Some(value) {
        ctx.data_mut(|d| d.insert_temp(id.with("text"), value.to_owned()));
        if previous.is_some() { widgets::restart(ctx, id, 0.45, 1.0); }
    }
    widgets::tween(ctx, id, 1.0, 0.145)
}

pub(super) fn dialog_button(ui: &mut Ui, text: &str, primary: bool, palette: &Palette) -> egui::Response {
    let font = theme::regular(theme::REGULAR);
    let size = vec2(widgets::text_width(ui, text, font.clone()) + 28.0, 30.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let hover = response.hovered();
    let (fill, ink, border) = if primary { (theme::ACCENT, theme::ACCENT_INK, theme::ACCENT) }
        else { (palette.alternate, palette.text, if hover { theme::ACCENT } else { palette.mid }) };
    ui.painter().rect(rect.shrink(0.5), 10.0, fill, Stroke::new(1.0, border), StrokeKind::Middle);
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, text, font, ink);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}
