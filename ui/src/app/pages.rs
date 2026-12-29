//! Drawing: the window, its four pages and the notice.
// Row helpers take the painter, the layout position and the control's state.
#![allow(clippy::too_many_arguments)]
use super::*;
use theme::FLAG;
use widgets::{ARROW, INNER, INSET, OUTER};

/// The space around a page, and between its cards.
const EDGE: f32 = 16.0;
const GAP: f32 = 12.0;
/// The height of a button, a provider or a setting, and of an option under the providers.
pub(super) const ROW: f32 = 48.0;
const OPTION: f32 = 34.0;
/// The space around a notice, which leaves the ferret's circle clear.
const NOTICE_EDGE: f32 = 8.0;

/// Where a page's content goes in the window.
fn content(window: Rect) -> Rect {
    Rect::from_min_max(window.min + vec2(EDGE, EDGE), window.max - vec2(EDGE, EDGE + ROW + GAP))
}
/// Where the tabs go in the window.
fn tab_bar(window: Rect) -> Rect { Rect::from_min_max(pos2(window.min.x + EDGE, window.max.y - EDGE - ROW), window.max - vec2(EDGE, EDGE)) }
/// The middle of the ferret on the Home page, which its den in the burrows follows.
fn ferret_center(page: Rect) -> egui::Pos2 { page.center() - vec2(0.0, ROW + GAP + 46.0) }

impl App {
    /// Notes where a control is, for the smoke test.
    pub(super) fn place(&mut self, rect: Rect, name: &'static str) -> Rect { self.placed.push((self.tab, name, rect)); rect }

    pub fn draw(&mut self, ui: &mut Ui) {
        self.placed.clear();
        let view = self.view();
        // Follow the system when it switches between light and dark.
        let connected = widgets::tween(ui.ctx(), Id::unique("connected"), if view.online { 1.0 } else { 0.0 }, widgets::STATE);
        let palette = theme::palette(ui.ctx().theme() == egui::Theme::Dark, connected);
        if palette != self.palette { self.palette = palette; apply_style(ui.ctx(), &palette); }
        let window = ui.max_rect();
        title_bar::background(ui, palette.ground);
        if self.modals.is_empty() && title_bar::move_window(ui, window, "window-drag") { self.drag_release = true; }
        // The Region screen comes in from the right and pushes the pages and their tabs out to the left.
        let map = widgets::tween(ui.ctx(), Id::unique("map-open"), if self.map_open { 1.0 } else { 0.0 }, 0.5);
        // The Tailscale page does the same, as if it were the page after Settings.
        let tailscale = widgets::tween(ui.ctx(), Id::unique("tailscale-open"), if self.tailscale_open { 1.0 } else { 0.0 }, 0.5);
        let pushed = vec2((window.width() + map::LEAD) * map + window.width() * tailscale, 0.0);
        let bar = tab_bar(window);
        let position = self.page_position(ui, bar);
        // The burrows run on behind every page and Region, where they drift along with the map.
        let camera = self.camera(ui, window, &view);
        let den = ferret_center(content(window)) - window.min - DEN;
        let burrows = |much: f32| den + camera.drift * much * map - pushed - vec2(position * window.width(), 0.0);
        let pulse = match view.phase { Phase::Idle => Pulse::Off, Phase::Connecting => Pulse::Connecting, Phase::Online => Pulse::Connected };
        let glow = Glow { pulse, loud: if self.map_open { 1.1 } else { 1.0 }, color: self.mark(ui.ctx(), &view) };
        let cut = Cut { window, radius: title_bar::ROUNDED };
        self.burrow.draw(ui, &cut, [burrows(0.2), burrows(0.1)], glow, &palette);
        if map < 1.0 && tailscale < 1.0 { self.draw_pages(ui, window.translate(-pushed), position, &view); }
        if map > 0.0 { self.map_screen(ui, window.translate(vec2(window.width() + map::LEAD, 0.0) - pushed), &cut, &camera, &view); }
        if tailscale > 0.0 { self.tailscale_screen(ui, window.translate(vec2(window.width(), 0.0) - pushed)); }
        let minimize = !(self.settings.on(CLOSE_TO_TRAY) && self.tray.is_some());
        let tab = self.dragged_to().map_or(self.tab, |to| to.round() as usize);
        // A notice slides in at the top as the window's buttons slide out above it.
        let notice = widgets::tween(ui.ctx(), Id::unique("notice-shown"), if self.notice.is_some() { 1.0 } else { 0.0 }, 0.28);
        if notice < 1.0 {
            // They always show where the page leaves their corner free.
            let always = (tab == 0 && !self.map_open) || self.tailscale_open;
            title_bar::buttons(ui, window.translate(vec2(0.0, -title_bar::CORNER * notice)), always, minimize, &palette);
        }
        if notice > 0.0 { self.draw_notice(ui, window, notice); }
        if !self.modals.is_empty() { title_bar::background(ui, Color32::from_black_alpha(120)); }
        self.draw_modal(ui.ctx());
        self.draw_logs(ui.ctx());
    }

    /// The color of the ferret and its pulses, which fades with the connection's state.
    fn mark(&self, ctx: &egui::Context, view: &View) -> Color32 {
        let palette = &self.palette;
        let color = match view.phase { Phase::Online => palette.accent_text, Phase::Connecting => palette.busy, Phase::Idle => palette.idle };
        widgets::tween_color(ctx, Id::unique("mark"), color, widgets::STATE)
    }

    fn draw_pages(&mut self, ui: &mut Ui, window: Rect, position: f32, view: &View) {
        let bar = tab_bar(window);
        let dim = widgets::tween(ui.ctx(), Id::unique("settings-dim"), if view.changing { 0.55 } else { 1.0 }, 0.155);
        for tab in 0..TABS.len() {
            let offset = (tab as f32 - position) * window.width();
            if offset.abs() >= window.width() - 0.5 { continue; }
            let page = window.with_max_y(bar.min.y - GAP).translate(vec2(offset, 0.0));
            let content = content(window).translate(vec2(offset, 0.0));
            if tab == self.tab { self.page_rect = content; }
            ui.scope_builder(egui::UiBuilder::new().id_salt(("page", tab)).max_rect(content), |ui| {
                ui.set_clip_rect(page.intersect(window));
                if tab == 1 || tab == 2 { ui.multiply_opacity(dim); }
                match tab {
                    0 => self.home_page(ui, content, view),
                    1 => self.vpn_page(ui, content, view),
                    2 => self.dns_page(ui, content, view),
                    _ => self.settings_page(ui, content, view),
                }
            });
        }
        if let Some(tab) = widgets::tab_bar(ui, bar, &TABS, self.tab, position, self.dragged_to().is_some(), &self.palette) { self.set_tab(tab); }
        if self.menu.is_some() && ui.input(|i| i.key_pressed(egui::Key::Escape)) { self.menu = None; }
    }

    /// What went wrong, floating over the top of every screen until it is closed. `shown` goes from 0 to 1.
    fn draw_notice(&mut self, ui: &mut Ui, window: Rect, shown: f32) {
        let palette = self.palette;
        // Once closed, it keeps its text while it slides out.
        let last = Id::unique("notice-last");
        if let Some(notice) = &self.notice { ui.data_mut(|d| d.insert_temp(last, notice.clone())); }
        let (short, full) = ui.data(|d| d.get_temp::<(String, String)>(last)).unwrap_or_default();
        let rect = Rect::from_min_size(window.min + vec2(NOTICE_EDGE, NOTICE_EDGE), vec2(window.width() - 2.0 * NOTICE_EDGE, ROW));
        self.place(rect, "notice");
        // It covers the top edge, so the window moves by it too. Its place stays taken until it is gone, so that
        // a double click on its close button does not reach the window's.
        if self.modals.is_empty() && title_bar::move_window(ui, rect, "notice-drag") { self.drag_release = true; }
        let rect = rect.translate(vec2(0.0, -(ROW + 2.0 * NOTICE_EDGE) * (1.0 - shown)));
        widgets::shadow(ui.painter(), rect, OUTER, 1.0);
        ui.painter().rect_filled(rect, OUTER, palette.menu);
        let close = Rect::from_center_size(rect.right_center() - vec2(24.0, 0.0), vec2(32.0, 32.0));
        let log = Rect::from_center_size(close.center() - vec2(42.0, 0.0), vec2(44.0, 32.0));
        if widgets::row(ui, log, ui.scope_id().with("notice-log"), true, &palette).on_hover_text("Open the diagnostic log.").clicked() { self.open_logs(); }
        widgets::label(ui, log.center(), Align2::CENTER_CENTER, "Log", theme::semibold(13.0), palette.accent_text, 1.0);
        self.place(close, "notice-close");
        if widgets::row(ui, close, ui.scope_id().with("notice-close"), true, &palette).clicked() { self.notice = None; }
        theme::paint_icon(ui.painter(), Icon::Close, close.center(), 18.0, palette.muted);
        let area = Rect::from_min_max(rect.min + vec2(16.0, 0.0), pos2(log.min.x - 6.0, rect.max.y));
        let mut job = egui::text::LayoutJob::simple(short, theme::regular(13.0), palette.text, area.width());
        job.wrap.max_rows = 2;
        let galley = ui.fonts_mut(|fonts| fonts.layout_job(job));
        ui.painter().galley(pos2(area.min.x, area.center().y - galley.size().y / 2.0), galley, palette.text);
        widgets::tip(ui, area, ui.scope_id().with("notice-text"), &full);
    }

    fn home_page(&mut self, ui: &mut Ui, page: Rect, view: &View) {
        let palette = self.palette;
        let region = self.place(page.with_min_y(page.max.y - ROW), "region-row");
        let connect = self.place(region.translate(vec2(0.0, -ROW - GAP)), "power");
        let ferret = ferret_center(page);
        let top = ferret - vec2(0.0, 80.0);
        self.ferret(ui, Rect::from_center_size(ferret, vec2(160.0, 160.0)), view);
        let opacity = fade(ui.ctx(), "state", &view.text);
        let state = widgets::label(ui, top + vec2(0.0, 193.0), Align2::CENTER_CENTER, &view.text, theme::bold(26.0), palette.text, opacity);
        self.place(state, "state");
        widgets::tip(ui, state, Id::unique("state-tip"), &view.state_tip);
        let opacity = fade(ui.ctx(), "line", &view.line);
        let line = widgets::short_label(ui, top + vec2(0.0, 222.0), Align2::CENTER_CENTER, &view.line, theme::regular(theme::REGULAR),
            palette.muted.gamma_multiply(opacity), page.width());
        self.place(line, "line");
        if view.online { widgets::tip(ui, line, Id::unique("line-tip"), &view.line_tip); }
        if view.show_duration {
            let clock = widgets::label(ui, top + vec2(0.0, 242.0), Align2::CENTER_CENTER, &self.duration_text(), theme::regular(theme::REGULAR), palette.muted, 1.0);
            self.place(clock, "duration");
        }

        let (text, primary) = if view.can_cancel { ("Cancel", false) } else if view.engaged { ("Disconnect", false) } else { ("Connect", true) };
        if widgets::button(ui, connect, Id::unique("connect"), text, theme::bold(16.0), view.power_enabled, primary, &palette).clicked() { self.toggle_vpn(false); }

        ui.painter().rect_filled(region, OUTER, palette.surface);
        let (flag, name, country) = self.region_shown(view);
        if self.option(ui, region, Some(Icon::Pin), "Region", (flag, &name), Icon::Right, self.has_regions(), country, 15.0) { self.open_map(); }
    }

    /// The ferret in its circle. It changes color with the connection, and is the connect button too.
    fn ferret(&mut self, ui: &mut Ui, rect: Rect, view: &View) {
        let palette = self.palette;
        let response = ui.interact(rect, Id::unique("ferret"), if view.power_enabled { Sense::click() } else { Sense::hover() })
            .on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(view.power_name);
        if response.clicked() { self.toggle_vpn(false); }
        // Under the pointer it rests a little larger.
        let rest = 1.0 + 0.06 * widgets::tween(ui.ctx(), Id::unique("ferret-hover"), if response.hovered() { 1.0 } else { 0.0 }, 0.2);
        let painter = ui.painter();
        painter.circle_filled(rect.center(), 71.0, palette.hole);
        let color = self.mark(ui.ctx(), view);
        painter.image(self.images.ferret.id(), Rect::from_center_size(rect.center(), egui::Vec2::splat(120.0 * breath(ui, view.phase, rest))),
            Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), color);
        let ring = |radius: f32, opacity: f32| painter.circle_stroke(rect.center(), radius, Stroke::new(3.0, palette.accent_text.gamma_multiply(opacity)));
        match view.phase {
            Phase::Connecting => {
                let turn = (ui.input(|i| i.time) / 1.1).fract() as f32;
                let points = (0..=24).map(|step| rect.center() + 77.0 * egui::Vec2::angled((turn + step as f32 / 96.0) * std::f32::consts::TAU));
                painter.add(egui::Shape::line(points.collect(), Stroke::new(4.0, palette.busy)));
                ui.ctx().request_repaint();
            }
            Phase::Online => {
                ring(77.5, 1.0);
                // A ripple when the VPN comes up.
                let ripple = widgets::tween(ui.ctx(), Id::unique("ripple"), 1.0, 0.8);
                if ripple < 1.0 { ring(77.5 + 35.0 * ripple, 0.7 * (1.0 - ripple)); }
            }
            Phase::Idle => {}
        }
        if view.phase != Phase::Online { widgets::restart_at(ui.ctx(), Id::unique("ripple"), 0.0); }
    }

    /// A card of providers, one of them chosen. Returns the one clicked.
    fn providers(&mut self, ui: &mut Ui, page: Rect, name: &'static str, cards: &'static [providers::Card], selected: &str, enabled: bool) -> Option<&'static str> {
        let palette = self.palette;
        let card = page.with_max_y(page.min.y + ROW * cards.len() as f32 + 2.0 * INSET);
        ui.painter().rect_filled(card, OUTER, palette.surface);
        let row = |at: f32| Rect::from_min_size(card.min + vec2(INSET, INSET + ROW * at), vec2(card.width() - 2.0 * INSET, ROW));
        let current = cards.iter().position(|card| card.id == selected).unwrap_or(0);
        ui.painter().rect_filled(row(widgets::tween(ui.ctx(), Id::unique((name, "glide")), current as f32, 0.32)), INNER, theme::pick(&palette));
        let chosen = widgets::choices(ui, Id::unique((name, "choices")), cards.len(), current, enabled, row, &palette);
        for (index, card) in cards.iter().enumerate() {
            let rect = self.place(row(index as f32), "card");
            widgets::tip(ui, rect, Id::unique((name, card.id)), card.note);
            let logo = rect.left_center() + vec2(23.0, 0.0);
            match (self.images.logo(card.id), card.id) {
                (Some(image), _) => { ui.painter().image(image.id(), Rect::from_center_size(logo, vec2(22.0, 22.0)),
                    Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), Color32::WHITE); }
                (None, AUTO) => theme::paint_icon(ui.painter(), Icon::Bolt, logo, 22.0, palette.text),
                (None, _) => theme::paint_icon(ui.painter(), Icon::Shield, logo, 22.0, palette.text),
            }
            let text = rect.min + vec2(46.0, 0.0);
            widgets::label(ui, text + vec2(0.0, 16.0), Align2::LEFT_CENTER, card.title, theme::semibold(15.0), palette.text, 1.0);
            widgets::label(ui, text + vec2(0.0, 34.0), Align2::LEFT_CENTER, card.summary, theme::regular(12.0), palette.muted, 1.0);
            if index == current { theme::paint_icon(ui.painter(), Icon::Check, rect.right_center() - vec2(22.0, 0.0), 20.0, palette.accent_text); }
        }
        chosen.map(|index| cards[index].id)
    }

    /// The card under the providers, with room for `rows` options. Returns where its first row goes.
    fn options_card(&self, ui: &Ui, page: Rect, cards: usize, rows: usize) -> Rect {
        let top = page.min.y + ROW * cards as f32 + 2.0 * INSET + GAP;
        let card = Rect::from_min_size(pos2(page.min.x, top), vec2(page.width(), OPTION * rows as f32 + 2.0 * INSET));
        if rows > 0 { ui.painter().rect_filled(card, OUTER, self.palette.surface); }
        Rect::from_min_size(card.min + vec2(INSET, INSET), vec2(card.width() - 2.0 * INSET, OPTION))
    }

    /// Whether the selected provider picks its region itself, and is the one in use when connected.
    pub(super) fn region_automatic(&self) -> bool {
        let provider = &self.selected_provider;
        self.menus(provider).region(&self.settings, provider) == "auto" && (self.auto() || self.active_provider == *provider)
    }

    /// The selected provider's region: its flag and name. While Automatic is connected, the flag is that of the
    /// country it chose, which is named last.
    fn region_shown<'a>(&self, view: &'a View) -> (Option<usize>, String, &'a str) {
        let provider = &self.selected_provider;
        let (flag, name) = self.menus(provider).region_name(&self.settings, provider);
        match &view.country {
            Some((flag, country)) if self.region_automatic() => (Some(*flag), name, country),
            _ => (flag, name, ""),
        }
    }

    /// A row with a name on the left, after an `icon` if it has one, and the current choice on the right, after its flag if
    /// it has one. True when clicked.
    fn option(&mut self, ui: &Ui, rect: Rect, icon: Option<Icon>, name: &'static str, (flag, value): (Option<usize>, &str), arrow: Icon, enabled: bool, tip: &str, size: f32) -> bool {
        let palette = self.palette;
        let response = widgets::row(ui, rect, ui.scope_id().with(("option", name)), enabled, &palette);
        let response = if tip.is_empty() { response } else { response.on_hover_text(tip) };
        let padding = vec2(if rect.height() > OPTION { 16.0 } else { 12.0 }, 0.0);
        let (mut left, mut right) = (rect.left_center() + padding, rect.right_center() - padding);
        if let Some(icon) = icon {
            theme::paint_icon(ui.painter(), icon, left + vec2(10.0, 0.0), 20.0, palette.muted);
            left.x += 30.0;
        }
        let name = widgets::label(ui, left, Align2::LEFT_CENTER, name, theme::regular(size), palette.muted, 1.0);
        theme::paint_icon(ui.painter(), arrow, right - vec2(ARROW / 2.0, 0.0), ARROW, palette.muted);
        right.x -= ARROW + 8.0;
        let room = right.x - name.max.x - 12.0 - if flag.is_some() { FLAG.x + 8.0 } else { 0.0 };
        let value = widgets::short_label(ui, right, Align2::RIGHT_CENTER, value, theme::semibold(size), if enabled { palette.text } else { palette.muted }, room);
        if let Some(flag) = flag { self.images.paint_flag(ui.painter(), flag, pos2(value.min.x - 8.0 - FLAG.x, rect.center().y), if enabled { 1.0 } else { 0.5 }); }
        response.clicked()
    }

    /// An option that opens a menu. Moves `row` down and returns the entry picked. `unavailable` ones cannot be.
    fn menu_option(&mut self, ui: &Ui, row: &mut Rect, name: &'static str, items: &[String], current: usize, enabled: bool, tip: &str, unavailable: &[usize]) -> Option<usize> {
        let rect = self.place(*row, "option");
        *row = row.translate(vec2(0.0, OPTION));
        let value = items.get(current).cloned().unwrap_or_default();
        let open = self.menu == Some(name) && enabled;
        let clicked = self.option(ui, rect, None, name, (None, &value), Icon::Down, enabled, if open { "" } else { tip }, theme::REGULAR);
        if clicked { self.menu = if open { None } else { Some(name) }; }
        if self.menu == Some(name) && !enabled { self.menu = None; }
        let id = ui.scope_id().with(("menu", name));
        let shown = widgets::tween(ui.ctx(), id.with("shown"), if open { 1.0 } else { 0.0 }, 0.25);
        // Folded onto the choice after 0.25 s, the box then fades out over 0.2 s.
        let left = widgets::tween(ui.ctx(), id.with("left"), if open { 1.0 } else { 0.0 }, if open { 0.1 } else { 0.45 });
        if left == 0.0 { return None; }
        let opacity = egui::emath::ease_in_ease_out((left.cbrt() * 0.45 / 0.2).min(1.0));
        let picked = widgets::menu(ui, rect, id, items, current, unavailable, open, shown, opacity, &self.palette);
        if open && (picked.is_some() || (!clicked && ui.input(|i| i.pointer.any_click()))) { self.menu = None; }
        picked
    }

    fn policy_option(&mut self, ui: &Ui, row: Rect, url: &str) {
        let rect = self.place(row, "policy");
        if widgets::row(ui, rect, ui.scope_id().with("policy"), true, &self.palette).on_hover_text("Open the provider’s privacy policy in your browser.").clicked() {
            platform::open_url(url);
        }
        widgets::label(ui, rect.left_center() + vec2(12.0, 0.0), Align2::LEFT_CENTER, "Privacy policy", theme::semibold(theme::REGULAR), self.palette.accent_text, 1.0);
    }

    fn vpn_page(&mut self, ui: &mut Ui, page: Rect, view: &View) {
        let selected = self.selected_provider.clone();
        if let Some(id) = self.providers(ui, page, "vpn", &providers::VPN, &selected, view.providers_enabled) { self.select_provider(id); }
        // Every provider shows the same rows in the same order, those it has: Region, Protocol, Route through.
        let Some(card) = providers::VPN.iter().find(|card| card.id == selected) else { return };
        let benefit = match card.id {
            "riseup" => "Riseup then sees the entry VPN's address instead of yours. Automatic keeps to UDP there.",
            "vpngate" => "Recommended for VPN Gate: the volunteer server then sees the entry VPN's address instead of yours. Automatic keeps to UDP there.",
            "warp" => "WARP already is Cloudflare, and runs on the same WireGuard engine as Proton Stealth, so it runs only inside Proton Stealth, over MASQUE.",
            "windscribe" => "Through Warp MASQUE, Windscribe sees Cloudflare's address instead of yours.",
            "proton" => "Through Warp MASQUE, Proton sees Cloudflare's address instead of yours. For Proton Stealth, choose Stealth as the VPN protocol.",
            _ => "",
        };
        let has = [!card.region_note.is_empty(), !card.protocols.is_empty(), !benefit.is_empty(), card.policy.is_some()];
        let mut row = self.options_card(ui, page, providers::VPN.len(), has.iter().filter(|has| **has).count() + card.switches.len());
        if has[0] {
            let rect = self.place(row, "option");
            row = row.translate(vec2(0.0, OPTION));
            let (flag, name, country) = self.region_shown(view);
            let tip = if country.is_empty() { card.region_note.to_owned() } else { format!("{country}\n{}", card.region_note) };
            if self.option(ui, rect, None, "Region", (flag, &name), Icon::Right, true, &tip, theme::REGULAR) { self.open_map(); }
        }
        if has[1] {
            let labels: Vec<String> = card.protocols.iter().map(|protocol| protocol.1.to_owned()).collect();
            let current = self.menus(card.id).protocol_index();
            if let Some(index) = self.menu_option(ui, &mut row, "Protocol", &labels, current, view.protocol_enabled, card.protocol_note, &[]) {
                self.set_protocol(index);
            }
        }
        if has[2] {
            // Choices that cannot carry this provider are shown but cannot be picked.
            let labels: Vec<String> = ROUTES.iter().map(|route| route.1.to_owned()).collect();
            let unavailable: Vec<usize> = (0..ROUTES.len()).filter(|index| !self.route_usable(*index)).collect();
            let current = if self.layer_entry().is_empty() { 0 } else { self.route(card.id) };
            let tip = format!("Run this VPN inside another one, such as You → Proton Stealth → VPN. {benefit}");
            if let Some(index) = self.menu_option(ui, &mut row, "Route through", &labels, current, view.protocol_enabled, &tip, &unavailable) {
                self.set_route(index);
            }
        }
        for switch in card.switches {
            if self.switch(ui, &mut row, switch, true) { self.flip(switch.id); }
        }
        if let Some(url) = card.policy { self.policy_option(ui, row, url); }
    }

    fn dns_page(&mut self, ui: &mut Ui, page: Rect, view: &View) {
        let selected = self.dns_provider.clone();
        if let Some(id) = self.providers(ui, page, "dns", &providers::DNS, &selected, view.dns_editable) { self.select_dns(id); }
        if !self.custom_dns() { return; }
        let configurations: Vec<_> = mustela_core::dns_configurations(&self.dns_provider).collect();
        let policy = privacy_policy(&self.dns_provider);
        let rows = 1 + usize::from(!configurations.is_empty()) + usize::from(policy.is_some());
        let mut row = self.options_card(ui, page, providers::DNS.len(), rows);
        let modes: Vec<String> = DNS_PROTOCOLS.iter().map(|(_, label)| (*label).to_owned()).collect();
        let unavailable: Vec<usize> = (0..DNS_PROTOCOLS.len()).filter(|index| !self.dns_protocol_available(*index)).collect();
        if let Some(index) = self.menu_option(ui, &mut row, "Protocol", &modes, self.dns_protocol_index(), view.dns_editable,
            "Automatic times every protocol the resolver offers on each connection and keeps the fastest, falling back to a TCP protocol if UDP stops working. Over Proton Stealth it only uses DoH2 and DoT. DoQ is unavailable for Cloudflare, and DNSCrypt is only offered by Quad9 and AdGuard.", &unavailable) {
            self.set_dns_mode(index);
        }
        if !configurations.is_empty() {
            let labels: Vec<_> = configurations.iter().map(|(_, label)| (*label).to_owned()).collect();
            let selected = self.dns_configuration();
            let current = configurations.iter().position(|(id, _)| *id == selected).unwrap_or(0);
            let tip = match self.dns_provider.as_str() {
                DEFAULT_DNS_PROVIDER => "Choose a filtering policy, or let Automatic use the fastest resolver of any of the three policies.",
                "quad9" => "Choose Quad9’s filtering policy. The ECS presets share part of your VPN exit’s subnet with authoritative DNS servers for closer CDN answers.",
                _ => "Choose the provider’s filtering policy.",
            };
            if let Some(index) = self.menu_option(ui, &mut row, "Filtering", &labels, current, view.dns_editable, tip, &[]) {
                self.set_dns_configuration(configurations[index].0);
            }
        }
        if let Some(url) = policy { self.policy_option(ui, row, url); }
    }

    /// A settings card with `rows` rows of `height`, `down` from the top. Returns its first row and moves `down` past it.
    pub(super) fn settings_card(&self, ui: &Ui, page: Rect, down: &mut f32, rows: usize, height: f32) -> Rect {
        let card = Rect::from_min_size(pos2(page.min.x, page.min.y + *down), vec2(page.width(), height * rows as f32 + 2.0 * INSET));
        ui.painter().rect_filled(card, OUTER, self.palette.surface);
        *down += card.height() + GAP;
        Rect::from_min_size(card.min + vec2(INSET, INSET), vec2(card.width() - 2.0 * INSET, height))
    }

    /// A row that opens something, with a `value` on the right. Moves `row` down. True when clicked.
    pub(super) fn link(&mut self, ui: &Ui, row: &mut Rect, name: &'static str, value: &str, tip: &str) -> bool {
        let palette = self.palette;
        let rect = self.place(*row, name);
        *row = row.translate(vec2(0.0, row.height()));
        let response = widgets::row(ui, rect, Id::unique(("link", name)), true, &palette);
        let clicked = response.clicked();
        if !tip.is_empty() { response.on_hover_text(tip); }
        let name = widgets::label(ui, rect.left_center() + vec2(12.0, 0.0), Align2::LEFT_CENTER, name, theme::semibold(15.0), palette.text, 1.0);
        let arrow = rect.right_center() - vec2(16.0 + ARROW / 2.0, 0.0);
        theme::paint_icon(ui.painter(), Icon::Right, arrow, ARROW, palette.muted);
        let right = arrow - vec2(ARROW / 2.0 + 8.0, 0.0);
        widgets::short_label(ui, right, Align2::RIGHT_CENTER, value, theme::regular(theme::REGULAR), palette.muted, right.x - name.max.x - 12.0);
        clicked
    }

    /// Whether a switch is on. The service keeps the kill switch, Tor and Tailscale, the app's own settings the rest.
    pub(crate) fn on(&self, id: &str) -> bool {
        match id {
            KILL_SWITCH => self.offline_lock,
            TOR_SETUP => self.tor_setup,
            TAILSCALE | TAILSCALE_BLOCK => self.tailscale_on(id),
            _ => self.settings.on(id),
        }
    }

    /// Turns a switch on or off, and does what that takes beyond saving it.
    pub(super) fn flip(&mut self, id: &'static str) {
        let on = !self.on(id);
        match id {
            KILL_SWITCH => return self.run(if on { "lock_on" } else { "lock_off" }, "", ""),
            TOR_SETUP => return self.run(if on { "tor_setup_on" } else { "tor_setup_off" }, "", ""),
            TAILSCALE | TAILSCALE_BLOCK => return self.set_tailscale(if id == TAILSCALE { TAILSCALE } else { TAILSCALE_BLOCK }, if on { "on" } else { "off" }),
            START_AT_LOGIN if !self.smoke && !platform::set_start_at_login(on) => return self.error("Could not update the Mustela VPN login item."),
            AUTO_CONNECT if !on => self.cancel_auto_connect(),
            AUTO_UPDATE if on => { self.update_checked = None; self.update_tick_at = Some(Instant::now()); }
            _ => {}
        }
        self.settings.set_flag(id, on);
    }

    /// A setting's row, with its summary under its name. Moves `row` down. True when clicked.
    pub(super) fn switch(&mut self, ui: &Ui, row: &mut Rect, switch: &'static Switch, enabled: bool) -> bool {
        let (palette, on) = (self.palette, self.on(switch.id));
        let rect = self.place(*row, "switch");
        *row = row.translate(vec2(0.0, row.height()));
        let id = Id::unique(("switch", switch.id));
        let response = widgets::row(ui, rect, id, enabled, &palette).on_hover_text(switch.note);
        let text = rect.left_center() + vec2(12.0, 0.0);
        let up = if switch.summary.is_empty() { 0.0 } else { 9.0 };
        // Among a provider's options it looks like one of them.
        let (font, color) = if row.height() > OPTION { (theme::semibold(15.0), palette.text) } else { (theme::regular(theme::REGULAR), palette.muted) };
        widgets::label(ui, text - vec2(0.0, up), Align2::LEFT_CENTER, switch.title, font, color, 1.0);
        if !switch.summary.is_empty() { widgets::label(ui, text + vec2(0.0, up), Align2::LEFT_CENTER, switch.summary, theme::regular(12.0), palette.muted, 1.0); }
        let track = Rect::from_center_size(rect.right_center() - vec2(12.0 + 21.0, 0.0), vec2(42.0, 24.0));
        widgets::paint_switch(ui.painter(), track, widgets::tween(ui.ctx(), id.with("slide"), if on { 1.0 } else { 0.0 }, 0.2), enabled, &palette);
        response.clicked()
    }

    fn settings_page(&mut self, ui: &mut Ui, page: Rect, view: &View) {
        let palette = self.palette;
        // One card of switches and one of links. The rows share the page, which has no room for more cards.
        let switches: Vec<_> = switches::CARDS.into_iter().flatten().collect();
        const LINKS: usize = 3;
        let height = ((page.height() - GAP - 4.0 * INSET) / (switches.len() + LINKS) as f32).floor().min(ROW);
        let mut down = 0.0;
        let mut row = self.settings_card(ui, page, &mut down, switches.len(), height);
        for switch in switches {
            let enabled = match switch.id { KILL_SWITCH => view.offline_lock_enabled, TOR_SETUP => view.tor_enabled, _ => true };
            if self.switch(ui, &mut row, switch, enabled) { self.flip(switch.id); }
        }
        let mut row = self.settings_card(ui, page, &mut down, LINKS, height);
        self.refresh_tailscale();
        let (state, _) = self.tailscale_state();
        if self.link(ui, &mut row, "Tailscale", state, "Reach your Tailscale devices through the VPN.") { self.menu = None; self.tailscale_open = true; }
        if self.link(ui, &mut row, "Diagnostic log", "", "") { self.open_logs(); }
        let row = self.place(row, "version");
        widgets::label(ui, row.left_center() + vec2(12.0, 0.0), Align2::LEFT_CENTER, &format!("Version {VERSION}"), theme::regular(theme::REGULAR), palette.muted, 1.0);
        let font = theme::semibold(theme::REGULAR);
        let button = row.with_min_x(row.max.x - widgets::text_width(ui, &self.updates_label, font.clone()) - 24.0);
        let clicked = widgets::row(ui, button, Id::unique("updates"), self.updates_enabled, &palette).clicked();
        let color = if self.updates_enabled { palette.accent_text } else { palette.muted };
        widgets::label(ui, button.center(), Align2::CENTER_CENTER, &self.updates_label, font, color, 1.0);
        if clicked { self.update_clicked(); }
    }
}

pub(super) fn prepare_context(ctx: &egui::Context) -> (Palette, Images) {
    theme::install_fonts(ctx);
    if let Ok(choice) = std::env::var("MUSTELA_THEME") {
        ctx.set_theme(if choice == "light" { egui::Theme::Light } else { egui::Theme::Dark });
    }
    let palette = theme::palette(ctx.theme() == egui::Theme::Dark, 0.0);
    let images = Images::load(ctx);
    apply_style(ctx, &palette);
    (palette, images)
}

pub(super) fn apply_style(ctx: &egui::Context, palette: &Palette) {
    let palette = *palette;
    ctx.global_style_mut(move |style| {
        style.interaction.tooltip_delay = 0.5;
        // egui's own width is wider than the window.
        style.spacing.tooltip_width = 300.0;
        style.visuals.window_fill = palette.menu;
        style.visuals.panel_fill = palette.ground;
        style.visuals.override_text_color = Some(palette.text);
        style.visuals.window_stroke = Stroke::NONE;
        style.visuals.window_corner_radius = 12.into();
        style.visuals.menu_corner_radius = 12.into();
    });
}


/// The ferret's size, `rest` while nothing happens. It shrinks and grows while connecting, and bounces once connected, always from the size it has.
fn breath(ui: &Ui, phase: Phase, rest: f32) -> f32 {
    #[derive(Clone, Copy)]
    struct Breath { phase: Phase, since: f64, from: f32 }
    let (id, now) = (Id::unique("ferret-breath"), ui.input(|i| i.time));
    let size = |breath: Breath| {
        let passed = (now - breath.since) as f32;
        match breath.phase {
            Phase::Connecting => widgets::keyframes(&[rest, 0.9, rest], (passed / 1.1).fract()),
            Phase::Online => widgets::keyframes(&[breath.from, 1.2, 0.95, rest], passed / 0.75),
            Phase::Idle => widgets::keyframes(&[breath.from, rest], passed / 0.2),
        }
    };
    // Already connected when the app opened: nothing to celebrate.
    let still = Breath { phase, since: f64::NEG_INFINITY, from: 1.0 };
    let mut breath = ui.data(|d| d.get_temp::<Breath>(id)).unwrap_or(still);
    if breath.phase != phase {
        breath = if breath.phase == Phase::Idle && phase == Phase::Online { still } else { Breath { phase, since: now, from: size(breath) } };
    }
    ui.data_mut(|d| d.insert_temp(id, breath));
    if now - breath.since < 0.8 { ui.ctx().request_repaint(); }
    if widgets::ANIMATE.load(std::sync::atomic::Ordering::Relaxed) { size(breath) } else { rest }
}

/// Fades text back in from 45% opacity whenever it changes.
pub(super) fn fade(ctx: &egui::Context, name: &str, value: &str) -> f32 {
    let id = Id::unique(("fade", name));
    let previous = ctx.data(|d| d.get_temp::<String>(id.with("text")));
    if previous.as_deref() != Some(value) {
        ctx.data_mut(|d| d.insert_temp(id.with("text"), value.to_owned()));
        if previous.is_some() { widgets::restart(ctx, id, 0.45, 1.0, 0.145); }
    }
    widgets::tween(ctx, id, 1.0, 0.145)
}
