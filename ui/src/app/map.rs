//! The Region screen: a dotted world map over the whole window, with the regions listed on the right.
use super::*;
use mustela_core::map;

/// The list's width, and how far across the window the chosen region sits.
const LIST: f32 = 180.0;
const SPOT: f32 = 0.27;

/// The region list pulled past an end, which it springs back from.
#[derive(Default)]
pub(super) struct Stretch {
    /// How far it was scrolled past the end: positive at the top, negative at the bottom.
    pulled: f32,
    pulled_at: f64,
    /// The room left to scroll above and below.
    above: f32,
    below: f32,
}

impl Stretch {
    /// The most the list moves, in points: it resists more the further it is pulled.
    const MOST: f32 = 110.0;
    /// Seconds without scrolling before it springs back, and how long that takes.
    const PAUSE: f32 = 0.12;
    const SPRING: f32 = 0.5;

    /// Takes the scrolling past an end of `list`, and returns how far to move the rows.
    fn follow(&mut self, ui: &Ui, list: Rect) -> f32 {
        let (now, scroll) = ui.input(|i| (i.time, i.smooth_scroll_delta.y));
        let sprung = (((now - self.pulled_at) as f32 - Self::PAUSE) / Self::SPRING).clamp(0.0, 1.0);
        let mut shift = Self::MOST * self.pulled / (self.pulled.abs() + 200.0) * (1.0 - widgets::back_out(sprung));
        let past = if scroll > 0.0 { self.above < 0.5 } else { self.below < 0.5 };
        if scroll != 0.0 && (past || shift.abs() > 0.5) && ui.rect_contains_pointer(list) {
            // Pulls on from where it is now, also halfway through springing back.
            let before = 200.0 * shift / (Self::MOST - shift.abs());
            self.pulled = if before * (before + scroll) < 0.0 { 0.0 } else { before + scroll };
            self.pulled_at = now;
            shift = Self::MOST * self.pulled / (self.pulled.abs() + 200.0);
            ui.input_mut(|i| i.smooth_scroll_delta.y = 0.0);
        }
        if shift != 0.0 { ui.ctx().request_repaint(); }
        shift
    }
}

impl App {
    pub(super) fn open_map(&mut self) {
        self.menu = None;
        self.map_open = true;
        self.ctx.data_mut(|d| d.insert_temp(Id::unique("region-scroll"), true));
        if self.selected_provider == "windscribe" { self.refresh_windscribe(false); }
        self.refresh_regions();
    }

    /// Whether the selected provider has regions to choose from.
    pub(super) fn has_regions(&self) -> bool {
        providers::VPN.iter().any(|card| card.id == self.selected_provider && !card.region_note.is_empty())
    }

    pub(super) fn map_screen(&mut self, ui: &mut Ui, screen: Rect, view: &View) {
        let palette = self.palette;
        let spot = self.menus(&self.selected_provider).chosen().and_then(|region| region.spot);
        draw_map(ui, screen, spot, &palette);
        self.region_list(ui, screen, view);
        let back = Rect::from_min_size(screen.min + vec2(16.0, 16.0), vec2(32.0, 32.0));
        let response = widgets::press(ui, back, Id::unique("back"), true, &palette);
        ui.painter().rect_filled(back, widgets::INNER, if response.hovered() { palette.menu } else { palette.surface });
        theme::paint_icon(ui.painter(), Icon::Back, back.center(), 22.0, palette.text);
        self.place(back, "back");
        if response.clicked() || (self.modals.is_empty() && ui.input(|i| i.key_pressed(egui::Key::Escape))) { self.map_open = false; }
    }

    /// The regions, spread from top to bottom, or scrolling where there are too many.
    fn region_list(&mut self, ui: &mut Ui, screen: Rect, view: &View) {
        let palette = self.palette;
        let provider = self.selected_provider.clone();
        let (names, current) = (self.menus(&provider).region_labels(), self.menus(&provider).region_index());
        let height = ((screen.height() - 2.0 * 16.0) / names.len() as f32).clamp(44.0, 72.0);
        let list = Rect::from_min_max(pos2(screen.max.x - 16.0 - LIST, screen.min.y), pos2(screen.max.x - 16.0, screen.max.y));
        let glide = widgets::tween(ui.ctx(), Id::unique("region-glide"), current as f32, 0.32);
        let opened = ui.data_mut(|d| d.remove_temp::<bool>(Id::unique("region-scroll"))).is_some();
        let mut picked = None;
        let shift = self.stretch.follow(ui, list);
        ui.scope_builder(egui::UiBuilder::new().max_rect(list), |ui| {
            let scrolled = egui::ScrollArea::vertical().id_salt(("regions", &provider)).auto_shrink(false)
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden).show(ui, |ui| {
                let (area, _) = ui.allocate_exact_size(vec2(LIST, height * names.len() as f32 + 32.0), Sense::hover());
                let row = |at: f32| Rect::from_min_size(area.min + vec2(0.0, 16.0 + shift + height * at), vec2(LIST, height));
                ui.painter().rect_filled(row(glide), widgets::INNER, palette.pick());
                if opened { ui.scroll_to_rect(row(current as f32), Some(egui::Align::Center)); }
                let enabled = view.protocol_enabled;
                picked = widgets::choices(ui, Id::unique("regions"), names.len(), current, enabled, row, &palette);
                for (index, name) in names.iter().enumerate() {
                    let rect = row(index as f32);
                    if !ui.is_rect_visible(rect) { continue; }
                    let color = if enabled { palette.text } else { palette.muted };
                    widgets::short_label(ui, rect.right_center() - vec2(12.0, 0.0), Align2::RIGHT_CENTER, name, theme::semibold(15.0), color, LIST - 50.0);
                    if index == current { theme::paint_icon(ui.painter(), Icon::Check, rect.left_center() + vec2(22.0, 0.0), 20.0, palette.accent_text); }
                    if ui.clip_rect().contains_rect(rect) { self.place(rect, "region"); }
                }
            });
            self.stretch.above = scrolled.state.clamped_offset().y;
            self.stretch.below = scrolled.content_size.y - scrolled.inner_rect.height() - scrolled.state.clamped_offset().y;
        });
        if let Some(index) = picked { self.set_region(index); }
    }
}

/// The map, flying to `spot` when there is one. It fades out under the list.
fn draw_map(ui: &Ui, screen: Rect, spot: Option<(f32, f32)>, palette: &Palette) {
    let zoom = screen.height() / map::SIZE.1 * if spot.is_some() { 1.4 } else { 1.03 };
    let look = spot.unwrap_or((map::SIZE.0 / 2.0, 150.0));
    let left = screen.width() * SPOT - look.0 * zoom;
    let top = (screen.height() / 2.0 - look.1 * zoom).clamp(screen.height() - map::SIZE.1 * zoom, 0.0);
    let fly = |name: &str, target: f32| widgets::tween(ui.ctx(), Id::unique(("map", name)), target, 0.9);
    let (zoom, left, top) = (fly("zoom", zoom), fly("left", left), fly("top", top));
    let at = |(x, y): (f32, f32)| screen.min + vec2(left + x * zoom, top + y * zoom);
    let painter = ui.painter().with_clip_rect(screen);
    let radius = map::DOT * zoom;
    for dot in map::dots() {
        let center = at(dot);
        if !screen.expand(radius).contains(center) { continue; }
        // Solid on the left third, gone behind the list's right edge.
        let fade = 1.0 - ((center.x - screen.min.x) / screen.width() - 0.35) / 0.5;
        if fade > 0.0 { painter.circle_filled(center, radius, palette.dots.gamma_multiply(fade.min(1.0))); }
    }
    let Some(spot) = spot else { return };
    let size = widgets::tween(ui.ctx(), Id::unique(("spot", spot.0 as i32, spot.1 as i32)), 1.0, 0.3);
    painter.circle_filled(at(spot), 21.0 * size, palette.accent_text.gamma_multiply(0.25));
    painter.circle_filled(at(spot), 7.0 * size, palette.accent_text);
}
