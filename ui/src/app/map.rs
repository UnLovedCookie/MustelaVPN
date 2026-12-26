//! The Region screen: a dotted world map over the whole window, with the regions listed on the right.
use super::*;
use mustela_core::map;
use egui::Vec2;
use theme::FLAG;

/// The list's width, and how far across the window the dot sits.
const LIST: f32 = 204.0;
const SPOT: f32 = 0.27;
/// How much wider than the window the screen is, on its left. That part is only seen while it slides in.
pub(super) const LEAD: f32 = 260.0;

/// Where the map is: its top left corner from the screen's, and its scale.
pub(super) struct Camera {
    zoom: f32,
    offset: Vec2,
    spot: Option<(f32, f32)>,
    /// How far it moved from where it is with no dot, on the map's own scale.
    pub drift: Vec2,
}

/// The region list's scrolling: it follows a touchpad or finger, glides on after a flick, gathers speed the faster
/// the wheel is turned, and springs back from past its ends.
#[derive(Default)]
pub(super) struct Glide {
    /// How far down the list is scrolled. Past an end, it counts how far it was pulled.
    at: f32,
    /// In points per second.
    speed: f32,
    /// When a touchpad or finger last moved it. While it does, the list does not move by itself.
    held: Option<f64>,
    /// When it last moved past an end.
    pulled_at: f64,
}

impl Glide {
    /// How far one notch of the wheel goes when turned slowly.
    const NOTCH: f32 = 60.0;
    /// Seconds in which most of the speed is lost, and past an end.
    const COAST: f32 = 0.32;
    const CATCH: f32 = 0.05;
    /// Fingers that have not moved for this long have let go.
    const LIFT: f64 = 0.05;
    /// The most the list moves past an end: it resists more the further it is pulled.
    const MOST: f32 = 110.0;
    /// Seconds without moving before it springs back, and how long that takes.
    const PAUSE: f32 = 0.12;
    const SPRING: f32 = 0.5;

    /// Moves the list, which can scroll by `length`, and returns where its top is.
    fn follow(&mut self, ui: &Ui, list: Rect, length: f32) -> f32 {
        let (now, passed) = ui.input(|i| (i.time, i.stable_dt.min(0.1)));
        let end = |at: f32| at.clamp(0.0, length);
        // Where it shows, also halfway through springing back.
        let sprung = widgets::back_out((((now - self.pulled_at) as f32 - Self::PAUSE) / Self::SPRING).clamp(0.0, 1.0));
        let pulled = self.at - end(self.at);
        let shown = Self::MOST * pulled / (pulled.abs() + 200.0) * (1.0 - sprung);
        let pulled = 200.0 * shown / (Self::MOST - shown.abs());

        let (mut notches, mut moved) = (0.0, 0.0);
        if ui.rect_contains_pointer(list) {
            ui.input(|i| {
                for event in &i.events {
                    let egui::Event::MouseWheel { unit, delta, .. } = event else { continue };
                    if *unit == egui::MouseWheelUnit::Point { moved -= delta.y } else { notches -= delta.y }
                }
                if i.any_touches() && i.pointer.primary_down() { moved -= i.pointer.delta().y; }
            });
        }
        if notches != 0.0 {
            // Turning back stops it first.
            if notches * self.speed < 0.0 { self.speed = 0.0; }
            let gain = (1.0 + self.speed.abs() / 500.0).min(5.0);
            self.speed = (self.speed + notches * gain * Self::NOTCH / Self::COAST).clamp(-9000.0, 9000.0);
            self.held = None;
        }
        if moved != 0.0 {
            self.speed = if self.held.is_some() { egui::lerp(self.speed..=moved / passed.max(0.004), 0.5) } else { 0.0 };
            self.held = Some(now);
        } else if self.held.is_some_and(|at| now - at > Self::LIFT) { self.held = None; }
        if self.held.is_none() {
            let coast = if pulled == 0.0 { Self::COAST } else { Self::CATCH };
            let left = (-passed / coast).exp();
            moved = self.speed * coast * (1.0 - left);
            self.speed *= left;
            if self.speed.abs() < 20.0 { self.speed = 0.0; }
        }

        if moved != 0.0 {
            let before = end(self.at) + pulled;
            // Coming back from past an end stops there.
            self.at = if pulled * (before + moved - end(self.at)) < 0.0 { end(self.at) } else { before + moved };
            if self.at != end(self.at) { self.pulled_at = now; }
        } else if sprung == 1.0 { self.at = end(self.at); }
        let pulled = self.at - end(self.at);
        if moved != 0.0 || self.held.is_some() || pulled != 0.0 { ui.ctx().request_repaint(); }
        end(self.at) + if moved != 0.0 { Self::MOST * pulled / (pulled.abs() + 200.0) } else { shown }
    }

    /// The scroll bar at the right edge. Where everything fits, it only shows while the list is stretched.
    fn bar(&mut self, ui: &Ui, screen: Rect, scrolled: f32, length: f32, palette: &Palette) {
        let stretch = scrolled - scrolled.clamp(0.0, length);
        let shown = widgets::tween(ui.ctx(), Id::unique("region-bar"), if length > 0.0 || stretch != 0.0 { 1.0 } else { 0.0 }, 0.3);
        if shown == 0.0 { return; }
        // Clear of the window buttons' corner. A stretched list pushes it together against that end.
        let track = Rect::from_min_max(pos2(screen.max.x - 10.0, screen.min.y + 44.0), pos2(screen.max.x - 6.0, screen.max.y - 16.0));
        let size = track.height() * screen.height() / (length + screen.height() + 4.0 * stretch.abs());
        let room = track.height() - size;
        let part = if length > 0.0 { (scrolled / length).clamp(0.0, 1.0) } else if stretch > 0.0 { 1.0 } else { 0.0 };
        let bar = Rect::from_min_size(track.min + vec2(0.0, room * part), vec2(track.width(), size));
        let sense = if length > 0.0 { Sense::drag() } else { Sense::hover() };
        let response = ui.interact(bar.expand2(vec2(6.0, 0.0)), Id::unique("region-bar"), sense);
        if response.dragged() {
            *self = Self { at: (self.at + response.drag_delta().y * length / room).clamp(0.0, length), ..Default::default() };
        }
        let lit = widgets::tween(ui.ctx(), response.id.with("lit"), if length > 0.0 && (response.hovered() || response.dragged()) { 1.0 } else { 0.0 }, 0.2);
        ui.painter().rect_filled(bar, 2.0, palette.muted.gamma_multiply((0.35 + 0.45 * lit) * shown));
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

    /// Where the map's dot is: the chosen region, or the place Automatic connected to.
    pub(crate) fn spot(&self, view: &View) -> Option<(f32, f32)> {
        if self.region_automatic() { view.spot } else { self.menus(&self.selected_provider).chosen()?.spot }
    }

    /// The map's camera, which flies to the dot.
    pub(super) fn camera(&self, ui: &Ui, window: Rect, view: &View) -> Camera {
        let spot = self.spot(view);
        let fit = window.height() / map::SIZE.1;
        let look = |(x, y): (f32, f32), zoom: f32| vec2(window.width() * SPOT - x * zoom,
            (window.height() / 2.0 - y * zoom).clamp(window.height() - map::SIZE.1 * zoom, 0.0));
        let (middle, start) = ((map::SIZE.0 / 2.0, 150.0), fit * 1.03);
        let zoom = if spot.is_some() { fit * 1.4 } else { start };
        let target = look(spot.unwrap_or(middle), zoom);
        let fly = |name: &str, target: f32| widgets::tween(ui.ctx(), Id::unique(("map", name)), target, 0.9);
        let offset = vec2(fly("left", target.x), fly("top", target.y));
        Camera { zoom: fly("zoom", zoom), offset, spot, drift: (offset - look(middle, start)) / fit }
    }

    pub(super) fn map_screen(&mut self, ui: &mut Ui, screen: Rect, cut: &Cut, camera: &Camera, view: &View) {
        let palette = self.palette;
        draw_veil(ui, screen, cut, &palette);
        draw_map(ui, screen, cut.window, camera, &palette);
        self.region_list(ui, screen, view);
        if self.back(ui, screen) { self.map_open = false; }
    }

    /// The arrow in the top left corner of a screen beside the pages. True when it, or Escape, goes back.
    pub(super) fn back(&mut self, ui: &Ui, screen: Rect) -> bool {
        let palette = self.palette;
        let back = self.place(Rect::from_min_size(screen.min + vec2(16.0, 16.0), vec2(32.0, 32.0)), "back");
        let response = widgets::press(ui, back, Id::unique("back"), true, &palette);
        ui.painter().rect_filled(back, widgets::INNER, theme::mix(palette.surface, palette.menu, widgets::lit(ui, &response)));
        theme::paint_icon(ui.painter(), Icon::Back, back.center(), 22.0, palette.text);
        response.clicked() || (self.modals.is_empty() && ui.input(|i| i.key_pressed(egui::Key::Escape)))
    }

    /// The regions, spread from top to bottom, or scrolling where there are too many.
    fn region_list(&mut self, ui: &mut Ui, screen: Rect, view: &View) {
        let palette = self.palette;
        let provider = self.selected_provider.clone();
        let menus = self.menus(&provider);
        let current = menus.region_index();
        let names: Vec<_> = std::iter::once(("Automatic".to_owned(), None)).chain(menus.listed.iter().map(|region| (region.name.clone(), region.flag))).collect();
        let height = ((screen.height() - 2.0 * 16.0) / names.len() as f32).clamp(44.0, 72.0);
        let list = Rect::from_min_max(pos2(screen.max.x - 16.0 - LIST, screen.min.y), pos2(screen.max.x - 16.0, screen.max.y));
        let length = (height * names.len() as f32 + 2.0 * 16.0 - list.height()).max(0.0);
        let opened = ui.data_mut(|d| d.remove_temp::<bool>(Id::unique("region-scroll"))).is_some();
        if opened { self.regions = Glide { at: (16.0 + height * (current as f32 + 0.5) - list.height() / 2.0).clamp(0.0, length), ..Default::default() }; }
        let scrolled = self.regions.follow(ui, list, length);
        self.regions.bar(ui, screen, scrolled, length, &palette);
        let top = list.min.y + 16.0 - scrolled;
        let row = |at: f32| Rect::from_min_size(pos2(list.min.x, top + height * at), vec2(LIST, height));
        let glide = widgets::tween(ui.ctx(), Id::unique("region-glide"), current as f32, 0.32);
        let enabled = view.protocol_enabled;
        let picked = ui.scope_builder(egui::UiBuilder::new().max_rect(list), |ui| {
            ui.shrink_clip_rect(list);
            ui.painter().rect_filled(row(glide), widgets::INNER, theme::pick(&palette));
            let picked = widgets::choices(ui, Id::unique("regions"), names.len(), current, enabled, row, &palette);
            for (index, (name, flag)) in names.iter().enumerate() {
                let rect = row(index as f32);
                if !ui.is_rect_visible(rect) { continue; }
                let color = if enabled { palette.text } else { palette.muted };
                // The flags line up at the right, with a globe for Automatic.
                let left = rect.right_center() - vec2(12.0 + FLAG.x, 0.0);
                if index == 0 { theme::paint_icon(ui.painter(), Icon::Globe, left + vec2(FLAG.x / 2.0, 0.0), 20.0, color); }
                if let Some(flag) = flag { self.images.paint_flag(ui.painter(), *flag, left, if enabled { 1.0 } else { 0.5 }); }
                widgets::short_label(ui, left - vec2(10.0, 0.0), Align2::RIGHT_CENTER, name, theme::semibold(15.0), color, LIST - 82.0);
                if index == current { theme::paint_icon(ui.painter(), Icon::Check, rect.left_center() + vec2(22.0, 0.0), 20.0, palette.accent_text); }
                if list.contains_rect(rect) { self.place(rect, "region"); }
            }
            picked
        }).inner;
        if let Some(index) = picked { self.set_region(index); }
    }
}

/// Draws the map where the `camera` has it. It fades in left of the screen, over the lead-in, and out under the list.
fn draw_map(ui: &Ui, screen: Rect, window: Rect, camera: &Camera, palette: &Palette) {
    let at = |(x, y): (f32, f32)| screen.min + camera.offset + vec2(x, y) * camera.zoom;
    let painter = ui.painter().with_clip_rect(window);
    let radius = map::DOT * camera.zoom;
    for dot in map::dots() {
        let center = at(dot);
        if !window.expand(radius).contains(center) { continue; }
        // Solid on the left third, gone behind the list's right edge.
        let x = center.x - screen.min.x;
        let fade = (1.0 - (x / screen.width() - 0.35) / 0.5).min(1.0 + x / LEAD);
        if fade > 0.0 { painter.circle_filled(center, radius, palette.dots.gamma_multiply(fade.min(1.0))); }
    }
    let Some(spot) = camera.spot else { return };
    let size = widgets::tween(ui.ctx(), Id::unique(("spot", spot.0 as i32, spot.1 as i32)), 1.0, 0.3);
    painter.circle_filled(at(spot), 21.0 * size, palette.accent_text.gamma_multiply(0.25));
    painter.circle_filled(at(spot), 7.0 * size, palette.accent_text);
}

/// Dims the burrows behind the map: a veil that thickens over the lead-in, then covers the whole screen.
fn draw_veil(ui: &Ui, screen: Rect, cut: &Cut, palette: &Palette) {
    let (clear, veil) = (Color32::TRANSPARENT, palette.ground.gamma_multiply(0.76));
    let mut mesh = egui::Mesh::default();
    for (left, right, from) in [(screen.min.x - LEAD, screen.min.x, clear), (screen.min.x, screen.max.x, veil)] {
        let vertex = |x: f32, y: f32, color: Color32| egui::epaint::Vertex { pos: pos2(x, y), uv: egui::epaint::WHITE_UV, color };
        let (top, bottom) = (screen.min.y, screen.max.y);
        cut.add(&mut mesh, [vertex(left, top, from), vertex(right, top, veil), vertex(right, bottom, veil)]);
        cut.add(&mut mesh, [vertex(left, top, from), vertex(right, bottom, veil), vertex(left, bottom, from)]);
    }
    ui.painter().add(mesh);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Turns the wheel once every `every` frames, `notches` times, and returns where the list was in each frame.
    fn turn(notches: usize, every: usize, length: f32) -> Vec<f32> {
        let (ctx, mut glide, screen) = (egui::Context::default(), Glide::default(), Rect::from_min_size(egui::Pos2::ZERO, vec2(400.0, 544.0)));
        (0..300).map(|frame| {
            let mut events = vec![egui::Event::PointerMoved(screen.center())];
            if frame > 0 && frame % every == 0 && frame / every <= notches {
                events.push(egui::Event::MouseWheel { unit: egui::MouseWheelUnit::Line, delta: vec2(0.0, -1.0), phase: egui::TouchPhase::Move,
                    source: egui::MouseWheelSource::Unknown, modifiers: Default::default() });
            }
            let input = egui::RawInput { screen_rect: Some(screen), time: Some(frame as f64 / 60.0), events, ..Default::default() };
            let mut top = 0.0;
            ctx.run_ui(input, |ui| top = glide.follow(ui, screen, length)).textures_delta.clear();
            top
        }).collect()
    }

    #[test]
    fn a_flick_glides_far_and_the_ends_spring_back() {
        let far = |notches, every| *turn(notches, every, 5000.0).last().unwrap();
        assert!((50.0..70.0).contains(&far(1, 1)), "one notch went {}", far(1, 1));
        assert!(far(8, 2) > 2.0 * far(8, 20), "a flick went {}, slow turning {}", far(8, 2), far(8, 20));
        let tops = turn(8, 2, 300.0);
        let most = tops.iter().fold(0.0, |most: f32, top| most.max(*top));
        assert!(most > 310.0 && most <= 410.0, "pulled to {most}");
        assert_eq!(*tops.last().unwrap(), 300.0);
    }
}
