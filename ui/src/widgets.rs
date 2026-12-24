//! The app's custom controls, painted to match its design: buttons, rows, switches, menus and the
//! moving parts they share. Radius 16 outside, 4 of padding, then radius 12 inside.
use crate::theme::{self, mix, paint_icon, Icon, Palette};
use eframe::egui::{self, pos2, vec2, Align2, Color32, CursorIcon, FontId, Id, Pos2, Rect, Response, Sense, Stroke, StrokeKind, Ui};
use std::sync::atomic::{AtomicBool, Ordering};

/// The corner radius of cards and buttons, and of what sits inside a card.
pub const OUTER: f32 = 16.0;
pub const INNER: f32 = 12.0;
/// The padding inside a card.
pub const INSET: f32 = 4.0;

/// Animations are off in the headless smoke test, so every frame shows final values.
pub static ANIMATE: AtomicBool = AtomicBool::new(true);

/// How long everything takes to change color when the VPN's state does, in seconds.
pub const STATE: f32 = 0.6;

pub fn cubic_out(t: f32) -> f32 { 1.0 - (1.0 - t).powi(3) }
/// Goes through `values` as `t` goes from 0 to 1, easing in and out between each two.
pub fn keyframes(values: &[f32], t: f32) -> f32 {
    let at = t.clamp(0.0, 1.0) * (values.len() - 1) as f32;
    let index = (at as usize).min(values.len() - 2);
    egui::lerp(values[index]..=values[index + 1], egui::emath::ease_in_ease_out(at - index as f32))
}
/// Like `cubic_out`, but goes a twentieth too far before it settles.
pub fn back_out(t: f32) -> f32 { 1.0 + 2.2 * (t - 1.0).powi(3) + 1.2 * (t - 1.0).powi(2) }

#[derive(Clone, Copy)]
struct Tween { from: f32, to: f32, start: f64, seconds: f32 }

/// Eases toward `target` over `seconds` with OutCubic, restarting from the
/// current value whenever the target changes.
pub fn tween(ctx: &egui::Context, id: Id, target: f32, seconds: f32) -> f32 {
    let now = ctx.input(|i| i.time);
    let state = ctx.data(|d| d.get_temp::<Tween>(id));
    let value_at = |t: Tween| {
        let progress = ((now - t.start) as f32 / t.seconds).clamp(0.0, 1.0);
        t.from + (t.to - t.from) * cubic_out(progress)
    };
    let Some(mut state) = state else {
        ctx.data_mut(|d| d.insert_temp(id, Tween { from: target, to: target, start: now, seconds }));
        return target;
    };
    if !ANIMATE.load(Ordering::Relaxed) {
        state = Tween { from: target, to: target, start: now, seconds };
        ctx.data_mut(|d| d.insert_temp(id, state));
        return target;
    }
    if state.to != target {
        state = Tween { from: value_at(state), to: target, start: now, seconds };
        ctx.data_mut(|d| d.insert_temp(id, state));
    }
    let value = value_at(state);
    if (now - state.start) < state.seconds as f64 { ctx.request_repaint(); }
    value
}

/// Fades to `target` over `seconds`.
pub fn tween_color(ctx: &egui::Context, id: Id, target: Color32, seconds: f32) -> Color32 {
    let [r, g, b, _] = target.to_array();
    let part = |index: usize, value: u8| tween(ctx, id.with(index), value as f32, seconds).round() as u8;
    Color32::from_rgb(part(0, r), part(1, g), part(2, b))
}

/// Restarts an animation from `from` toward `to`.
pub fn restart(ctx: &egui::Context, id: Id, from: f32, to: f32, seconds: f32) {
    let now = ctx.input(|i| i.time);
    let from = if ANIMATE.load(Ordering::Relaxed) { from } else { to };
    ctx.data_mut(|d| d.insert_temp(id, Tween { from, to, start: now, seconds }));
    ctx.request_repaint();
}

/// Ends an animation at `value`, so that the next `tween` starts from there.
pub fn restart_at(ctx: &egui::Context, id: Id, value: f32) {
    ctx.data_mut(|d| d.insert_temp(id, Tween { from: value, to: value, start: 0.0, seconds: 0.0 }));
}

pub fn text_width(ui: &Ui, text: &str, font: FontId) -> f32 {
    ui.fonts_mut(|f| f.layout_no_wrap(text.to_owned(), font, Color32::WHITE).size().x)
}



fn between(from: Rect, to: Rect, t: f32) -> Rect { Rect::from_min_max(from.min.lerp(to.min, t), from.max.lerp(to.max, t)) }

/// Something to click, with the pointer and keyboard feedback every control shares.
pub fn press(ui: &Ui, rect: Rect, id: Id, enabled: bool, palette: &Palette) -> Response {
    let response = ui.interact(rect, id, if enabled { Sense::click() } else { Sense::hover() });
    if !enabled { return response; }
    if response.has_focus() {
        ui.painter().rect_stroke(rect.shrink(1.0), INNER, Stroke::new(2.0, palette.accent), StrokeKind::Inside);
    }
    response.on_hover_cursor(CursorIcon::PointingHand)
}

/// How far a control is lit by the pointer over it, from 0 to 1.
pub fn lit(ui: &Ui, response: &Response) -> f32 {
    tween(ui.ctx(), response.id.with("lit"), if response.enabled() && response.sense.senses_click() && response.hovered() { 1.0 } else { 0.0 }, 0.2)
}

/// A row in a card: lit under the pointer.
pub fn row(ui: &Ui, rect: Rect, id: Id, enabled: bool, palette: &Palette) -> Response {
    let response = press(ui, rect, id, enabled, palette);
    ui.painter().rect_filled(rect, INNER, theme::hover(palette).gamma_multiply(lit(ui, &response)));
    response
}

/// Several places to click, one of them `current`. A faint box glides to the one under the pointer, and fades
/// as it returns to the current one. Call it before drawing what is on them. Returns the one clicked.
pub fn choices(ui: &Ui, id: Id, count: usize, current: usize, enabled: bool, place: impl Fn(f32) -> Rect, palette: &Palette) -> Option<usize> {
    let (mut clicked, mut hovered) = (None, current);
    for index in 0..count {
        let response = press(ui, place(index as f32), id.with(index), enabled, palette);
        if response.clicked() { clicked = Some(index); }
        if enabled && response.hovered() { hovered = index; }
    }
    let at = tween(ui.ctx(), id.with("hover"), hovered as f32, 0.32);
    let shown = tween(ui.ctx(), id.with("shown"), if hovered == current { 0.0 } else { 1.0 }, 0.2);
    ui.painter().rect_filled(place(at), INNER, theme::hover(palette).gamma_multiply(shown));
    clicked
}

/// A filled button with its label in the middle.
#[allow(clippy::too_many_arguments)]
pub fn button(ui: &Ui, rect: Rect, id: Id, text: &str, font: FontId, enabled: bool, primary: bool, palette: &Palette) -> Response {
    let response = press(ui, rect, id, enabled, palette);
    let primary = tween(ui.ctx(), id.with("primary"), if primary { 1.0 } else { 0.0 }, STATE);
    let (fill, ink) = (mix(palette.menu, palette.accent, primary), mix(palette.text, palette.ink, primary));
    let fill = mix(fill, Color32::WHITE, 0.12 * lit(ui, &response));
    let opacity = if enabled { 1.0 } else { 0.55 };
    ui.painter().rect_filled(rect, if rect.height() < 40.0 { INNER } else { OUTER }, fill.gamma_multiply(opacity));
    label(ui, rect.center(), Align2::CENTER_CENTER, text, font, ink, opacity);
    response
}

pub fn shadow(painter: &egui::Painter, rect: Rect, radius: f32, opacity: f32) {
    let shadow = egui::Shadow { offset: [0, 2], blur: 8, spread: 0, color: Color32::from_black_alpha((90.0 * opacity) as u8) };
    painter.add(shadow.as_shape(rect, radius));
}

/// The bottom bar. The accent box sits at `position` (1.5 is halfway between the second and third tab) on
/// its way to `current`, and each title changes color where the box covers it. Returns the clicked tab.
pub fn tab_bar(ui: &Ui, rect: Rect, tabs: &[&str], current: usize, position: f32, dragged: bool, palette: &Palette) -> Option<usize> {
    ui.interact(rect, Id::unique("tab-bar"), Sense::click());
    let painter = ui.painter();
    painter.rect_filled(rect, OUTER, palette.surface);
    let inner = rect.shrink(INSET);
    let size = vec2(inner.width() / tabs.len() as f32, inner.height());
    let tab = |at: f32| Rect::from_min_size(inner.min + vec2(size.x * at, 0.0), size);
    let clicked = choices(ui, Id::unique("tabs"), tabs.len(), current, !dragged, tab, palette);
    let font = theme::semibold(13.0);
    let titles = |painter: &egui::Painter, color: Color32| for (index, title) in tabs.iter().enumerate() {
        painter.text(tab(index as f32).center(), Align2::CENTER_CENTER, title, font.clone(), color);
    };
    titles(painter, palette.muted);
    let selection = tab(position);
    painter.rect_filled(selection, INNER, palette.accent);
    titles(&painter.with_clip_rect(selection.intersect(painter.clip_rect())), palette.ink);
    clicked
}

/// A switch, 42 by 24, with the knob at `position` from 0 (off) to 1 (on).
pub fn paint_switch(painter: &egui::Painter, rect: Rect, position: f32, enabled: bool, palette: &Palette) {
    let opacity = if enabled { 1.0 } else { 0.55 };
    painter.rect_filled(rect, INNER, mix(palette.off, palette.accent, position).gamma_multiply(opacity));
    let knob = mix(Color32::WHITE, palette.ink, position).gamma_multiply(opacity);
    painter.circle_filled(pos2(rect.min.x + 12.0 + 18.0 * position, rect.center().y), 9.0, knob);
}

/// The height of one entry of a menu.
pub const ITEM: f32 = 34.0;

/// The size of the arrow at the end of a row, and of the room for a menu's check over it.
pub const ARROW: f32 = 14.0;

/// A menu that pops out of `row`: the current entry lies exactly over the row's value, and the box opens up and
/// down from there. Closing folds it back onto the entry then current. `shown` goes from 0 to 1, and entries can be
/// picked while it is `open`, except the `unavailable` ones, which are dimmed. Returns the picked entry.
#[allow(clippy::too_many_arguments)]
pub fn menu(ui: &Ui, row: Rect, id: Id, items: &[String], current: usize, unavailable: &[usize], open: bool, shown: f32, opacity: f32, palette: &Palette) -> Option<usize> {
    let window = ui.ctx().content_rect();
    let font = theme::semibold(theme::REGULAR);
    let width = items.iter().map(|item| ui.painter().layout_no_wrap(item.clone(), font.clone(), palette.text).size().x).fold(0.0, f32::max);
    // Where a name ends, from the right of its entry: past the check, like the row's own value.
    let name_end = 12.0 + ARROW + 8.0;
    let size = vec2(12.0 + width + name_end + 2.0 * INSET, ITEM * items.len() as f32 + 2.0 * INSET);
    let place = |top: f32| Rect::from_min_size(pos2(row.max.x + INSET - size.x, top), size);
    let entry = |rect: Rect, index: usize|
        Rect::from_min_size(rect.min + vec2(INSET, INSET + ITEM * index as f32), vec2(size.x - 2.0 * INSET, ITEM));
    // In line with the row, as far as the window allows. A new choice must not move the open box.
    let in_line = row.min.y - INSET - ITEM * current as f32;
    let top = if open { in_line.min(window.max.y - INSET - size.y).max(window.min.y + INSET) }
        else { ui.data(|d| d.get_temp(id)).unwrap_or(in_line) };
    ui.data_mut(|d| d.insert_temp(id, top));
    let rect = place(top + (in_line - top) * (1.0 - shown));
    let (face, radius) = (between(entry(rect, current), rect, shown), INNER + (OUTER - INNER) * shown);
    let mut picked = None;
    egui::Area::new(id).order(egui::Order::Foreground).fixed_pos(place(top).min).default_size(size).constrain(false).fade_in(false).interactable(open)
        .show(ui.ctx(), |ui| {
        ui.allocate_rect(place(top), Sense::hover());
        shadow(ui.painter(), face, radius, (shown * 5.0 - 4.0).max(0.0));
        ui.painter().rect_filled(face, radius, palette.menu.gamma_multiply(opacity));
        ui.set_clip_rect(face);
        for (index, item) in items.iter().enumerate() {
            let entry = entry(rect, index);
            let available = !unavailable.contains(&index);
            if index == current { ui.painter().rect_filled(entry, INNER, theme::pick(palette).gamma_multiply(opacity)); }
            if self::row(ui, entry, id.with(index), open && available, palette).clicked() { picked = Some(index); }
            let color = if available { palette.text } else { palette.off };
            // The name stays: it already lies over the row's own.
            label(ui, entry.right_center() - vec2(name_end, 0.0), Align2::RIGHT_CENTER, item, font.clone(), color, 1.0);
            if index == current { paint_icon(ui.painter(), Icon::Check, entry.right_center() - vec2(12.0 + ARROW / 2.0, 0.0), 18.0, palette.accent_text.gamma_multiply(opacity)); }
        }
    });
    picked
}

/// A floating window button. Tucked away (`shown` is 0) the buttons are one small bar in the window's
/// corner: they shrink into it, those further left sliding under the last. `place` counts from the right.
pub fn window_button(ui: &Ui, window: Rect, icon: Icon, place: usize, shown: f32, shade: f32, palette: &Palette) -> Response {
    let button = Rect::from_min_size(pos2(window.max.x - 36.0 * (place + 1) as f32, window.min.y + 4.0), vec2(32.0, 32.0));
    let bar = Rect::from_min_size(pos2(window.max.x - 30.0, button.min.y), vec2(20.0, 4.0));
    let (face, radius) = (between(bar, button, shown), 2.0 + 10.0 * shown);
    let response = press(ui, button.with_min_y(window.min.y), Id::unique(("window", place)), shown > 0.5, palette);
    let opacity = if place == 0 { 1.0 } else { shown };
    let fill = mix(palette.surface, Color32::WHITE, 0.08 * lit(ui, &response));
    shadow(ui.painter(), face, radius, shown * shade);
    ui.painter().rect_filled(face, radius, fill.gamma_multiply(opacity));
    paint_icon(&ui.painter().with_clip_rect(face), icon, face.center(), 20.0, palette.text.gamma_multiply(shown * shown));
    response
}

/// Text at a point with an opacity, used for fading labels.
pub fn label(ui: &Ui, at: Pos2, align: Align2, text: &str, font: FontId, color: Color32, opacity: f32) -> Rect {
    ui.painter().text(at, align, text, font, color.gamma_multiply(opacity))
}

/// One line of text that ends in "…" where it is wider than `width`.
pub fn short_label(ui: &Ui, at: Pos2, align: Align2, text: &str, font: FontId, color: Color32, width: f32) -> Rect {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(width);
    let galley = ui.fonts_mut(|fonts| fonts.layout_job(job));
    let rect = align.anchor_size(at, galley.size());
    ui.painter().galley(rect.min, galley, color);
    rect
}

/// A hover area with a tooltip over text drawn elsewhere.
pub fn tip(ui: &mut Ui, rect: Rect, id: Id, text: &str) -> Response {
    let response = ui.interact(rect, id, Sense::hover());
    if text.is_empty() { response } else { response.on_hover_text(text) }
}

/// A bar that keeps moving while work of unknown length runs.
pub fn busy_bar(ui: &mut Ui, palette: &Palette) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 6.0), Sense::hover());
    ui.painter().rect_filled(rect, 4.0, theme::hover(palette));
    let t = (ui.input(|i| i.time) * 0.8).fract() as f32;
    let chunk = rect.width() * 0.3;
    let x = rect.min.x - chunk + (rect.width() + chunk) * t;
    let bar = Rect::from_min_max(pos2(x.max(rect.min.x), rect.min.y), pos2((x + chunk).min(rect.max.x), rect.max.y));
    ui.painter().rect_filled(bar, 4.0, palette.accent);
    ui.ctx().request_repaint();
}

/// A prompt's buttons, side by side. Returns true for `accept` and false for `decline` once clicked.
pub fn dialog_buttons(ui: &mut Ui, accept: &str, decline: Option<&str>, palette: &Palette) -> Option<bool> {
    let (area, _) = ui.allocate_exact_size(vec2(ui.available_width(), 36.0), Sense::hover());
    let choices: Vec<(&str, bool)> = decline.map(|text| (text, false)).into_iter().chain([(accept, true)]).collect();
    let width = (area.width() - 8.0 * (choices.len() - 1) as f32) / choices.len() as f32;
    choices.iter().enumerate().filter_map(|(index, (text, accepted))| {
        let rect = Rect::from_min_size(area.min + vec2((width + 8.0) * index as f32, 0.0), vec2(width, area.height()));
        button(ui, rect, ui.scope_id().with(("dialog", index)), text, theme::semibold(theme::REGULAR), true, *accepted, palette).clicked().then_some(*accepted)
    }).reduce(|_, clicked| clicked)
}
