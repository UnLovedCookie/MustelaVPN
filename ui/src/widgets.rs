//! The app's custom controls, painted to match its design: pill tabs, the
//! power button, switches, provider cards, rounded dropdowns and buttons.
use crate::theme::{self, lighter, paint_glyph, Glyph, Palette, ACCENT, ACCENT_INK};
use eframe::egui::{self, pos2, vec2, Align2, Color32, CornerRadius, CursorIcon, FontId, Id, Rect, Response, Sense, Stroke, StrokeKind, Ui};
use std::sync::atomic::{AtomicBool, Ordering};

/// Animations are off in the headless smoke test, so every frame shows final values.
pub static ANIMATE: AtomicBool = AtomicBool::new(true);

pub fn cubic_out(t: f32) -> f32 { 1.0 - (1.0 - t).powi(3) }

#[derive(Clone, Copy)]
struct Tween { from: f32, to: f32, start: f64 }

/// Eases toward `target` over `seconds` with OutCubic, restarting from the
/// current value whenever the target changes.
pub fn tween(ctx: &egui::Context, id: Id, target: f32, seconds: f32) -> f32 {
    let now = ctx.input(|i| i.time);
    let state = ctx.data(|d| d.get_temp::<Tween>(id));
    let value_at = |t: Tween| {
        let progress = ((now - t.start) as f32 / seconds).clamp(0.0, 1.0);
        t.from + (t.to - t.from) * cubic_out(progress)
    };
    let Some(mut state) = state else {
        ctx.data_mut(|d| d.insert_temp(id, Tween { from: target, to: target, start: now }));
        return target;
    };
    if !ANIMATE.load(Ordering::Relaxed) {
        state = Tween { from: target, to: target, start: now };
        ctx.data_mut(|d| d.insert_temp(id, state));
        return target;
    }
    if state.to != target {
        state = Tween { from: value_at(state), to: target, start: now };
        ctx.data_mut(|d| d.insert_temp(id, state));
    }
    let value = value_at(state);
    if (now - state.start) < seconds as f64 { ctx.request_repaint(); }
    value
}

/// Restarts an animation from `from` toward `to`.
pub fn restart(ctx: &egui::Context, id: Id, from: f32, to: f32) {
    let now = ctx.input(|i| i.time);
    let from = if ANIMATE.load(Ordering::Relaxed) { from } else { to };
    ctx.data_mut(|d| d.insert_temp(id, Tween { from, to, start: now }));
    ctx.request_repaint();
}

pub fn text_width(ui: &Ui, text: &str, font: FontId) -> f32 {
    ui.fonts_mut(|f| f.layout_no_wrap(text.to_owned(), font, Color32::WHITE).size().x)
}

pub fn text_height(ui: &Ui, font: &FontId) -> f32 { ui.fonts_mut(|f| f.row_height(font)) }

fn sense(enabled: bool) -> Sense { if enabled { Sense::click() } else { Sense::hover() } }

fn with_alpha(color: Color32, opacity: f32) -> Color32 { color.gamma_multiply(opacity) }

/// The navigation pill: an accent capsule slides to the selected tab.
pub fn pill_tabs(ui: &mut Ui, rect: Rect, tabs: &[&str], selected: &mut usize, palette: &Palette) -> bool {
    let font = theme::regular(theme::REGULAR);
    let mut x = rect.min.x;
    let mut rects = Vec::new();
    for tab in tabs {
        let width = text_width(ui, tab, font.clone()) + 22.0;
        rects.push(Rect::from_min_size(pos2(x, rect.min.y), vec2(width, 30.0)));
        x += width;
    }
    let mut changed = false;
    for (index, tab_rect) in rects.iter().enumerate() {
        let response = ui.interact(*tab_rect, Id::unique(("tab", index)), Sense::click()).on_hover_cursor(CursorIcon::PointingHand);
        if response.clicked() && *selected != index { *selected = index; changed = true; }
    }
    let ctx = ui.ctx().clone();
    let target = rects[*selected];
    let left = tween(&ctx, Id::unique("tab-left"), target.min.x - rect.min.x, 0.145) + rect.min.x;
    let width = tween(&ctx, Id::unique("tab-width"), target.width(), 0.145);
    let selection = Rect::from_min_size(pos2(left, rect.min.y), vec2(width, 30.0));
    let painter = ui.painter();
    painter.rect_filled(selection.shrink2(vec2(1.0, 0.0)), 15.0, ACCENT);
    for (index, tab_rect) in rects.iter().enumerate() {
        let color = if selection.contains(tab_rect.center()) { ACCENT_INK } else { palette.muted };
        painter.text(tab_rect.center(), Align2::CENTER_CENTER, tabs[index], font.clone(), color);
    }
    changed
}

pub fn pill_width(ui: &Ui, tabs: &[&str]) -> f32 {
    tabs.iter().map(|t| text_width(ui, t, theme::regular(theme::REGULAR)) + 22.0).sum()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase { Idle, Online, Connecting, Missing }

/// The round power button. It grows slightly under the pointer.
pub fn power_button(ui: &mut Ui, rect: Rect, phase: Phase, enabled: bool, palette: &Palette) -> Response {
    let response = ui.interact(rect, Id::unique("power"), sense(enabled));
    let response = if enabled { response.on_hover_cursor(CursorIcon::PointingHand) } else { response };
    let hover = enabled && response.hovered();
    let scale = tween(ui.ctx(), Id::unique("power-zoom"), if hover { 1.0 } else { 0.93 }, 0.150);
    let (fill, border) = match phase {
        Phase::Online => (ACCENT, ACCENT),
        Phase::Connecting if hover => (theme::CONNECTING_HOVER, theme::CONNECTING_HOVER),
        Phase::Connecting => (theme::CONNECTING, theme::CONNECTING),
        Phase::Missing if !enabled => (palette.button, palette.card_border),
        Phase::Missing if hover => (theme::MISSING_HOVER, theme::MISSING_BORDER),
        Phase::Missing => (theme::MISSING, theme::MISSING_BORDER),
        Phase::Idle if hover => (palette.alternate, ACCENT),
        Phase::Idle => (palette.button, palette.card_border),
    };
    let ink = match phase {
        Phase::Online => ACCENT_INK,
        Phase::Connecting => theme::CONNECTING_INK,
        Phase::Missing if enabled => theme::MISSING_INK,
        _ => palette.button_text,
    };
    let ink = if enabled { ink } else { with_alpha(ink, 100.0 / 255.0) };
    let center = rect.center();
    let radius = rect.width() / 2.0 * scale;
    let painter = ui.painter();
    painter.circle(center, radius - 0.5, fill, Stroke::new(1.0, border));
    let icon = 46.0 * scale;
    paint_glyph(painter, Glyph::Power, Rect::from_center_size(center, vec2(icon, icon)), ink);
    response
}

/// A 48×28 switch. Returns the response; the caller flips the value on click.
pub fn switch(ui: &mut Ui, rect: Rect, id: Id, on: bool, enabled: bool, palette: &Palette) -> Response {
    let response = ui.interact(rect, id, sense(enabled));
    let response = if enabled { response.on_hover_cursor(CursorIcon::PointingHand) } else { response };
    paint_switch(ui.painter(), rect, tween(ui.ctx(), id.with("slide"), if on { 1.0 } else { 0.0 }, 0.125),
        on, enabled && response.hovered(), enabled, palette);
    response
}

pub fn paint_switch(painter: &egui::Painter, rect: Rect, position: f32, on: bool, hover: bool, enabled: bool, palette: &Palette) {
    let opacity = if enabled { 1.0 } else { 0.65 };
    let track = if on { if hover { lighter(ACCENT, 115) } else { ACCENT } } else if hover { palette.alternate } else { palette.window };
    let outline = if on || hover { ACCENT } else { palette.text };
    let track_rect = Rect::from_min_size(rect.min + vec2(1.0, 1.0), vec2(46.0, 26.0));
    painter.rect(track_rect, 13.0, with_alpha(track, opacity), Stroke::new(1.0, with_alpha(outline, opacity)), StrokeKind::Middle);
    let knob = if on { theme::KNOB_ON } else { palette.text };
    let radius = if hover { 9.75 } else { 9.0 };
    painter.circle_filled(rect.min + vec2(14.0 + 20.0 * position, 14.0), radius, with_alpha(knob, opacity));
}

pub struct Card<'a> {
    pub id: &'a str,
    pub title: &'a str,
    pub tags: &'a [&'a str],
    pub policy: Option<&'a str>,
    pub image: Option<&'a egui::TextureHandle>,
    pub selected: bool,
    pub enabled: bool,
    pub dimmed: bool,
}

pub struct CardResponse { pub choice: Response, pub policy: Option<Response> }

/// A provider row: logo, name, muted tags and a privacy policy link.
pub fn card(ui: &mut Ui, rect: Rect, card: Card, palette: &Palette) -> CardResponse {
    let font_link = theme::regular(12.0);
    let link_width = text_width(ui, "Privacy Policy", font_link.clone());
    let link_rect = card.policy.map(|_| Rect::from_min_size(
        pos2(rect.max.x - 10.0 - link_width, rect.center().y - 9.0), vec2(link_width, 18.0)));
    let choice_rect = Rect::from_min_max(rect.min + vec2(2.0, 2.0),
        pos2(link_rect.map_or(rect.max.x - 10.0, |l| l.min.x - 5.0), rect.max.y - 2.0));
    let choice = ui.interact(choice_rect, Id::unique(("card", card.id)), sense(card.enabled));
    let choice = if card.enabled { choice.on_hover_cursor(CursorIcon::PointingHand) } else { choice };
    let policy = link_rect.map(|r| ui.interact(r, Id::unique(("policy", card.id)), Sense::click())
        .on_hover_cursor(CursorIcon::PointingHand)
        .on_hover_text("Open the provider’s privacy policy in your browser."));
    let hover = card.enabled && (choice.hovered() || policy.as_ref().is_some_and(Response::hovered));
    let outline = if card.selected { ACCENT } else { palette.card_border };
    let outline = if hover { lighter(outline, 135) } else { outline };
    let painter = ui.painter();
    painter.rect(rect.shrink(0.5), 12.0, if card.selected { palette.alternate } else { palette.base },
        Stroke::new(1.0, outline), StrokeKind::Middle);
    let image_rect = Rect::from_center_size(pos2(choice_rect.min.x + 9.0 + 16.0, rect.center().y), vec2(28.0, 28.0));
    if let Some(image) = card.image {
        painter.image(image.id(), image_rect, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), Color32::WHITE);
    } else {
        paint_glyph(painter, Glyph::Shield, image_rect, palette.text);
    }
    let title_font = theme::semibold(15.0);
    let title_color = if card.dimmed { palette.muted } else { palette.text };
    let x = choice_rect.min.x + 9.0 + 32.0 + 7.0;
    let title = painter.text(pos2(x, rect.center().y), Align2::LEFT_CENTER, card.title, title_font, title_color);
    if !card.tags.is_empty() {
        let tags = card.tags.join(" · ");
        painter.text(pos2(title.max.x + 8.0, rect.center().y + 1.0), Align2::LEFT_CENTER, tags, theme::regular(11.0), palette.muted);
    }
    if let Some(link) = link_rect {
        let galley = painter.layout_no_wrap("Privacy Policy".into(), font_link, palette.link);
        let at = link.left_center() - vec2(0.0, galley.size().y / 2.0);
        let width = galley.size().x;
        let underline = at.y + galley.size().y - 2.0;
        painter.galley(at, galley, palette.link);
        painter.line_segment([pos2(at.x, underline), pos2(at.x + width, underline)], Stroke::new(1.0, palette.link));
    }
    CardResponse { choice, policy }
}

/// A push button with the app's rounded style. `width` of None fits the text.
pub fn button(ui: &mut Ui, at: egui::Pos2, id: Id, text: &str, enabled: bool, palette: &Palette) -> Response {
    let font = theme::regular(theme::REGULAR);
    let size = vec2(text_width(ui, text, font.clone()) + 26.0, 30.0);
    let rect = Rect::from_min_size(at, size);
    let response = ui.interact(rect, id, sense(enabled));
    let hover = enabled && response.hovered();
    let pressed = enabled && response.is_pointer_button_down_on();
    let painter = ui.painter();
    painter.rect(rect.shrink(0.5), 14.0, if pressed { palette.alternate } else { palette.button },
        Stroke::new(1.0, if hover { ACCENT } else { palette.card_border }), StrokeKind::Middle);
    painter.text(rect.center(), Align2::CENTER_CENTER, text, font, if enabled { palette.button_text } else { palette.mid });
    response
}

pub fn button_width(ui: &Ui, text: &str) -> f32 { text_width(ui, text, theme::regular(theme::REGULAR)) + 26.0 }

/// A 180×32 dropdown that opens a rounded menu below it. Returns the chosen index.
/// A drop-down. Items listed in `unavailable` are shown dimmed and cannot be picked.
#[allow(clippy::too_many_arguments)]
pub fn combo(ui: &mut Ui, rect: Rect, id: Id, items: &[String], current: usize, enabled: bool, palette: &Palette, tooltip: &str,
    unavailable: &[usize]) -> (Response, Option<usize>) {
    let response = ui.interact(rect, id, sense(enabled));
    let response = if tooltip.is_empty() { response } else { response.on_hover_text(tooltip) };
    let popup_id = id.with("popup");
    let open = ui.data(|d| d.get_temp::<bool>(popup_id).unwrap_or(false));
    if enabled && response.clicked() && !items.is_empty() { ui.data_mut(|d| d.insert_temp(popup_id, !open)); }
    let hover = enabled && response.hovered();
    let font = theme::regular(theme::REGULAR);
    let text_color = if enabled { palette.button_text } else { palette.mid };
    {
        let painter = ui.painter();
        painter.rect(rect.shrink(0.5), 14.0, if open { palette.alternate } else { palette.button },
            Stroke::new(1.0, if hover { ACCENT } else { palette.card_border }), StrokeKind::Middle);
        let label = items.get(current).map(String::as_str).unwrap_or("");
        painter.with_clip_rect(rect.shrink2(vec2(12.0, 0.0)))
            .text(pos2(rect.min.x + 12.0, rect.center().y), Align2::LEFT_CENTER, label, font.clone(), text_color);
        let center = pos2(rect.max.x - 13.0, rect.center().y);
        let chevron = vec![center + vec2(-3.0, -1.0), center + vec2(0.0, 2.0), center + vec2(3.0, -1.0)];
        painter.add(egui::Shape::line(chevron, Stroke::new(1.5, text_color)));
    }
    let mut chosen = None;
    if open {
        let row = text_height(ui, &font) + 14.0;
        let frame = egui::Frame::NONE.fill(palette.base).stroke(Stroke::new(1.0, palette.card_border))
            .corner_radius(12.0).inner_margin(4.0);
        // Below the box, or above it when the list would run past the window.
        let height = row * items.len() as f32 + 8.0;
        let below = rect.left_bottom() + vec2(0.0, 4.0);
        let at = if below.y + height > ui.ctx().content_rect().max.y && rect.min.y - 4.0 - height >= 0.0 {
            rect.left_top() - vec2(0.0, 4.0 + height)
        } else { below };
        egui::Area::new(popup_id).order(egui::Order::Foreground).fixed_pos(at)
            .show(ui.ctx(), |ui| {
                frame.show(ui, |ui| {
                    let width = rect.width() - 8.0;
                    for (index, item) in items.iter().enumerate() {
                        let available = !unavailable.contains(&index);
                        let (row_rect, row) = ui.allocate_exact_size(vec2(width, row), if available { Sense::click() } else { Sense::hover() });
                        let hovered = available && row.hovered();
                        let fill = if hovered { ACCENT } else if index == current { palette.alternate } else { Color32::TRANSPARENT };
                        ui.painter().rect_filled(row_rect, CornerRadius::same(8), fill);
                        let color = if !available { palette.mid } else if hovered { ACCENT_INK } else { palette.text };
                        ui.painter().text(pos2(row_rect.min.x + 12.0, row_rect.center().y), Align2::LEFT_CENTER, item, font.clone(), color);
                        if available && row.clicked() { chosen = Some(index); }
                    }
                });
            });
        let clicked_elsewhere = ui.ctx().input(|i| i.pointer.any_click()) && chosen.is_none() && !response.clicked();
        if chosen.is_some() || clicked_elsewhere || !enabled { ui.data_mut(|d| d.insert_temp(popup_id, false)); }
    }
    (response, chosen)
}

/// Text at a point with an opacity, used for fading labels.
pub fn label(ui: &Ui, at: egui::Pos2, align: Align2, text: &str, font: FontId, color: Color32, opacity: f32) -> Rect {
    ui.painter().text(at, align, text, font, with_alpha(color, opacity))
}

/// A hover area with a tooltip over text drawn elsewhere.
pub fn tip(ui: &mut Ui, rect: Rect, id: Id, text: &str) -> Response {
    let response = ui.interact(rect, id, Sense::hover());
    if text.is_empty() { response } else { response.on_hover_text(text) }
}

/// A bar that keeps moving while work of unknown length runs.
pub fn busy_bar(ui: &mut Ui, palette: &Palette) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 6.0), Sense::hover());
    ui.painter().rect_filled(rect, 4.0, palette.alternate);
    let t = (ui.input(|i| i.time) * 0.8).fract() as f32;
    let chunk = rect.width() * 0.3;
    let x = rect.min.x - chunk + (rect.width() + chunk) * t;
    let bar = Rect::from_min_max(pos2(x.max(rect.min.x), rect.min.y), pos2((x + chunk).min(rect.max.x), rect.max.y));
    ui.painter().rect_filled(bar, 4.0, ACCENT);
    ui.ctx().request_repaint();
}

/// A prompt's buttons, right-aligned. Returns true for `accept` and false for `decline` once clicked.
pub fn dialog_buttons(ui: &mut Ui, accept: &str, decline: Option<&str>, palette: &Palette) -> Option<bool> {
    let row = vec2(ui.available_width(), 30.0);
    ui.allocate_ui_with_layout(row, egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        let accepted = dialog_button(ui, accept, true, palette).clicked();
        let declined = decline.is_some_and(|text| dialog_button(ui, text, false, palette).clicked());
        if accepted { Some(true) } else { declined.then_some(false) }
    }).inner
}

fn dialog_button(ui: &mut Ui, text: &str, primary: bool, palette: &Palette) -> Response {
    let font = theme::regular(theme::REGULAR);
    let size = vec2(text_width(ui, text, font.clone()) + 28.0, 30.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let (fill, ink, border) = if primary { (ACCENT, ACCENT_INK, ACCENT) }
        else { (palette.alternate, palette.text, if response.hovered() { ACCENT } else { palette.mid }) };
    ui.painter().rect(rect.shrink(0.5), 10.0, fill, Stroke::new(1.0, border), StrokeKind::Middle);
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, text, font, ink);
    response.on_hover_cursor(CursorIcon::PointingHand)
}
