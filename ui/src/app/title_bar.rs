//! The app's own title bar: the window has none from the system. Dragging it anywhere but on a control
//! moves it, and the close and minimize buttons float over the page.
use super::*;

/// The top right corner that brings out the buttons, a little larger than the close button.
pub const CORNER: f32 = 44.0;
/// Windows cuts the corners of a see-through window badly, so there the window stays square.
pub const ROUNDED: f32 = if cfg!(windows) { 0.0 } else { widgets::OUTER };

/// Every window of the app: no system title bar, and see-through so that the corners can be round.
pub fn viewport(title: &str, size: [f32; 2]) -> egui::ViewportBuilder {
    egui::ViewportBuilder::default().with_title(title).with_app_id("mustela").with_inner_size(size)
        .with_resizable(false).with_maximize_button(false).with_decorations(false).with_transparent(ROUNDED > 0.0)
}

/// Paints the window's background.
pub fn background(ui: &Ui, color: Color32) { ui.painter().rect_filled(ui.max_rect(), ROUNDED, color); }

/// Lets the window be moved by dragging `area` anywhere but on a control. Call it before drawing the controls.
/// True when a move began, after which the button's release never arrives.
pub fn move_window(ui: &Ui, area: Rect, id: &str) -> bool {
    let empty = ui.interact(area, Id::unique(id), Sense::click());
    let began = empty.hovered() && ui.input(|i| i.pointer.primary_pressed());
    if began { ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag); }
    began
}

/// The bottom right corner, which resizes a window that can be.
pub fn resize_corner(ui: &Ui, window: Rect) {
    let corner = Rect::from_min_max(window.max - vec2(16.0, 16.0), window.max);
    let response = ui.interact(corner, Id::unique("window-resize"), Sense::drag()).on_hover_cursor(egui::CursorIcon::ResizeNwSe);
    if response.drag_started() { ui.ctx().send_viewport_cmd(ViewportCommand::BeginResize(egui::ResizeDirection::SouthEast)); }
}

/// The floating buttons. Draw them after the page. When not `always` shown, they come out while the
/// pointer is in the corner or on them.
pub fn buttons(ui: &Ui, window: Rect, always: bool, minimize: bool, palette: &Palette) {
    let id = Id::unique("window-buttons");
    let count = if minimize { 2.0 } else { 1.0 };
    let area = Rect::from_min_max(pos2(window.max.x - 36.0 * count, window.min.y), pos2(window.max.x, window.min.y + 36.0));
    let was_out = ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
    let corner = Rect::from_min_max(pos2(window.max.x - CORNER, window.min.y), pos2(window.max.x, window.min.y + CORNER));
    let reached = ui.input(|i| i.pointer.hover_pos()).is_some_and(|at| corner.contains(at) || (was_out && area.contains(at)));
    let out = always || reached;
    ui.data_mut(|d| d.insert_temp(id, out));
    let shown = widgets::tween(ui.ctx(), id.with("shown"), if out { 1.0 } else { 0.0 }, 0.28);
    // Flat where they always show, with a shadow where they come out over a page.
    let shade = widgets::tween(ui.ctx(), id.with("shade"), if always { 0.0 } else { 1.0 }, 0.28);
    if minimize && widgets::window_button(ui, window, Icon::Minimize, 1, shown, shade, palette).clicked() {
        ui.ctx().send_viewport_cmd(ViewportCommand::Minimized(true));
    }
    if widgets::window_button(ui, window, Icon::Close, 0, shown, shade, palette).clicked() { ui.ctx().send_viewport_cmd(ViewportCommand::Close); }
}
