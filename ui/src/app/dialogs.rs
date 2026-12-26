//! Prompts over the page, and the log viewer's window.
use super::*;

impl App {
    pub(super) fn draw_modal(&mut self, ctx: &egui::Context) {
        let palette = self.palette;
        let Some(modal) = self.modals.front() else { return };
        let (id, progress, secret) = (modal.id, modal.progress, modal.secret);
        let (title, body, action, decline) = (modal.title.clone(), modal.body.clone(), modal.action.clone(), modal.decline.clone());
        let art = modal.art.clone();
        let mut input = modal.input.clone();
        let mut answer = None;
        let frame = egui::Frame::NONE.fill(palette.surface).corner_radius(widgets::OUTER).inner_margin(16.0);
        let response = egui::Modal::new(Id::unique(("modal", id))).frame(frame).backdrop_color(Color32::TRANSPARENT).show(ctx, |ui| {
            ui.set_width(WIDTH - 2.0 * 16.0 - 2.0 * 16.0);
            ui.spacing_mut().item_spacing.y = 12.0;
            ui.label(egui::RichText::new(&title).font(theme::semibold(17.0)).color(palette.text));
            ui.add(egui::Label::new(egui::RichText::new(&body).font(theme::regular(theme::REGULAR)).color(palette.text)).wrap());
            if let Some(art) = &art {
                egui::ScrollArea::both().max_height(180.0).auto_shrink([false, true]).show(ui, |ui| {
                    ui.add(egui::Label::new(egui::RichText::new(art).monospace().size(14.0).color(palette.text)).extend());
                });
            }
            if let Some(value) = input.as_mut() {
                let field = ui.add(egui::TextEdit::singleline(value).password(secret).background_color(palette.ground).desired_width(f32::INFINITY).margin(vec2(12.0, 8.0)).font(egui::TextStyle::Monospace));
                if field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) { answer = Some(true); }
                else if !field.has_focus() && value.is_empty() { field.request_focus(); }
            }
            if progress {
                widgets::busy_bar(ui, &palette);
                return;
            }
            let decline = action.is_some().then_some(decline.as_str());
            answer = widgets::dialog_buttons(ui, action.as_deref().unwrap_or("Done"), decline, &palette).or(answer);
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
        let (mut close, mut save) = (false, self.settings.on(diagnostics::SAVE));
        let was_saving = save;
        ctx.show_viewport_immediate(egui::ViewportId::from_hash_of("mustela-logs"),
            title_bar::viewport("Mustela VPN logs", [720.0, 440.0]).with_resizable(true).with_min_inner_size([360.0, 240.0]),
            |ui, _| {
                let window = ui.max_rect();
                title_bar::background(ui, palette.ground);
                title_bar::move_window(ui, window, "window-drag");
                let card = window.shrink(16.0).with_min_y(window.min.y + 48.0);
                widgets::label(ui, pos2(card.min.x, window.min.y + 26.0), Align2::LEFT_CENTER, "Diagnostic log", theme::semibold(15.0), palette.text, 1.0);
                // Left of the close button.
                let row = Rect::from_min_max(pos2(card.max.x - 200.0, window.min.y + 8.0), pos2(card.max.x - 32.0, window.min.y + 44.0));
                let hint = diagnostics::path().map(|path| format!("Also write the log to {}.", path.display())).unwrap_or_default();
                if widgets::row(ui, row, Id::unique("save-log"), true, &palette).on_hover_text(hint).clicked() { save = !save; }
                widgets::label(ui, row.left_center() + vec2(12.0, 0.0), Align2::LEFT_CENTER, "Save to file", theme::regular(theme::REGULAR), palette.text, 1.0);
                let track = Rect::from_center_size(row.right_center() - vec2(12.0 + 21.0, 0.0), vec2(42.0, 24.0));
                widgets::paint_switch(ui.painter(), track, widgets::tween(ui.ctx(), Id::unique("save-log-slide"), if save { 1.0 } else { 0.0 }, 0.2), true, &palette);
                ui.painter().rect_filled(card, widgets::OUTER, palette.surface);
                ui.scope_builder(egui::UiBuilder::new().max_rect(card.shrink(12.0)), |ui| {
                    egui::ScrollArea::both().stick_to_bottom(true).auto_shrink(false).show(ui, |ui| {
                        ui.add(egui::Label::new(egui::RichText::new(contents.as_str()).monospace().color(palette.text)).extend());
                    });
                });
                title_bar::resize_corner(ui, window);
                title_bar::buttons(ui, window, true, false, &palette);
                if ui.input(|i| i.viewport().close_requested()) { close = true; }
            });
        if save != was_saving {
            match diagnostics::save_to_file(save) {
                Ok(()) => self.settings.set_flag(diagnostics::SAVE, save),
                Err(error) => self.error(&format!("Could not save the log: {error}")),
            }
        }
        if close { self.logs = None; }
    }
}
