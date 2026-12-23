//! Moving between the four pages: the bottom tabs, dragging, swiping and two-finger scrolling.
use super::*;

/// How long the pages take to settle, in seconds.
pub(super) const SETTLE: f32 = 0.32;
/// A two-finger swipe is a burst of scroll events. It changes one page, then waits for a pause this long.
const BURST: f64 = 0.14;

#[derive(Default)]
pub(super) struct Swipe {
    /// Where and when a press that may become a drag began.
    from: Option<(egui::Pos2, f64)>,
    dragging: bool,
    scrolled: f32,
    scrolled_at: f64,
    turned: bool,
}

impl App {
    /// Follows the pointer over `pages` and returns the page position: 1.5 is halfway from the second page to the third.
    pub(super) fn page_position(&mut self, ui: &Ui, pages: Rect) -> f32 {
        let id = Id::unique("page-position");
        if self.modals.is_empty() && self.menu.is_none() && !self.map_open {
            if let Some(position) = self.drag_pages(ui, pages, id) { return position; }
            self.scroll_pages(ui);
        } else { self.swipe = Swipe::default(); }
        widgets::tween(ui.ctx(), id, self.tab as f32, SETTLE)
    }

    /// The position while a drag holds the pages. Letting go past a fifth of the width, or quickly, turns the page.
    fn drag_pages(&mut self, ui: &Ui, pages: Rect, id: Id) -> Option<f32> {
        let (pressed, down, at, now) = ui.input(|i| (i.pointer.primary_pressed(), i.pointer.primary_down(), i.pointer.latest_pos(), i.time));
        let at = at?;
        if pressed && pages.contains(at) && at.y > title_bar::EDGE { self.swipe.from = Some((at, now)); self.swipe.dragging = false; }
        let (from, since) = self.swipe.from?;
        let moved = at - from;
        if !self.swipe.dragging {
            if !down || (moved.y.abs() > 8.0 && moved.y.abs() > moved.x.abs()) { self.swipe.from = None; return None; }
            if moved.x.abs() < 8.0 { return None; }
            self.swipe.dragging = true;
        }
        let past_the_end = (self.tab == 0 && moved.x > 0.0) || (self.tab == TABS.len() - 1 && moved.x < 0.0);
        let position = self.tab as f32 - moved.x / pages.width() * if past_the_end { 0.25 } else { 1.0 };
        if down { return Some(position); }
        self.swipe.from = None;
        self.swipe.dragging = false;
        let quick = moved.x.abs() / ((now - since) as f32 * 1000.0).max(1.0) > 0.5;
        if moved.x.abs() > pages.width() / 5.0 || quick { self.turn_page(-moved.x); }
        widgets::restart(ui.ctx(), id, position, self.tab as f32);
        None
    }

    fn scroll_pages(&mut self, ui: &Ui) {
        let (scroll, now) = ui.input(|i| (i.events.iter().map(|event| match event {
            egui::Event::MouseWheel { unit, delta, .. } if delta.x.abs() > delta.y.abs() =>
                delta.x * if *unit == egui::MouseWheelUnit::Point { 1.0 } else { 40.0 },
            _ => 0.0,
        }).sum::<f32>(), i.time));
        if scroll == 0.0 { return; }
        if now - self.swipe.scrolled_at > BURST { self.swipe.scrolled = 0.0; self.swipe.turned = false; }
        self.swipe.scrolled_at = now;
        self.swipe.scrolled += scroll;
        if !self.swipe.turned && self.swipe.scrolled.abs() > 50.0 { self.swipe.turned = true; self.turn_page(-self.swipe.scrolled); }
    }

    fn turn_page(&mut self, direction: f32) {
        let next = if direction > 0.0 { self.tab + 1 } else { self.tab.saturating_sub(1) };
        self.set_tab(next.min(TABS.len() - 1));
    }

    pub(super) fn set_tab(&mut self, index: usize) {
        self.menu = None;
        self.map_open = false;
        if index == self.tab { return; }
        self.tab = index;
        if index == 1 { self.refresh_regions(); }
    }
}
