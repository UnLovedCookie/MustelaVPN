//! Moving between the four pages: the bottom tabs and two-finger swipes.
use super::*;

/// How long the pages take to settle, in seconds.
pub(super) const SETTLE: f32 = 0.32;
/// A two-finger swipe is a burst of scroll events. It changes one page, then waits for a pause this long.
const BURST: f64 = 0.14;

#[derive(Default)]
pub(super) struct Swipe {
    scrolled: f32,
    scrolled_at: f64,
    turned: bool,
}

impl App {
    /// Follows swipes and returns the page position: 1.5 is halfway from the second page to the third.
    pub(super) fn page_position(&mut self, ui: &Ui) -> f32 {
        if self.modals.is_empty() && self.menu.is_none() && !self.map_open {
            self.scroll_pages(ui);
        } else { self.swipe = Swipe::default(); }
        widgets::tween(ui.ctx(), Id::unique("page-position"), self.tab as f32, SETTLE)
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
