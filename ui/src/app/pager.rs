//! Moving between the four pages: clicking the bottom tabs or dragging through them, and two-finger swipes.
use super::*;

/// How long the pages take to settle, in seconds.
pub(super) const SETTLE: f32 = 0.32;
/// A two-finger swipe is a burst of scroll events. It changes one page, then waits for a pause this long.
const BURST: f64 = 0.14;
/// How long the pages trail a drag along the tabs, in seconds.
const TRAIL: f32 = 0.12;

#[derive(Default)]
pub(super) struct Swipe {
    scrolled: f32,
    scrolled_at: f64,
    turned: bool,
}

/// A press on the tab bar, `from` where it began. It becomes a drag, with a page position to go `to`, once it has moved a little.
pub(super) struct TabDrag { from: f32, to: Option<f32> }

impl App {
    /// Follows swipes and drags along the tab bar, and returns the page position: 1.5 is halfway from the second page to the third.
    pub(super) fn page_position(&mut self, ui: &Ui, bar: Rect) -> f32 {
        if self.modals.is_empty() && !self.map_open && !self.tailscale_open {
            self.drag_tabs(ui, bar);
            if self.menu.is_none() { self.scroll_pages(ui); }
        } else { self.swipe = Swipe::default(); self.tab_drag = None; }
        let dragged = self.dragged_to();
        widgets::tween(ui.ctx(), Id::unique("page-position"), dragged.unwrap_or(self.tab as f32), if dragged.is_some() { TRAIL } else { SETTLE })
    }

    /// Where a drag along the tab bar is taking the pages.
    pub(super) fn dragged_to(&self) -> Option<f32> { self.tab_drag.as_ref().and_then(|drag| drag.to) }

    /// Centers the tabs' box on the pointer while it is dragged. Letting go settles on the nearest tab.
    fn drag_tabs(&mut self, ui: &Ui, bar: Rect) {
        let (pressed, down, at) = ui.input(|i| (i.pointer.primary_pressed(), i.pointer.primary_down(), i.pointer.latest_pos()));
        if pressed && ui.rect_contains_pointer(bar) { self.tab_drag = at.map(|at| TabDrag { from: at.x, to: None }); }
        let Some(drag) = &mut self.tab_drag else { return };
        if let Some(at) = at.filter(|at| drag.to.is_some() || (at.x - drag.from).abs() > 5.0) {
            let count = TABS.len() as f32;
            drag.to = Some(((at.x - bar.min.x) / bar.width() * count - 0.5).clamp(0.0, count - 1.0));
        }
        if !down {
            let to = drag.to;
            self.tab_drag = None;
            if let Some(to) = to { self.set_tab(to.round() as usize); }
        }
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
        (self.map_open, self.tailscale_open) = (false, false);
        if index == self.tab { return; }
        self.tab = index;
        if index == 1 { self.refresh_regions(); }
    }
}
