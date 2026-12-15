//! The system tray icon: StatusNotifierItem over D-Bus on Linux, the
//! notification area on Windows. Both send their clicks to the app as events.
use std::sync::mpsc::{channel, Receiver};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event { Activate, Open, Toggle, Logs, Quit }

pub struct Tray {
    events: Receiver<Event>,
    imp: imp::Tray,
}

impl Tray {
    /// Returns None where the desktop has no system tray.
    pub fn new(icon: &image::RgbaImage) -> Option<Self> {
        let (sender, events) = channel();
        let imp = imp::Tray::new(icon, sender)?;
        Some(Self { events, imp })
    }
    /// Wakes the app whenever the tray sends an event.
    pub fn set_waker(&self, ctx: eframe::egui::Context) { self.imp.set_waker(ctx); }
    pub fn poll(&self) -> Vec<Event> { self.events.try_iter().collect() }
    pub fn update(&mut self, tooltip: &str, action: &str, enabled: bool) { self.imp.update(tooltip, action, enabled); }
}

type Waker = std::sync::Arc<std::sync::Mutex<Option<eframe::egui::Context>>>;

fn wake(waker: &Waker) {
    if let Some(ctx) = waker.lock().ok().and_then(|c| c.clone()) { ctx.request_repaint(); }
}

#[cfg(not(windows))]
mod imp {
    use super::{wake, Event, Waker};
    use ksni::blocking::TrayMethods;
    use std::sync::mpsc::Sender;

    struct Item {
        sender: Sender<Event>,
        waker: Waker,
        icon: ksni::Icon,
        tooltip: String,
        action: String,
        enabled: bool,
    }

    impl Item {
        fn send(&self, event: Event) { let _ = self.sender.send(event); wake(&self.waker); }
    }

    impl ksni::Tray for Item {
        fn id(&self) -> String { "mustela".into() }
        fn title(&self) -> String { "Mustela VPN".into() }
        fn icon_pixmap(&self) -> Vec<ksni::Icon> { vec![self.icon.clone()] }
        fn tool_tip(&self) -> ksni::ToolTip {
            ksni::ToolTip { title: self.tooltip.clone(), ..Default::default() }
        }
        fn activate(&mut self, _x: i32, _y: i32) { self.send(Event::Activate); }
        fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
            use ksni::menu::StandardItem;
            let item = |label: &str, enabled: bool, event: Event| StandardItem {
                label: label.into(), enabled,
                activate: Box::new(move |tray: &mut Self| tray.send(event)),
                ..Default::default()
            }.into();
            vec![
                item("Open Mustela VPN", true, Event::Open),
                item(&self.action, self.enabled, Event::Toggle),
                ksni::MenuItem::Separator,
                item("Open logs", true, Event::Logs),
                item("Quit", true, Event::Quit),
            ]
        }
    }

    pub struct Tray { handle: ksni::blocking::Handle<Item>, waker: Waker }

    impl Tray {
        pub fn new(icon: &image::RgbaImage, sender: Sender<Event>) -> Option<Self> {
            let small = image::imageops::resize(icon, 64, 64, image::imageops::FilterType::Triangle);
            // StatusNotifierItem wants ARGB32 in network byte order.
            let data = small.pixels().flat_map(|p| [p[3], p[0], p[1], p[2]]).collect();
            let waker = Waker::default();
            let item = Item {
                sender, waker: waker.clone(), icon: ksni::Icon { width: 64, height: 64, data },
                tooltip: "Mustela VPN".into(), action: "Connect".into(), enabled: true,
            };
            let handle = item.spawn().ok()?;
            Some(Self { handle, waker })
        }
        pub fn set_waker(&self, ctx: eframe::egui::Context) {
            if let Ok(mut waker) = self.waker.lock() { *waker = Some(ctx); }
        }
        pub fn update(&mut self, tooltip: &str, action: &str, enabled: bool) {
            self.handle.update(|item| {
                if item.tooltip != tooltip || item.action != action || item.enabled != enabled {
                    item.tooltip = tooltip.into();
                    item.action = action.into();
                    item.enabled = enabled;
                }
            });
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::{wake, Event, Waker};
    use std::sync::mpsc::Sender;
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

    pub struct Tray { icon: TrayIcon, toggle: MenuItem, waker: Waker, tooltip: String }

    impl Tray {
        pub fn new(image: &image::RgbaImage, sender: Sender<Event>) -> Option<Self> {
            let small = image::imageops::resize(image, 32, 32, image::imageops::FilterType::Triangle);
            let icon = tray_icon::Icon::from_rgba(small.into_raw(), 32, 32).ok()?;
            let open = MenuItem::new("Open Mustela VPN", true, None);
            let toggle = MenuItem::new("Connect", true, None);
            let logs = MenuItem::new("Open logs", true, None);
            let quit = MenuItem::new("Quit", true, None);
            let menu = Menu::new();
            menu.append_items(&[&open, &toggle, &PredefinedMenuItem::separator(), &logs, &quit]).ok()?;
            let waker = Waker::default();
            let ids = [(open.id().clone(), Event::Open), (toggle.id().clone(), Event::Toggle),
                (logs.id().clone(), Event::Logs), (quit.id().clone(), Event::Quit)];
            let (menu_sender, menu_waker) = (sender.clone(), waker.clone());
            MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event: MenuEvent| {
                if let Some((_, action)) = ids.iter().find(|(id, _)| *id == event.id) {
                    let _ = menu_sender.send(*action);
                    wake(&menu_waker);
                }
            })));
            let click_waker = waker.clone();
            TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
                if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                    let _ = sender.send(Event::Activate);
                    wake(&click_waker);
                }
            }));
            let icon = TrayIconBuilder::new().with_icon(icon).with_tooltip("Mustela VPN")
                .with_menu(Box::new(menu)).with_menu_on_left_click(false).build().ok()?;
            Some(Self { icon, toggle, waker, tooltip: "Mustela VPN".into() })
        }
        pub fn set_waker(&self, ctx: eframe::egui::Context) {
            if let Ok(mut waker) = self.waker.lock() { *waker = Some(ctx); }
        }
        pub fn update(&mut self, tooltip: &str, action: &str, enabled: bool) {
            if self.tooltip != tooltip {
                let _ = self.icon.set_tooltip(Some(tooltip));
                self.tooltip = tooltip.into();
            }
            if self.toggle.text() != action { self.toggle.set_text(action); }
            if self.toggle.is_enabled() != enabled { self.toggle.set_enabled(enabled); }
        }
    }
}
