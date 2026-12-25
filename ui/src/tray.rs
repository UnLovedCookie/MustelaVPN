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
    pub fn set_waker(&self, waker: crate::wake::Waker) { self.imp.set_waker(waker); }
    pub fn poll(&self) -> Vec<Event> { self.events.try_iter().collect() }
    pub fn update(&mut self, tooltip: &str, action: &str, enabled: bool) { self.imp.update(tooltip, action, enabled); }
}

#[cfg(not(windows))]
pub use handover::Placeholder;

/// Keeps the icon in place while the app replaces itself (`exec`) with a fresh copy.
///
/// The desktop removes an icon once nobody owns its D-Bus name. ksni names the icon after the process
/// id, which `exec` keeps, so a second connection queues for that name and is passed to the new copy as
/// its stdin. It owns the name from the moment the old copy's connection closes until the new copy's
/// icon takes the name over.
#[cfg(not(windows))]
mod handover {
    use std::os::{fd::OwnedFd, linux::net::SocketAddrExt, unix::net::{SocketAddr, UnixStream}};
    use zbus::address::{transport::{Transport, UnixSocket}, Address};
    use zbus::fdo::RequestNameFlags;

    /// The connection only lives as long as this does, so keep it until `exec`.
    pub struct Placeholder { socket: OwnedFd, _connection: zbus::Connection, _runtime: tokio::runtime::Runtime }

    impl Placeholder {
        pub fn new() -> Result<Self, Box<dyn std::error::Error>> {
            // The name ksni gives the first icon of a process.
            Self::queue(&Address::session()?, &format!("org.kde.StatusNotifierItem-{}-1", std::process::id()))
        }

        pub(super) fn queue(bus: &Address, name: &str) -> Result<Self, Box<dyn std::error::Error>> {
            let address = match bus.transport() {
                Transport::Unix(unix) => match unix.path() {
                    UnixSocket::File(path) => SocketAddr::from_pathname(path)?,
                    UnixSocket::Abstract(name) => SocketAddr::from_abstract_name(name.as_encoded_bytes())?,
                    _ => return Err("unsupported session bus socket".into()),
                },
                _ => return Err("the session bus is not a Unix socket".into()),
            };
            let stream = UnixStream::connect_addr(&address)?;
            stream.set_nonblocking(true)?;
            let socket = stream.try_clone()?.into();
            let runtime = tokio::runtime::Builder::new_current_thread().enable_io().build()?;
            let connection = runtime.block_on(async {
                let stream = tokio::net::UnixStream::from_std(stream)?;
                let connection = zbus::connection::Builder::unix_stream(stream).build().await?;
                connection.request_name_with_flags(name, RequestNameFlags::AllowReplacement.into()).await?;
                Ok::<_, zbus::Error>(connection)
            })?;
            Ok(Self { socket, _connection: connection, _runtime: runtime })
        }

        /// The stdin of the new copy.
        pub fn stdin(&self) -> std::io::Result<std::process::Stdio> { Ok(self.socket.try_clone()?.into()) }

        /// In the new copy, once its own icon is up: closes the connection, so that programs the app
        /// starts do not inherit it and keep a dead icon alive.
        pub fn release() {
            let result = std::fs::File::open("/dev/null").and_then(|null| Ok(rustix::stdio::dup2_stdin(null)?));
            if let Err(error) = result { crate::diagnostics::warn(&format!("Could not close the tray placeholder: {error}")); }
        }
    }
}

type Waker = std::sync::Arc<std::sync::Mutex<Option<crate::wake::Waker>>>;

fn wake(waker: &Waker) {
    if let Some(waker) = waker.lock().ok().and_then(|w| w.clone()) { waker.wake(); }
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
        pub fn set_waker(&self, app: crate::wake::Waker) {
            if let Ok(mut waker) = self.waker.lock() { *waker = Some(app); }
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
        pub fn set_waker(&self, app: crate::wake::Waker) {
            if let Ok(mut waker) = self.waker.lock() { *waker = Some(app); }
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

#[cfg(all(test, not(windows)))]
mod tests {
    use super::Placeholder;
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    /// The icon's name always has an owner while one copy's connection is replaced by the next one's.
    #[test]
    fn placeholder_keeps_the_name_owned() {
        let Ok(mut daemon) = Command::new("dbus-daemon").args(["--session", "--nofork", "--print-address"])
            .stdout(Stdio::piped()).spawn() else { return eprintln!("skipped: no dbus-daemon") };
        let mut address = String::new();
        BufReader::new(daemon.stdout.take().unwrap()).read_line(&mut address).unwrap();
        let bus: zbus::Address = address.trim().parse().unwrap();
        let name = "org.kde.StatusNotifierItem-1-1";
        let runtime = tokio::runtime::Builder::new_current_thread().enable_io().build().unwrap();
        let connect = || runtime.block_on(async { zbus::connection::Builder::address(bus.clone()).unwrap().build().await.unwrap() });
        let watcher = connect();
        let owner = || runtime.block_on(async {
            zbus::fdo::DBusProxy::new(&watcher).await.unwrap().get_name_owner(name.try_into().unwrap()).await.unwrap().to_string()
        });
        let take = |copy: &zbus::Connection| {
            runtime.block_on(copy.request_name(name)).unwrap();
            assert_eq!(owner(), copy.unique_name().unwrap().as_str());
        };

        let old = connect();
        take(&old);
        let placeholder = Placeholder::queue(&bus, name).unwrap();
        assert_eq!(owner(), old.unique_name().unwrap().as_str());
        runtime.block_on(old.close()).unwrap();
        assert_ne!(owner(), "");
        let new = connect();
        take(&new);
        drop(placeholder);
        assert_eq!(owner(), new.unique_name().unwrap().as_str());
        let _ = daemon.kill();
        let _ = daemon.wait();
    }
}
