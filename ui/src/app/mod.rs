//! The Mustela VPN window. It holds no VPN logic: every action goes through
//! `invoke()`, which calls the Rust core in-process.
use crate::burrow::{Burrow, Cut, Glow, Pulse, DEN};
use crate::diagnostics::{self, info, warn};
use crate::settings::Settings;
use crate::theme::{self, Icon, Images, Palette};
use crate::tray::{self, Tray};
use crate::wake::Waker;
use crate::widgets;
use crate::platform;
use eframe::egui::{self, pos2, vec2, Align2, Color32, Id, Rect, Sense, Stroke, Ui, ViewportCommand};
use serde_json::{Map, Value};
use std::collections::VecDeque;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

mod choices;
mod connection;
mod dialogs;
mod map;
mod pager;
mod pages;
mod tailscale;
pub mod title_bar;
mod updates;
mod view;
mod windscribe;
mod window;
pub use window::Window;
use choices::Menus;
use pages::prepare_context;

pub const VERSION: &str = mustela_core::VERSION;
pub const WIDTH: f32 = 400.0;
/// Just tall enough for the tallest page, VPN with four rows under the providers.
pub const HEIGHT: f32 = 544.0;

const TABS: [&str; 4] = ["Home", "VPN", "DNS", "Settings"];
/// The number of cards on the VPN page: Automatic, then the providers.
const PROVIDERS: usize = providers::VPN.len();
/// The providers a connection can use: every card but Automatic.
fn vpn_providers() -> impl Iterator<Item = &'static str> { providers::VPN.iter().map(|card| card.id).filter(|id| *id != AUTO) }

/// "Route through" choices, the same for every provider: (setting, label).
/// The connection runs inside the chosen one, such as You → Warp MASQUE → Riseup.
const ROUTES: [(&str, &str); 3] = [("direct", "Direct"), ("masque", "Warp MASQUE"), ("stealth", "Proton Stealth")];
const MASQUE: usize = 1;
/// Proton Stealth: a Proton guest WireGuard tunnel over TLS. It shares the
/// WireGuard engine, so only the OpenVPN providers can run inside it.
const STEALTH: usize = 2;
/// The start of the error a Windscribe connect gets when the free data is used
/// up (`windscribe::OUT_OF_DATA` in the core).
const WINDSCRIBE_OUT_OF_DATA: &str = "Windscribe free data is used up";
pub type Object = Map<String, Value>;

/// Runs one controller request and returns its JSON reply.
pub fn invoke(action: &str, a: &str, b: &str) -> Object {
    let reply = mustela_core::invoke(action, a, b);
    match serde_json::from_str::<Value>(&reply) {
        Ok(Value::Object(object)) => object,
        _ => {
            let mut failure = Object::new();
            failure.insert("ok".into(), false.into());
            failure.insert("message".into(), "Controller returned invalid data.".into());
            failure
        }
    }
}

fn text(object: &Object, key: &str) -> String { object.get(key).and_then(Value::as_str).unwrap_or("").to_owned() }
fn flag(object: &Object, key: &str) -> bool { object.get(key).and_then(Value::as_bool).unwrap_or(false) }
fn child(object: &Object, key: &str) -> Object { object.get(key).and_then(Value::as_object).cloned().unwrap_or_default() }
fn state_of(object: &Object, provider: &str) -> String { text(&child(object, provider), "state") }
fn state_object(state: &str) -> Value { serde_json::json!({ "state": state }) }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Intent { None, Connect, Disconnect }
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase { Idle, Online, Connecting }
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DnsSetup { Pending, Confirmed, Failed }

/// What Automatic chose for this connect: a provider, the region id its
/// connect takes, and its protocol setting.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AutoPick { pub provider: String, pub region: String, pub protocol: String }

type Job = Box<dyn FnOnce(&mut App) + Send>;
type Answer = Box<dyn FnOnce(&mut App, bool)>;

pub struct Modal {
    title: String,
    body: String,
    action: Option<String>,
    decline: String,
    progress: bool,
    answer: Option<Answer>,
    id: u64,
    /// Monospace text shown above the input, such as a text captcha.
    art: Option<String>,
    /// A one-line text field and its value; the answer reads it from `App::modal_text`.
    input: Option<String>,
    /// The field hides what is typed.
    secret: bool,
}

/// What the window shows for the current state, derived on every frame.
#[derive(Clone, Debug, PartialEq)]
pub struct View {
    pub text: String,
    /// The line under `text`: the VPN and DNS providers in use, or what is going on.
    pub line: String,
    /// The flag and name of the country the VPN comes out in, once connected and when known.
    pub country: Option<(usize, String)>,
    /// Where that is on the map: at its city when that is known.
    pub spot: Option<(f32, f32)>,
    pub phase: Phase,
    pub online: bool,
    pub engaged: bool,
    pub changing: bool,
    pub can_cancel: bool,
    pub power_enabled: bool,
    pub power_name: &'static str,
    pub state_tip: String,
    pub line_tip: String,
    pub show_duration: bool,
    pub offline_lock_enabled: bool,
    pub tor_enabled: bool,
    pub providers_enabled: bool,
    pub dns_editable: bool,
    pub custom_dns: bool,
    pub protocol_enabled: bool,
    pub tray_action: &'static str,
    pub interval: Duration,
}

pub struct App {
    ctx: egui::Context,
    smoke: bool,
    settings: Settings,
    palette: Palette,
    images: Images,
    burrow: Burrow,
    tray: Option<Tray>,
    window_visible: bool,
    /// Started in the tray. eframe shows the window after its first frame whatever the viewport asked for.
    hide_after_first_frame: bool,
    /// No window exists: the app runs in the tray from `run_windowless`.
    windowless: bool,
    /// The window is closing to go to the tray, not to quit.
    closing_window: bool,
    /// How long `run_windowless` may wait before the next tick.
    next_tick: Duration,
    waker: Waker,
    quitting: bool,
    jobs: (Sender<Job>, Receiver<Job>),
    /// Background jobs whose result has not been handled yet.
    jobs_running: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    modals: VecDeque<Modal>,
    next_modal: u64,
    logs: Option<String>,
    pub(crate) drag_release: bool,
    pub(crate) placed: Vec<(usize, &'static str, Rect)>,
    pub(crate) page_rect: Rect,

    pub(crate) tab: usize,
    /// The option row whose menu is open.
    pub(crate) menu: Option<&'static str>,
    /// The Region screen covers the window.
    pub(crate) map_open: bool,
    /// The Tailscale page is open, to the right of Settings.
    pub(crate) tailscale_open: bool,
    /// Its status and options from the service, when they were last asked for, and whether an answer is due.
    pub(crate) tailscale: Object,
    tailscale_checked: Option<Instant>,
    tailscale_checking: bool,
    swipe: pager::Swipe,
    tab_drag: Option<pager::TabDrag>,
    regions: map::Glide,
    pub(crate) selected_provider: String,
    pub(crate) vpn_state: String,
    pub(crate) latest: Object,
    pub(crate) dns_state: Object,
    pub(crate) operation_busy: bool,
    polling: bool,
    pub(crate) initialized: bool,
    pub(crate) cancelling: bool,
    auto_connect_pending: bool,
    /// The running connect came from auto-connect, so a failure is retried.
    pub(crate) auto_connecting: bool,
    auto_connect_retries: u32,
    /// The connected server went silent, so the reconnect takes another one.
    pub(crate) server_silent: bool,
    proton_retries: u32,
    /// A Proton connect already moved to another server after encrypted DNS failed.
    proton_dns_retried: bool,
    auto_connect_retry_at: Option<Instant>,
    firewall_armed: bool,
    pub(crate) dns_setup: DnsSetup,
    pub(crate) generation: u64,
    pub(crate) intent: Intent,
    poll_at: Option<Instant>,
    poll_interval: Duration,
    reconnect_at: Option<Instant>,
    update_tick_at: Option<Instant>,
    startup_at: Option<Instant>,
    pub(crate) connected_clock: Option<Instant>,
    pub(crate) connected_base: i64,
    pub(crate) active_provider: String,
    pub(crate) active_options: String,
    pub(crate) restart_after_disconnect: bool,
    update_checked: Option<Instant>,
    updates_label: String,
    updates_enabled: bool,
    /// A newer release that is not installed yet.
    update_ready: Option<String>,
    /// Each provider's own menu choices, in `providers::VPN` order.
    menus: [Menus; PROVIDERS],
    /// The hashed account's summary from the service (`windscribe_account`).
    pub(crate) windscribe: Object,
    /// When the account summary was last asked for.
    windscribe_checked: Option<Instant>,
    windscribe_checking: bool,
    /// An account sign-up or sign-in (with its captcha) is in progress.
    pub(crate) windscribe_busy: bool,
    /// Connect once the account sign-up or sign-in finishes.
    windscribe_connect_after: bool,
    /// The automatic sign-up already started once this session, so a declined
    /// captcha is not asked again until the user asks.
    windscribe_offered: bool,
    /// Under Automatic: when a waiting captcha was last looked for, and whether one may be shown:
    /// only once the user has pressed Connect.
    windscribe_asked: Option<Instant>,
    windscribe_captcha_due: bool,
    windscribe_retries: u32,
    /// The text of the modal input that was just answered.
    modal_text: Option<String>,
    /// Automatic's choice for the current connect; None until it has compared.
    pub(crate) auto_pick: Option<AutoPick>,
    /// Providers that failed during this Automatic connect, skipped by the next comparison.
    auto_failed: Vec<String>,
    /// Automatic is comparing providers.
    picking: bool,
    pub(crate) dns_provider: String,
    pub(crate) dns_mode_index: usize,
    pub(crate) offline_lock: bool,
    tor_setup: bool,
    /// Whether the network was up at the last poll, to see a connection come up.
    was_online: bool,
    /// A question is open whose answer decides the next connection step.
    asking: bool,
    enrolling_warp: bool,
    tcp_fallback: bool,
    masque_fallback: bool,
    /// Automatic Proton moved to Stealth after WireGuard failed on this network.
    stealth_fallback: bool,
    pub(crate) notice: Option<(String, String)>,
}

use mustela_core::providers::{self, dns_title, privacy_policy, provider_title, connected_summary, AUTO, DEFAULT_DNS_PROVIDER, DNS_PROTOCOLS};
pub use mustela_core::providers::route_summary;
use mustela_core::switches::{self, Switch, AUTO_CONNECT, AUTO_UPDATE, CLOSE_TO_TRAY, DAILY_ACCOUNTS, KILL_SWITCH, START_AT_LOGIN, TAILSCALE, TAILSCALE_BLOCK, TOR_SETUP};


/// Builds before 1.5 saved "DoH3" plus a separate "Enable Fallbacks" switch
/// (on unless turned off). DoH3 with fallbacks is what the Automatic protocol
/// does now; without this, those installs lost their HTTP/2 fallback (and
/// stalled on QUIC over Proton Stealth) after the update.
fn migrate_dns_protocol(settings: &mut Settings) {
    if settings.string("dnsSettings") == Some("2") { return; }
    if settings.string("dnsMode") == Some("h3") && settings.flag("dnsFallback", true) {
        settings.set("dnsMode", "auto");
    }
    settings.remove("dnsFallback");
    settings.set("dnsSettings", "2");
}

/// The index of a saved choice in a (setting, label) list; the first (Automatic) when unset.
fn choice(options: &[(&str, &str)], saved: Option<&str>) -> usize {
    options.iter().position(|option| Some(option.0) == saved).unwrap_or(0)
}

/// A provider's saved "Route through" choice. VPN Gate routes through Warp
/// MASQUE unless set otherwise, since its volunteer servers keep logs.
fn saved_route(settings: &Settings, provider: &str) -> usize {
    let saved = settings.string(&format!("{provider}Route"));
    let default = if provider == "vpngate" { "masque" } else { "direct" };
    let index = ROUTES.iter().position(|route| route.0 == saved.unwrap_or(default)).unwrap_or(0);
    if route_available(provider, index) { index } else { 0 }
}

/// Whether `provider` can use the "Route through" choice at `index`. WARP
/// inside Warp MASQUE gains nothing. Proton Stealth runs on the WireGuard
/// engine, which carries one tunnel at a time, so it carries the OpenVPN
/// providers and WARP over MASQUE, but not Proton (which offers Stealth as
/// its own protocol instead). WARP's WireGuard protocol is checked by
/// `App::route_usable`.
fn route_available(provider: &str, index: usize) -> bool {
    match index {
        MASQUE => provider != "warp",
        // Windscribe, like Proton, runs on the WireGuard engine.
        STEALTH => matches!(provider, "riseup" | "vpngate" | "warp"),
        _ => true,
    }
}

fn active(state: &str) -> bool { matches!(state, "connected" | "connecting" | "disconnecting") }

fn parse_version(text: &str) -> Option<[u64; 3]> {
    let mut parts = text.split('.').map(|p| p.parse::<u64>().ok());
    let version = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(version)
}

impl App {
    pub fn new(ctx: &egui::Context, settings: Settings, tray: Option<Tray>, visible: bool, smoke: bool) -> Self {
        let (palette, images) = prepare_context(ctx);
        let waker = Waker::default();
        waker.set_context(Some(ctx.clone()));
        if let Some(tray) = &tray { tray.set_waker(waker.clone()); }
        let mut settings = settings;
        migrate_dns_protocol(&mut settings);
        let mut dns_provider = settings.text("dnsProfile", DEFAULT_DNS_PROVIDER);
        if !providers::DNS.iter().any(|card| card.id == dns_provider) { dns_provider = DEFAULT_DNS_PROVIDER.into(); }
        let mut app = Self {
            ctx: ctx.clone(),
            smoke,
            palette,
            images,
            burrow: Burrow::load(ctx),
            tray,
            window_visible: visible,
            // On Wayland a start in the tray opens no window at all, see `run_windowless`.
            hide_after_first_frame: !visible && !smoke && !platform::wayland_window(),
            windowless: false,
            closing_window: false,
            next_tick: Duration::ZERO,
            waker,
            quitting: false,
            jobs: channel(),
            jobs_running: Default::default(),
            modals: VecDeque::new(),
            next_modal: 0,
            logs: None,
            drag_release: false,
            placed: Vec::new(),
            page_rect: Rect::NOTHING,
            tab: 0,
            menu: None,
            map_open: false,
            tailscale_open: false,
            tailscale: Object::new(),
            tailscale_checked: None,
            tailscale_checking: false,
            swipe: Default::default(),
            tab_drag: None,
            regions: Default::default(),
            selected_provider: settings.text("provider", AUTO),
            vpn_state: "unknown".into(),
            latest: Object::new(),
            dns_state: Object::new(),
            operation_busy: false,
            polling: false,
            initialized: false,
            cancelling: false,
            auto_connect_pending: !smoke && settings.on(AUTO_CONNECT),
            auto_connecting: false,
            auto_connect_retries: 0,
            server_silent: false,
            proton_retries: 0,
            proton_dns_retried: false,
            auto_connect_retry_at: None,
            firewall_armed: false,
            dns_setup: DnsSetup::Pending,
            generation: 0,
            intent: Intent::None,
            poll_at: None,
            poll_interval: Duration::from_secs(5),
            reconnect_at: None,
            update_tick_at: None,
            startup_at: None,
            connected_clock: None,
            connected_base: 0,
            active_provider: String::new(),
            active_options: String::new(),
            restart_after_disconnect: false,
            update_checked: None,
            updates_label: if updates::ready(&settings).is_some() { "Update now" } else { "Check for updates" }.into(),
            updates_enabled: true,
            update_ready: updates::ready(&settings),
            menus: providers::VPN.each_ref().map(|card| Menus::load(&settings, card)),
            windscribe: Object::new(),
            windscribe_checked: None,
            windscribe_checking: false,
            windscribe_busy: false,
            windscribe_connect_after: false,
            windscribe_offered: false,
            windscribe_asked: None,
            windscribe_captcha_due: false,
            windscribe_retries: 0,
            modal_text: None,
            auto_pick: None,
            auto_failed: Vec::new(),
            picking: false,
            dns_mode_index: DNS_PROTOCOLS.iter().position(|(id, _)| settings.string("dnsMode") == Some(*id)).unwrap_or(0),
            dns_provider,
            offline_lock: false,
            tor_setup: true,
            was_online: mustela_core::online(),
            asking: false,
            enrolling_warp: false,
            tcp_fallback: false,
            masque_fallback: false,
            stealth_fallback: false,
            notice: None,
            settings,
        };
        if !providers::VPN.iter().any(|card| card.id == app.selected_provider) { app.selected_provider = AUTO.into(); }
        let provider = app.selected_provider.clone();
        app.select_provider(&provider);
        if !smoke {
            // Before the two settings were split, Auto connect owned the login item.
            // The item can be removed outside the app: then the setting is off.
            let start = app.settings.flag(START_AT_LOGIN, app.settings.on(AUTO_CONNECT)) && platform::starts_at_login();
            // Keep the login item pointing at this copy.
            platform::set_start_at_login(start);
            app.settings.set_flag(START_AT_LOGIN, start);
            let now = Instant::now();
            app.poll_at = Some(now + app.poll_interval);
            app.startup_at = Some(now);
            app.update_tick_at = Some(now + Duration::from_secs(15));
        }
        app
    }


    pub fn error(&mut self, message: &str) {
        warn(message);
        let first = message.split('\n').next().unwrap_or("");
        self.notice = Some((first.chars().take(150).collect(), message.to_owned()));
    }

    pub(super) fn background(&self, work: impl FnOnce() -> Object + Send + 'static, done: impl FnOnce(&mut App, Object) + Send + 'static) {
        let (sender, waker, running) = (self.jobs.0.clone(), self.waker.clone(), self.jobs_running.clone());
        running.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::thread::spawn(move || {
            let reply = work();
            let _ = sender.send(Box::new(move |app: &mut App| {
                running.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                done(app, reply)
            }));
            waker.wake();
        });
    }

    pub(super) fn prompt(&mut self, title: &str, body: &str, action: Option<&str>, decline: &str, answer: impl FnOnce(&mut App, bool) + 'static) -> u64 {
        self.next_modal += 1;
        self.modals.push_back(Modal { title: title.into(), body: body.into(), action: action.map(Into::into),
            decline: decline.into(), progress: false, answer: Some(Box::new(answer)), id: self.next_modal, art: None, input: None, secret: false });
        self.ctx.request_repaint();
        self.next_modal
    }

    /// A prompt with a text field, and `art` (monospace) above it when given.
    /// `answer` gets the field's text when the action is chosen, else None.
    pub(super) fn ask(&mut self, title: &str, body: &str, art: Option<&str>, value: &str, action: &str,
        answer: impl FnOnce(&mut App, Option<String>) + 'static) {
        self.next_modal += 1;
        self.modals.push_back(Modal { title: title.into(), body: body.into(), action: Some(action.into()), decline: "Cancel".into(),
            progress: false, id: self.next_modal, art: art.map(Into::into), input: Some(value.into()), secret: false,
            answer: Some(Box::new(move |app: &mut App, accepted: bool| {
                let text = app.modal_text.take();
                answer(app, if accepted { text } else { None });
            })) });
        self.ctx.request_repaint();
    }

    pub fn tell(&mut self, title: &str, body: &str) { self.prompt(title, body, None, "Cancel", |_, _| {}); }

    pub(super) fn queue_refresh(&mut self) {
        if self.vpn_state == "connected" && !self.active_provider.is_empty() {
            self.reconnect_at = Some(Instant::now() + Duration::from_millis(250));
        }
    }

    pub(super) fn refresh_connection(&mut self) {
        if self.operation_busy || self.asking || self.vpn_state != "connected" || self.active_provider.is_empty() { return; }
        if self.provider() == self.active_provider && self.connection_options() == self.active_options { return; }
        self.restart_after_disconnect = true;
        self.request_vpn(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_doh3_with_fallbacks_becomes_the_automatic_protocol_once() {
        let open = |text: &str| {
            let mut settings = Settings::unsaved(text);
            migrate_dns_protocol(&mut settings);
            settings
        };
        // Fallbacks were on unless switched off, saved or not.
        assert_eq!(open("[General]\ndnsMode=h3\n").string("dnsMode"), Some("auto"));
        assert_eq!(open("[General]\ndnsMode=h3\ndnsFallback=true\n").string("dnsMode"), Some("auto"));
        let strict = open("[General]\ndnsMode=h3\ndnsFallback=false\n");
        assert_eq!(strict.string("dnsMode"), Some("h3"));
        assert_eq!(strict.string("dnsFallback"), None);
        assert_eq!(open("[General]\ndnsMode=doq\n").string("dnsMode"), Some("doq"));
        // A DoH3 choice made after the migration stays DoH3.
        assert_eq!(open("[General]\ndnsMode=h3\ndnsSettings=2\n").string("dnsMode"), Some("h3"));
    }

    #[test]
    fn without_a_window_the_app_is_done_as_soon_as_it_is_idle() {
        let mut app = App::new(&egui::Context::default(), Settings::unsaved(""), None, false, true);
        app.next_tick = Duration::from_secs(5);
        app.background(|| { std::thread::sleep(Duration::from_millis(50)); Object::new() }, |_, _| {});
        let started = Instant::now();
        app.run_windowless(true);
        assert!(app.idle() && started.elapsed() < Duration::from_secs(1), "Took {:?}", started.elapsed());
    }
}
