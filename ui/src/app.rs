//! The Mustela VPN window. It holds no VPN logic: every action goes through
//! `invoke()`, which calls the Rust core in-process.
use crate::diagnostics::{info, warn};
use crate::settings::Settings;
use crate::theme::{self, Images, Palette};
use crate::tray::{self, Tray};
use crate::wake::Waker;
use crate::widgets::{self, Card, Phase};
use crate::platform;
use eframe::egui::{self, pos2, vec2, Align2, Color32, Id, Rect, Sense, Stroke, StrokeKind, Ui, ViewportCommand};
use serde_json::{Map, Value};
use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

pub const VERSION: &str = mustela_core::VERSION;
pub const WIDTH: f32 = 548.0;
pub const HEIGHT: f32 = 500.0;

const TABS: [&str; 4] = ["Connection", "VPN", "DNS", "Settings"];
const VPN_PROVIDERS: [&str; 4] = ["riseup", "warp", "proton", "vpngate"];
/// The "Automatic" provider: the core compares every provider's fastest server
/// and the desktop connects to the winner (see `core/src/auto.rs`).
const AUTO: &str = "auto";
/// "Route through" choices, the same for every provider: (setting, label).
/// The connection runs inside the chosen one, such as You → Warp MASQUE → Riseup.
const ROUTES: [(&str, &str); 3] = [("direct", "Direct"), ("masque", "Warp MASQUE"), ("stealth", "Proton Stealth")];
const MASQUE: usize = 1;
/// Proton Stealth: a Proton guest WireGuard tunnel over TLS. It shares the
/// WireGuard engine, so only the OpenVPN providers can run inside it.
const STEALTH: usize = 2;
/// "VPN protocol" choices per provider: (setting, label). Automatic comes first and is the default.
const RISEUP_PROTOCOLS: [(&str, &str); 3] = [("auto", "Automatic"), ("udp", "OpenVPN UDP"), ("tcp", "OpenVPN TCP")];
const VPNGATE_PROTOCOLS: [(&str, &str); 3] = [("auto", "Automatic"), ("udp", "OpenVPN UDP"), ("tcp", "OpenVPN TCP")];
const WARP_PROTOCOLS: [(&str, &str); 3] = [("auto", "Automatic"), ("wireguard", "WireGuard"), ("masque", "MASQUE")];
const PROTON_PROTOCOLS: [(&str, &str); 3] = [("auto", "Automatic"), ("wireguard", "WireGuard"), ("stealth", "Stealth")];
/// Automatic's protocols: each one limits the comparison to the providers that offer it.
const AUTO_PROTOCOLS: [(&str, &str); 6] = [("auto", "Automatic"), ("wireguard", "WireGuard"), ("stealth", "Proton Stealth"),
    ("masque", "Warp MASQUE"), ("udp", "OpenVPN UDP"), ("tcp", "OpenVPN TCP")];
const VPNGATE_WARNING: &str = "VPN Gate servers are run by volunteers, not a company. They are not private: \
    the operator can see traffic that is not encrypted end to end, and VPN Gate keeps connection logs for 3 months.";

pub type Object = Map<String, Value>;

/// Runs one controller request and returns its JSON reply.
pub fn invoke(action: &str, a: &str, b: &str) -> Object {
    let text = |s: &str| CString::new(s).unwrap_or_default();
    let (action, a, b) = (text(action), text(a), text(b));
    let raw = unsafe { mustela_core::mustela_request(action.as_ptr(), a.as_ptr(), b.as_ptr()) };
    let reply = if raw.is_null() { String::new() } else { unsafe { CStr::from_ptr(raw) }.to_string_lossy().into_owned() };
    unsafe { mustela_core::mustela_free(raw) };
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
}

/// What the window shows for the current state, derived on every frame.
#[derive(Clone, Debug, PartialEq)]
pub struct View {
    pub text: String,
    pub phase: Phase,
    pub online: bool,
    pub engaged: bool,
    pub changing: bool,
    pub can_cancel: bool,
    pub power_enabled: bool,
    pub power_name: &'static str,
    pub power_tip: String,
    pub profile_missing: bool,
    pub state_tip: String,
    pub endpoint: String,
    pub endpoint_tip: String,
    pub location: String,
    pub show_duration: bool,
    pub offline_lock_enabled: bool,
    pub tor_enabled: bool,
    pub providers_enabled: bool,
    pub dns_editable: bool,
    pub custom_dns: bool,
    pub region_enabled: bool,
    pub protocol_enabled: bool,
    pub wireguard_setup_visible: bool,
    pub wireguard_setup_enabled: bool,
    pub tray_action: &'static str,
    pub interval: Duration,
}

pub struct App {
    ctx: egui::Context,
    smoke: bool,
    settings: Settings,
    log_path: Option<PathBuf>,
    palette: Palette,
    images: Images,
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
    modals: VecDeque<Modal>,
    next_modal: u64,
    logs: Option<String>,
    drag_release: bool,
    pub(crate) placed: Vec<(usize, &'static str, Rect)>,
    pub(crate) page_rect: Rect,

    pub(crate) tab: usize,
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
    auto_connecting: bool,
    auto_connect_retries: u32,
    proton_retries: u32,
    /// A Proton connect already moved to another server after encrypted DNS failed.
    proton_dns_retried: bool,
    auto_connect_retry_at: Option<Instant>,
    firewall_armed: bool,
    pub(crate) dns_setup: DnsSetup,
    generation: u64,
    pub(crate) intent: Intent,
    poll_at: Option<Instant>,
    poll_interval: Duration,
    reconnect_at: Option<Instant>,
    update_tick_at: Option<Instant>,
    startup_at: Option<Instant>,
    pub(crate) connected_clock: Option<Instant>,
    pub(crate) connected_base: i64,
    pub(crate) active_provider: String,
    active_options: String,
    restart_after_disconnect: bool,
    update_checked: Option<Instant>,
    updates_label: String,
    updates_enabled: bool,
    #[cfg(windows)]
    updating: bool,
    regions: Vec<(String, String)>,
    region_index: usize,
    region_tip: String,
    regions_refreshed: Option<Instant>,
    regions_protocol: String,
    regions_requested: String,
    protocol_index: usize,
    vpngate_regions: Vec<(String, String)>,
    vpngate_region_index: usize,
    vpngate_regions_refreshed: Option<Instant>,
    vpngate_regions_requested: bool,
    vpngate_protocol_index: usize,
    proton_regions: Vec<(String, String)>,
    proton_region_index: usize,
    proton_regions_refreshed: Option<Instant>,
    proton_regions_requested: bool,
    /// Index into ROUTES for each provider, in VPN_PROVIDERS order.
    route_index: [usize; 4],
    warp_protocol_index: usize,
    proton_protocol_index: usize,
    auto_regions: Vec<(String, String)>,
    auto_region_index: usize,
    auto_regions_refreshed: Option<Instant>,
    auto_regions_requested: bool,
    auto_protocol_index: usize,
    /// Automatic's choice for the current connect; None until it has compared.
    pub(crate) auto_pick: Option<AutoPick>,
    /// Providers that failed during this Automatic connect, skipped by the next comparison.
    auto_failed: Vec<String>,
    /// Automatic is comparing providers.
    picking: bool,
    /// When Automatic last compared in the background, so a connect finds
    /// every round trip already measured.
    auto_warmed: Option<Instant>,
    pub(crate) dns_provider: String,
    pub(crate) dns_mode_index: usize,
    dns_fallback: bool,
    pub(crate) offline_lock: bool,
    tor_setup: bool,
    auto_connect: bool,
    auto_update: bool,
    close_to_tray: bool,
    choosing_profile: bool,
    enrolling_warp: bool,
    tcp_fallback: bool,
    masque_fallback: bool,
    /// Automatic Proton moved to Stealth after WireGuard failed on this network.
    stealth_fallback: bool,
    pub(crate) notice: Option<(String, String)>,
}

fn privacy_policy(provider: &str) -> Option<&'static str> {
    Some(match provider {
        "riseup" => "https://riseup.net/en/about-us/policy/privacy-policy",
        "warp" => "https://developers.cloudflare.com/warp-client/privacy/",
        "proton" => "https://protonvpn.com/privacy-policy",
        "vpngate" => "https://www.vpngate.net/en/about_abuse.aspx",
        "quad9" => "https://quad9.net/privacy/policy/",
        "adguard" => "https://adguard-dns.io/en/privacy.html",
        _ => return None,
    })
}

fn provider_title(id: &str) -> &'static str {
    match id { "riseup" => "Riseup VPN", "warp" => "Cloudflare WARP", "proton" => "Proton VPN", "vpngate" => "VPN Gate", _ => "" }
}

/// The index of a saved choice in a (setting, label) list; the first (Automatic) when unset.
fn choice(options: &[(&str, &str)], saved: Option<&str>) -> usize {
    options.iter().position(|option| Some(option.0) == saved).unwrap_or(0)
}

/// A provider's saved "Route through" choice. VPN Gate routes through Warp
/// MASQUE unless set otherwise, since its volunteer servers keep logs.
/// Earlier versions kept one entry layer for Riseup and VPN Gate; WARP
/// (WireGuard) there becomes Warp MASQUE.
fn saved_route(settings: &Settings, provider: &str) -> usize {
    let saved = settings.string(&format!("{provider}Route")).or_else(|| match (provider, settings.string("layerEntry")) {
        ("riseup" | "vpngate", Some("warp")) => Some("masque"),
        ("riseup" | "vpngate", Some("proton" | "")) => Some("direct"),
        _ => None,
    });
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
        STEALTH => matches!(provider, "riseup" | "vpngate" | "warp"),
        _ => true,
    }
}

fn default_provider() -> &'static str { AUTO }

fn active(state: &str) -> bool { matches!(state, "connected" | "connecting" | "disconnecting") }

fn parse_version(text: &str) -> Option<[u64; 3]> {
    let mut parts = text.split('.').map(|p| p.parse::<u64>().ok());
    let version = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(version)
}

/// "Warp Masque - Quad9 DoH3": provider and transport, then resolver and DNS protocol.
/// A layered connection starts with its entry layer: "Warp → Riseup UDP - VPN Default".
pub fn route_summary(provider: &str, options: &str) -> String {
    let name = |key: &str| -> String {
        match key {
            "riseup" => "Riseup", "warp" => "Warp", "proton" => "Proton", "vpngate" => "VPN Gate", "udp" => "UDP", "tcp" => "TCP",
            "masque" => "Masque", "wireguard" => "WireGuard", "stealth" => "Stealth", "quad9" => "Quad9", "adguard" => "AdGuard",
            "h3" => "DoH3", "doq" => "DoQ", _ => "",
        }.to_owned()
    };
    let (entry, options) = options.split_once('>').map_or(("", options), |(entry, rest)| (entry, rest));
    let field = |index: usize| options.split('/').nth(index).unwrap_or("");
    let dns = field(2);
    let resolver = if dns.is_empty() || dns == "default" { "VPN Default".to_owned() } else {
        let mut parts = dns.split('-');
        format!("{} {}", name(parts.next().unwrap_or("")), name(parts.next().unwrap_or("")))
    };
    let provider_name = if provider == AUTO { "Automatic".to_owned() } else { let n = name(provider); if n.is_empty() { provider.to_owned() } else { n } };
    let entry_name = match entry { "masque" => "Warp Masque".to_owned(), "stealth" => "Proton Stealth".to_owned(), other => name(other) };
    let provider_name = if entry.is_empty() { provider_name } else { format!("{entry_name} → {provider_name}") };
    let transport = name(field(1));
    if transport.is_empty() { format!("{provider_name} - {resolver}") } else { format!("{provider_name} {transport} - {resolver}") }
}

fn country_name(code: &str) -> String {
    const NAMES: &[(&str, &str)] = &[
        ("US", "United States"), ("CA", "Canada"), ("MX", "Mexico"), ("BR", "Brazil"), ("AR", "Argentina"), ("CL", "Chile"),
        ("GB", "United Kingdom"), ("IE", "Ireland"), ("FR", "France"), ("DE", "Germany"), ("NL", "Netherlands"),
        ("BE", "Belgium"), ("LU", "Luxembourg"), ("CH", "Switzerland"), ("AT", "Austria"), ("IT", "Italy"), ("ES", "Spain"),
        ("PT", "Portugal"), ("SE", "Sweden"), ("NO", "Norway"), ("DK", "Denmark"), ("FI", "Finland"), ("IS", "Iceland"),
        ("PL", "Poland"), ("CZ", "Czechia"), ("SK", "Slovakia"), ("HU", "Hungary"), ("RO", "Romania"), ("BG", "Bulgaria"),
        ("GR", "Greece"), ("TR", "Turkey"), ("UA", "Ukraine"), ("RS", "Serbia"), ("HR", "Croatia"), ("SI", "Slovenia"),
        ("EE", "Estonia"), ("LV", "Latvia"), ("LT", "Lithuania"), ("MD", "Moldova"), ("CY", "Cyprus"), ("MT", "Malta"),
        ("IL", "Israel"), ("AE", "United Arab Emirates"), ("SA", "Saudi Arabia"), ("IN", "India"), ("SG", "Singapore"),
        ("MY", "Malaysia"), ("TH", "Thailand"), ("VN", "Vietnam"), ("ID", "Indonesia"), ("PH", "Philippines"),
        ("HK", "Hong Kong"), ("TW", "Taiwan"), ("JP", "Japan"), ("KR", "South Korea"), ("CN", "China"),
        ("AU", "Australia"), ("NZ", "New Zealand"), ("ZA", "South Africa"), ("NG", "Nigeria"), ("KE", "Kenya"),
        ("EG", "Egypt"), ("MA", "Morocco"), ("CO", "Colombia"), ("PE", "Peru"), ("CR", "Costa Rica"),
        ("GE", "Georgia"), ("AM", "Armenia"), ("KZ", "Kazakhstan"), ("AL", "Albania"), ("BA", "Bosnia and Herzegovina"),
        ("MK", "North Macedonia"), ("ME", "Montenegro"), ("PK", "Pakistan"), ("BD", "Bangladesh"), ("NP", "Nepal"),
    ];
    NAMES.iter().find(|(c, _)| c.eq_ignore_ascii_case(code)).map_or_else(|| code.to_owned(), |(_, n)| (*n).to_owned())
}

impl App {
    pub fn new(ctx: &egui::Context, settings: Settings, log_path: Option<PathBuf>, tray: Option<Tray>, visible: bool, smoke: bool) -> Self {
        let (palette, images) = prepare_context(ctx);
        let waker = Waker::default();
        waker.set_context(Some(ctx.clone()));
        if let Some(tray) = &tray { tray.set_waker(waker.clone()); }
        let mut dns_provider = settings.text("dnsProfile", "quad9");
        if !["default", "quad9", "adguard"].contains(&dns_provider.as_str()) { dns_provider = "quad9".into(); }
        let mut app = Self {
            ctx: ctx.clone(),
            smoke,
            log_path,
            palette,
            images,
            tray,
            window_visible: visible,
            // On Wayland a start in the tray opens no window at all, see `run_windowless`.
            hide_after_first_frame: !visible && !smoke && !platform::wayland_window(),
            windowless: false,
            closing_window: false,
            next_tick: Duration::from_secs(1),
            waker,
            quitting: false,
            jobs: channel(),
            modals: VecDeque::new(),
            next_modal: 0,
            logs: None,
            drag_release: false,
            placed: Vec::new(),
            page_rect: Rect::NOTHING,
            tab: 0,
            selected_provider: settings.text("provider", default_provider()),
            vpn_state: "unknown".into(),
            latest: Object::new(),
            dns_state: Object::new(),
            operation_busy: false,
            polling: false,
            initialized: false,
            cancelling: false,
            auto_connect_pending: !smoke && settings.flag("autoConnect", false),
            auto_connecting: false,
            auto_connect_retries: 0,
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
            updates_label: "Check for updates".into(),
            updates_enabled: true,
            #[cfg(windows)]
            updating: false,
            regions: vec![("Automatic".into(), "auto".into())],
            region_index: 0,
            region_tip: "Choose a Riseup gateway region, or let Mustela VPN rank the available gateways.".into(),
            regions_refreshed: None,
            regions_protocol: String::new(),
            regions_requested: String::new(),
            protocol_index: choice(&RISEUP_PROTOCOLS, settings.string("riseupProtocol")),
            vpngate_regions: vec![("Automatic".into(), "auto".into())],
            vpngate_region_index: 0,
            vpngate_regions_refreshed: None,
            vpngate_regions_requested: false,
            vpngate_protocol_index: choice(&VPNGATE_PROTOCOLS, settings.string("vpngateProtocol")),
            proton_regions: vec![("Automatic".into(), "auto".into())],
            proton_region_index: 0,
            proton_regions_refreshed: None,
            proton_regions_requested: false,
            route_index: VPN_PROVIDERS.map(|provider| saved_route(&settings, provider)),
            // Earlier versions saved only whether WARP used MASQUE.
            warp_protocol_index: choice(&WARP_PROTOCOLS, settings.string("warpProtocol")
                .or(settings.flag("warpMasque", false).then_some("masque"))),
            proton_protocol_index: choice(&PROTON_PROTOCOLS, settings.string("protonProtocol")),
            auto_regions: vec![("Automatic".into(), "auto".into())],
            auto_region_index: 0,
            auto_regions_refreshed: None,
            auto_regions_requested: false,
            auto_protocol_index: choice(&AUTO_PROTOCOLS, settings.string("autoProtocol")),
            auto_pick: None,
            auto_failed: Vec::new(),
            picking: false,
            auto_warmed: None,
            dns_mode_index: usize::from(settings.text("dnsMode", "h3") == "doq"),
            dns_fallback: settings.flag("dnsFallback", true),
            dns_provider,
            offline_lock: false,
            tor_setup: true,
            auto_connect: settings.flag("autoConnect", false),
            auto_update: settings.flag("autoUpdate", true),
            close_to_tray: settings.flag("closeToTray", true),
            choosing_profile: false,
            enrolling_warp: false,
            tcp_fallback: false,
            masque_fallback: false,
            stealth_fallback: false,
            notice: None,
            settings,
        };
        if !VPN_PROVIDERS.contains(&app.selected_provider.as_str()) && app.selected_provider != AUTO { app.selected_provider = default_provider().into(); }
        let provider = app.selected_provider.clone();
        app.select_provider(&provider);
        if !smoke {
            // The login item exists only for auto-connect. If it was removed outside the app, auto-connect is off.
            if app.auto_connect && !platform::starts_at_login() {
                app.auto_connect = false;
                app.settings.set_flag("autoConnect", false);
            }
            // Keep the login item pointing at this copy, for example after the AppImage moved. Older builds could
            // add it without auto-connect through a separate "Start at login" setting, so remove that leftover.
            platform::set_start_at_login(app.auto_connect);
            app.auto_connect_pending &= app.auto_connect;
            let now = Instant::now();
            app.poll_at = Some(now + app.poll_interval);
            app.startup_at = Some(now);
            app.update_tick_at = Some(now + Duration::from_secs(15));
        }
        app
    }

    // ----- Settings-derived selections -----

    /// Whether the Automatic provider is selected.
    fn auto(&self) -> bool { self.selected_provider == AUTO }
    /// The provider that connects: the selected one, or Automatic's choice
    /// ("" before Automatic has compared).
    pub(crate) fn provider(&self) -> &str {
        if self.auto() { self.auto_pick.as_ref().map_or("", |pick| pick.provider.as_str()) } else { &self.selected_provider }
    }
    /// A provider's "VPN protocol" setting. Under Automatic it is what the
    /// comparison chose, which is Automatic unless one protocol was asked for.
    fn protocol_setting(&self, provider: &str) -> &'static str {
        if self.auto() {
            let chosen = self.auto_pick.as_ref().filter(|pick| pick.provider == provider).map(|pick| pick.protocol.as_str());
            return AUTO_PROTOCOLS.iter().find(|p| Some(p.0) == chosen).map_or("auto", |p| p.0);
        }
        match provider {
            "riseup" => RISEUP_PROTOCOLS[self.protocol_index].0,
            "warp" => WARP_PROTOCOLS[self.warp_protocol_index].0,
            "proton" => PROTON_PROTOCOLS[self.proton_protocol_index].0,
            "vpngate" => VPNGATE_PROTOCOLS[self.vpngate_protocol_index].0,
            _ => "auto",
        }
    }
    /// The region id Automatic chose, under Automatic.
    fn auto_pick_region(&self) -> Option<String> {
        self.auto().then(|| self.auto_pick.as_ref().map_or_else(|| "auto".to_owned(), |pick| pick.region.clone()))
    }
    /// Riseup's OpenVPN transport before any fallback: Automatic starts with UDP.
    fn protocol(&self) -> &'static str { if self.protocol_setting("riseup") == "tcp" { "tcp" } else { "udp" } }
    fn route_slot(&self, provider: &str) -> usize { VPN_PROVIDERS.iter().position(|p| *p == provider).unwrap_or(0) }
    /// The provider's "Route through" choice, as a ROUTES index. Automatic
    /// connects directly.
    fn route(&self, provider: &str) -> usize { if self.auto() { 0 } else { self.route_index[self.route_slot(provider)] } }
    /// Automatic picks the transport and may fall back to another one, but a
    /// routed connection already gets past the network through its entry
    /// layer, so it keeps to UDP and skips the TCP-over-TCP fallback.
    fn automatic_fallback(&self, provider: &str) -> bool {
        self.route(provider) == 0 && matches!(provider, "riseup" | "warp" | "proton") && self.protocol_setting(provider) == "auto"
    }
    /// Proton over Stealth (WireGuard over TLS): chosen, or Automatic after
    /// WireGuard failed on this network.
    fn using_stealth(&self) -> bool {
        match self.protocol_setting("proton") {
            "stealth" => true,
            "auto" => self.stealth_fallback,
            _ => false,
        }
    }
    fn dns_mode(&self) -> &'static str { if self.dns_mode_index == 1 { "doq" } else { "h3" } }
    pub fn dns_selection(&self) -> String {
        format!("{}-{}{}", self.dns_provider, self.dns_mode(), if self.dns_fallback { "-fallback" } else { "" })
    }
    fn system_owns_dns(&self) -> bool { flag(&self.dns_state, "global_route") }
    fn default_dns(&self) -> bool { self.dns_provider == "default" }
    fn custom_dns(&self) -> bool { self.dns_provider == "quad9" || self.dns_provider == "adguard" }
    fn active_transition(&self) -> bool { self.vpn_state == "connecting" || self.vpn_state == "disconnecting" }
    fn can_edit_dns(&self) -> bool {
        self.initialized && !self.operation_busy && self.intent == Intent::None && !self.active_transition()
    }
    fn using_masque(&self) -> bool {
        self.provider() == "warp" && match self.protocol_setting("warp") {
            "masque" => true,
            // Automatic uses MASQUE inside Proton Stealth.
            "auto" => self.masque_fallback || self.layer_entry() == "stealth",
            _ => false,
        }
    }
    fn using_wireguard(&self) -> bool { !matches!(self.provider(), "riseup" | "vpngate") }
    /// The entry layer for the selected provider: "" for Direct, or for a
    /// choice this provider cannot run inside.
    fn layer_entry(&self) -> &'static str {
        let route = self.route(self.provider());
        if route == 0 || !self.route_usable(route) { "" } else { ROUTES[route].0 }
    }
    /// `route_available` for the selected provider and its protocol: WARP
    /// runs inside Proton Stealth over MASQUE (Automatic picks it), not over
    /// WireGuard, which shares Stealth's engine.
    fn route_usable(&self, index: usize) -> bool {
        route_available(self.provider(), index) && !(self.provider() == "warp" && index == STEALTH
            && self.protocol_setting("warp") == "wireguard")
    }
    fn dns_matches_selection(&self) -> bool {
        flag(&self.dns_state, "selected") && text(&self.dns_state, "mode") == self.dns_selection()
    }

    pub fn connection_options(&self) -> String {
        let region = if let Some(region) = self.auto_pick_region() { region }
        else if self.regions_protocol == self.protocol() {
            self.regions.get(self.region_index).map_or("auto".to_owned(), |r| r.1.clone())
        } else { self.settings.text("region", "auto") };
        let transport = if self.using_masque() { "endpoint/masque".to_owned() }
            else if self.provider() == "proton" && self.using_stealth() { "endpoint/stealth".to_owned() }
            else if self.using_wireguard() { "endpoint/wireguard".to_owned() }
            else if self.provider() == "vpngate" {
                let country = self.auto_pick_region().unwrap_or_else(|| self.vpngate_regions.get(self.vpngate_region_index)
                    .map_or_else(|| self.settings.text("vpngateRegion", "auto"), |r| r.1.clone()));
                let protocol = match self.protocol_setting("vpngate") {
                    "auto" if !self.layer_entry().is_empty() => "udp",
                    protocol => protocol,
                };
                format!("{country}/{protocol}")
            }
            else { format!("{region}/{}", if self.tcp_fallback { "tcp" } else { self.protocol() }) };
        let entry = self.layer_entry();
        let entry = if entry.is_empty() { String::new() } else { format!("{entry}>") };
        format!("{entry}{transport}/{}{}", if self.default_dns() { "default".to_owned() } else { self.dns_selection() },
            if self.offline_lock { "/guard" } else { "" })
    }

    // ----- Derived view -----

    pub fn view(&self) -> View {
        let mut display = self.vpn_state.as_str();
        if self.intent == Intent::Connect && display != "connected" { display = "connecting"; }
        if self.intent == Intent::Disconnect && display != "disconnected" { display = "disconnecting"; }
        let online = self.vpn_state == "connected" && self.intent != Intent::Disconnect;
        let engaged = active(&self.vpn_state) || self.intent != Intent::None;
        let changing = self.active_transition() || self.intent != Intent::None || self.enrolling_warp || self.restart_after_disconnect;
        let ready = self.initialized && self.vpn_state != "unknown" && self.vpn_state != "unavailable";
        let mut text = if self.picking { "Finding the fastest VPN…" } else if self.enrolling_warp { if self.provider() == "proton" { "Connecting to Proton…" } else { "Registering WARP…" } } else { match display {
            "connected" => match self.dns_setup { DnsSetup::Failed => "VPN active", DnsSetup::Confirmed => "Connected", DnsSetup::Pending => "Applying DNS…" },
            "connecting" => "Connecting…",
            "disconnecting" => "Disconnecting…",
            "disconnected" | "needs_setup" => if self.firewall_armed { "Traffic blocked" } else { "Disconnected" },
            "unavailable" => "Service unavailable",
            _ => if self.initialized { "Status unavailable" } else { "Checking…" },
        } };
        if self.restart_after_disconnect { text = "Reconnecting…"; }
        if self.cancelling { text = "Cancelling…"; }
        let profile_missing = self.selected_provider == "proton" && display == "needs_setup";
        let connecting = self.picking || self.enrolling_warp || display == "connecting";
        let phase = if online { Phase::Online } else if connecting { Phase::Connecting } else if profile_missing { Phase::Missing } else { Phase::Idle };
        let can_cancel = self.operation_busy && (self.intent == Intent::Connect || self.enrolling_warp || self.picking) && !self.cancelling;
        let power_enabled = can_cancel || (!self.operation_busy && ready && display != "disconnecting");
        let power_name = if can_cancel { "Cancel connection" } else if engaged { "Disconnect VPN" } else { "Connect VPN" };
        let system_route = self.system_owns_dns();
        let dns_on = !system_route && flag(&self.dns_state, "running") && flag(&self.dns_state, "selected");
        let mode = text_of(&self.dns_state, "mode");
        let active_dns = if dns_on {
            if mode.starts_with("adguard-") { "AdGuard DNS" } else if mode.starts_with("quad9-") { "Quad9" } else { "Encrypted DNS" }
        } else if self.default_dns() && online && !system_route { "VPN Default" } else { "System DNS" };
        let endpoint = if online && !self.active_provider.is_empty() { route_summary(&self.active_provider, &self.active_options) }
            else if self.auto() {
                // Automatic compares again on every connect, so until then it names no provider.
                let dns = if self.default_dns() { "default".to_owned() } else { self.dns_selection() };
                route_summary(AUTO, &format!("auto/auto/{dns}"))
            }
            else { route_summary(&self.selected_provider, &self.connection_options()) };
        let editable = self.can_edit_dns();
        let open = !self.operation_busy && !self.active_transition();
        View {
            text: text.into(),
            phase, online, engaged, changing, can_cancel, power_enabled, power_name,
            power_tip: if profile_missing { "Connect as a Proton guest".into() } else { power_name.into() },
            profile_missing,
            state_tip: if online && self.dns_setup == DnsSetup::Failed && system_route {
                "The system resolver owns the default DNS route.".into() } else { String::new() },
            endpoint,
            endpoint_tip: if self.default_dns() { "DNS is configured by the VPN provider.".into() }
                else if self.dns_state.is_empty() { "Checking the active resolver".into() }
                else { format!("Active resolver: {active_dns}") },
            location: if online { self.connected_location() } else { String::new() },
            show_duration: online && self.connected_clock.is_some(),
            offline_lock_enabled: self.initialized && !self.operation_busy && self.intent == Intent::None && (online || !engaged),
            tor_enabled: self.initialized && !self.operation_busy && self.intent == Intent::None,
            providers_enabled: open,
            dns_editable: editable,
            custom_dns: self.custom_dns(),
            region_enabled: open && self.regions.len() > 1 && self.regions_protocol == self.protocol(),
            protocol_enabled: open,
            wireguard_setup_visible: self.selected_provider == "warp" && ready && !engaged,
            wireguard_setup_enabled: !self.operation_busy && !self.choosing_profile,
            tray_action: if can_cancel { "Cancel connection" } else if engaged { "Disconnect" } else { "Connect" },
            interval: if self.intent != Intent::None || (online && self.dns_setup == DnsSetup::Pending) || self.active_transition() {
                Duration::from_millis(250) } else if self.window_visible { Duration::from_secs(5) } else { Duration::from_secs(30) },
        }
    }

    /// Riseup reports its gateway's city; WireGuard and MASQUE report the exit
    /// country and the Cloudflare data center seen by the egress check.
    fn connected_location(&self) -> String {
        let provider = if self.active_provider.is_empty() { self.provider() } else { &self.active_provider };
        if provider.is_empty() { return String::new(); }
        let state = child(&self.latest, provider);
        let city = text(&state, "city");
        let via = match text(&state, "via").as_str() {
            "masque" => " · via Warp MASQUE", "stealth" => " · via Proton Stealth", "warp" => " · via Cloudflare WARP", "proton" => " · via Proton VPN", _ => "",
        };
        if !city.is_empty() { return format!("Location: {city}{via}"); }
        let code = text(&state, "country");
        let country = if code.is_empty() { String::new() } else { country_name(&code) };
        let colo = text(&state, "colo");
        if provider == "warp" && !colo.is_empty() {
            return if country.is_empty() { format!("Location: Cloudflare {colo}") } else { format!("Location: {country} · Cloudflare {colo}") };
        }
        if country.is_empty() { String::new() } else { format!("Location: {country}") }
    }

    fn duration_text(&self) -> String {
        let Some(clock) = self.connected_clock else { return String::new() };
        let seconds = self.connected_base + clock.elapsed().as_secs() as i64;
        format!("Connected for {:02}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60)
    }

    // ----- Actions -----

    pub fn error(&mut self, message: &str) {
        warn(message);
        let first = message.split('\n').next().unwrap_or("");
        self.notice = Some((first.chars().take(150).collect(), message.to_owned()));
    }

    fn background(&self, work: impl FnOnce() -> Object + Send + 'static, done: impl FnOnce(&mut App, Object) + Send + 'static) {
        let (sender, waker) = (self.jobs.0.clone(), self.waker.clone());
        std::thread::spawn(move || {
            let reply = work();
            let _ = sender.send(Box::new(move |app: &mut App| done(app, reply)));
            waker.wake();
        });
    }

    fn prompt(&mut self, title: &str, body: &str, action: Option<&str>, decline: &str, answer: impl FnOnce(&mut App, bool) + 'static) -> u64 {
        self.next_modal += 1;
        self.modals.push_back(Modal { title: title.into(), body: body.into(), action: action.map(Into::into),
            decline: decline.into(), progress: false, answer: Some(Box::new(answer)), id: self.next_modal });
        self.ctx.request_repaint();
        self.next_modal
    }

    pub fn tell(&mut self, title: &str, body: &str) { self.prompt(title, body, None, "Cancel", |_, _| {}); }

    #[cfg(windows)]
    fn progress(&mut self, title: &str, body: &str) -> u64 {
        self.next_modal += 1;
        self.modals.push_back(Modal { title: title.into(), body: body.into(), action: None, decline: String::new(),
            progress: true, answer: None, id: self.next_modal });
        self.next_modal
    }

    #[cfg(windows)]
    fn close_modal(&mut self, id: u64) { self.modals.retain(|m| m.id != id); }

    fn queue_refresh(&mut self) {
        if self.vpn_state == "connected" && !self.active_provider.is_empty() {
            self.reconnect_at = Some(Instant::now() + Duration::from_millis(250));
        }
    }

    fn refresh_connection(&mut self) {
        if self.operation_busy || self.choosing_profile || self.vpn_state != "connected" || self.active_provider.is_empty() { return; }
        if self.provider() == self.active_provider && self.connection_options() == self.active_options { return; }
        self.restart_after_disconnect = true;
        self.request_vpn(true);
    }

    pub fn select_provider(&mut self, id: &str) {
        if !VPN_PROVIDERS.contains(&id) && id != AUTO { return; }
        let changed = self.selected_provider != id;
        self.selected_provider = id.into();
        self.settings.set("provider", id);
        // Choosing Automatic compares again, also while connected elsewhere.
        if changed && id == AUTO { self.auto_pick = None; }
        if self.initialized {
            if id == "riseup" { self.refresh_regions(); }
            if id == "vpngate" { self.refresh_vpngate_regions(); }
            if id == "proton" { self.refresh_proton_regions(); }
            if id == AUTO { self.refresh_auto_regions(); }
            if self.active_provider.is_empty() {
                let state = state_of(&self.latest, self.provider());
                self.vpn_state = if !state.is_empty() { state } else if self.provider().is_empty() { "disconnected".into() } else { "unknown".into() };
            }
            if changed { self.queue_refresh(); }
        }
    }

    fn select_dns(&mut self, id: &str) {
        if !self.can_edit_dns() || id == self.dns_provider { return; }
        self.dns_provider = id.into();
        self.settings.set("dnsProfile", id);
        self.queue_refresh();
    }

    fn set_region(&mut self, index: usize) {
        if index == self.region_index { return; }
        self.region_index = index;
        if let Some((_, id)) = self.regions.get(index) { let id = id.clone(); self.settings.set("region", id); }
        self.queue_refresh();
    }

    fn set_protocol(&mut self, index: usize) {
        if index == self.protocol_index || index >= RISEUP_PROTOCOLS.len() { return; }
        self.protocol_index = index;
        self.settings.set("riseupProtocol", RISEUP_PROTOCOLS[index].0);
        self.tcp_fallback = false;
        self.refresh_regions();
        self.queue_refresh();
    }

    fn set_warp_protocol(&mut self, index: usize) {
        if index == self.warp_protocol_index || index >= WARP_PROTOCOLS.len() { return; }
        self.warp_protocol_index = index;
        self.settings.set("warpProtocol", WARP_PROTOCOLS[index].0);
        self.masque_fallback = false;
        self.queue_refresh();
    }

    fn set_proton_protocol(&mut self, index: usize) {
        if index == self.proton_protocol_index || index >= PROTON_PROTOCOLS.len() { return; }
        self.proton_protocol_index = index;
        self.settings.set("protonProtocol", PROTON_PROTOCOLS[index].0);
        self.stealth_fallback = false;
        self.queue_refresh();
    }

    fn set_dns_mode(&mut self, index: usize) {
        if index == self.dns_mode_index { return; }
        self.dns_mode_index = index;
        self.settings.set("dnsMode", self.dns_mode());
        self.queue_refresh();
    }

    fn set_dns_fallback(&mut self, enabled: bool) {
        self.dns_fallback = enabled;
        self.settings.set_flag("dnsFallback", enabled);
        self.queue_refresh();
    }

    fn set_vpngate_region(&mut self, index: usize) {
        if index == self.vpngate_region_index { return; }
        self.vpngate_region_index = index;
        if let Some((_, id)) = self.vpngate_regions.get(index) { let id = id.clone(); self.settings.set("vpngateRegion", id); }
        self.queue_refresh();
    }

    /// The selected Proton region id ("auto", or a 2-letter country code).
    fn proton_region(&self) -> String {
        self.auto_pick_region().unwrap_or_else(|| self.proton_regions.get(self.proton_region_index).map_or_else(
            || self.settings.text("protonRegion", "auto"), |r| r.1.clone()))
    }

    /// Automatic's region setting ("auto", or a 2-letter country code).
    fn auto_region(&self) -> String {
        self.auto_regions.get(self.auto_region_index).filter(|_| self.auto_regions.len() > 1)
            .map_or_else(|| self.settings.text("autoRegion", "auto"), |r| r.1.clone())
    }

    fn set_auto_region(&mut self, index: usize) {
        if index == self.auto_region_index { return; }
        self.auto_region_index = index;
        if let Some((_, id)) = self.auto_regions.get(index) { let id = id.clone(); self.settings.set("autoRegion", id); }
        self.auto_pick = None;
        self.queue_refresh();
    }

    fn set_auto_protocol(&mut self, index: usize) {
        if index == self.auto_protocol_index || index >= AUTO_PROTOCOLS.len() { return; }
        self.auto_protocol_index = index;
        self.settings.set("autoProtocol", AUTO_PROTOCOLS[index].0);
        self.auto_pick = None;
        self.queue_refresh();
    }

    /// While Automatic is selected and disconnected, compare in the
    /// background every 100 s. Round trips stay cached for 120 s (see
    /// `core/src/fastest.rs`), so a connect then picks without timing anything.
    fn warm_automatic(&mut self) {
        if !self.auto() || self.smoke || self.operation_busy || self.intent != Intent::None || active(&self.vpn_state)
            || self.auto_warmed.is_some_and(|at| at.elapsed() < Duration::from_secs(100)) { return; }
        self.auto_warmed = Some(Instant::now());
        let (region, protocol) = (self.auto_region(), AUTO_PROTOCOLS[self.auto_protocol_index].0);
        self.background(move || invoke("auto_pick", &region, protocol), |_, _| {});
    }

    /// Compare the providers, then connect to the fastest (see `finished`).
    fn pick_automatic(&mut self) {
        let region = self.auto_region();
        let mut request = AUTO_PROTOCOLS[self.auto_protocol_index].0.to_owned();
        if !self.auto_failed.is_empty() { request.push_str(&format!(" skip={}", self.auto_failed.join(","))); }
        self.picking = true;
        self.run("auto_pick", &region, &request);
    }

    /// Takes Automatic's choice: the provider then connects as it would on its
    /// own page, with the chosen region and protocol and no fallback yet.
    pub(crate) fn apply_pick(&mut self, pick: AutoPick) {
        self.tcp_fallback = false;
        self.masque_fallback = false;
        self.stealth_fallback = false;
        self.proton_retries = 0;
        self.proton_dns_retried = false;
        let state = state_of(&self.latest, &pick.provider);
        self.auto_pick = Some(pick);
        if self.active_provider.is_empty() { self.vpn_state = if state.is_empty() { "disconnected".into() } else { state }; }
    }

    /// Connects to the provider Automatic chose: Proton and WARP first set up
    /// their WireGuard profile, as a connect from their own page does.
    fn begin_connect(&mut self) {
        if self.using_masque() { self.request_vpn(false); return; }
        if self.provider() == "proton" { self.start_proton_guest(); return; }
        if self.provider() == "warp" && self.vpn_state == "needs_setup" {
            self.enrolling_warp = true;
            self.run("warp_enroll", "", "");
            return;
        }
        self.request_vpn(false);
    }

    /// The countries any provider serves, for Automatic's region menu. Asking
    /// also warms a Proton guest session, so Proton is compared on connect.
    fn refresh_auto_regions(&mut self) {
        if !self.auto() || self.smoke || self.auto_regions_requested ||
            self.auto_regions_refreshed.is_some_and(|t| t.elapsed() < Duration::from_secs(300)) { return; }
        self.auto_regions_requested = true;
        self.background(|| invoke("auto_regions", "", ""), |app, reply| {
            app.auto_regions_requested = false;
            app.auto_regions_refreshed = Some(Instant::now());
            if !flag(&reply, "ok") { warn(&format!("Automatic regions: {}", text(&reply, "message"))); return; }
            let previous = app.settings.text("autoRegion", "");
            app.auto_regions = vec![("Automatic".into(), "auto".into())];
            app.auto_region_index = 0;
            for entry in reply.get("regions").and_then(Value::as_array).into_iter().flatten() {
                let Some(item) = entry.as_object() else { continue };
                let id = text(item, "id");
                app.auto_regions.push((text(item, "name"), id.clone()));
                if id == previous { app.auto_region_index = app.auto_regions.len() - 1; }
            }
        });
    }

    /// Start a Proton guest enrollment for the selected region. Each connect
    /// re-enrolls, so the region takes effect without a saved profile.
    fn start_proton_guest(&mut self) { self.enroll_proton(false); }

    /// Enroll again on a different server, after the last one failed.
    fn start_proton_on_another_server(&mut self) { self.enroll_proton(true); }

    fn enroll_proton(&mut self, another: bool) {
        self.enrolling_warp = true;
        let region = self.proton_region();
        let transport = if self.using_stealth() { "stealth" } else { "wireguard" };
        let transport = if another { format!("{transport} another") } else { transport.to_owned() };
        self.run("proton_enroll", &region, &transport);
    }

    fn set_proton_region(&mut self, index: usize) {
        if index == self.proton_region_index { return; }
        self.proton_region_index = index;
        if let Some((_, id)) = self.proton_regions.get(index) { let id = id.clone(); self.settings.set("protonRegion", id); }
        // Re-enroll into the new region when Proton is already connected.
        if self.active_provider == "proton" && active(&self.vpn_state) && !self.operation_busy {
            self.restart_after_disconnect = true;
            self.request_vpn(true);
        } else {
            self.queue_refresh();
        }
    }

    fn set_vpngate_protocol(&mut self, index: usize) {
        if index == self.vpngate_protocol_index || index >= VPNGATE_PROTOCOLS.len() { return; }
        self.vpngate_protocol_index = index;
        self.settings.set("vpngateProtocol", VPNGATE_PROTOCOLS[index].0);
        self.queue_refresh();
    }

    fn set_route(&mut self, index: usize) {
        let slot = self.route_slot(&self.selected_provider);
        if index == self.route_index[slot] || index >= ROUTES.len() || !self.route_usable(index) { return; }
        self.route_index[slot] = index;
        self.settings.set(&format!("{}Route", self.selected_provider), ROUTES[index].0);
        self.tcp_fallback = false;
        self.masque_fallback = false;
        self.stealth_fallback = false;
        self.queue_refresh();
    }

    /// The countries VPN Gate lists servers in, from the service's copy of its list.
    fn refresh_vpngate_regions(&mut self) {
        if self.selected_provider != "vpngate" || self.smoke || self.vpngate_regions_requested ||
            self.vpngate_regions_refreshed.is_some_and(|t| t.elapsed() < Duration::from_secs(300)) { return; }
        self.vpngate_regions_requested = true;
        self.background(|| invoke("vpngate_regions", "", ""), |app, reply| {
            app.vpngate_regions_requested = false;
            app.vpngate_regions_refreshed = Some(Instant::now());
            if !flag(&reply, "ok") { warn(&format!("VPN Gate countries: {}", text(&reply, "message"))); return; }
            let previous = app.settings.text("vpngateRegion", "");
            app.vpngate_regions = vec![("Automatic".into(), "auto".into())];
            app.vpngate_region_index = 0;
            for entry in reply.get("regions").and_then(Value::as_array).into_iter().flatten() {
                let Some(item) = entry.as_object() else { continue };
                let id = text(item, "id");
                app.vpngate_regions.push((text(item, "name"), id.clone()));
                if id == previous { app.vpngate_region_index = app.vpngate_regions.len() - 1; }
            }
        });
    }

    /// The countries Proton offers free guest servers in. Fetching the list
    /// opens a short-lived guest session, so it is cached for 30 minutes.
    fn refresh_proton_regions(&mut self) {
        if self.selected_provider != "proton" || self.smoke || self.proton_regions_requested ||
            self.proton_regions_refreshed.is_some_and(|t| t.elapsed() < Duration::from_secs(1800)) { return; }
        self.proton_regions_requested = true;
        self.background(|| invoke("proton_regions", "", ""), |app, reply| {
            app.proton_regions_requested = false;
            app.proton_regions_refreshed = Some(Instant::now());
            if !flag(&reply, "ok") { warn(&format!("Proton regions: {}", text(&reply, "message"))); return; }
            let previous = app.settings.text("protonRegion", "");
            app.proton_regions = vec![("Automatic".into(), "auto".into())];
            app.proton_region_index = 0;
            for entry in reply.get("regions").and_then(Value::as_array).into_iter().flatten() {
                let Some(item) = entry.as_object() else { continue };
                let id = text(item, "id");
                app.proton_regions.push((text(item, "name"), id.clone()));
                if id == previous { app.proton_region_index = app.proton_regions.len() - 1; }
            }
        });
    }

    fn refresh_regions(&mut self) {
        if self.selected_provider != "riseup" || self.smoke { return; }
        let transport = self.protocol().to_owned();
        if !self.regions_requested.is_empty() || (self.regions_protocol == transport &&
            self.regions_refreshed.is_some_and(|t| t.elapsed() < Duration::from_secs(300))) { return; }
        self.regions_requested = transport.clone();
        let request = transport.clone();
        self.background(move || invoke("riseup_regions", &request, ""), move |app, reply| {
            app.regions_requested.clear();
            if transport != app.protocol() { app.refresh_regions(); return; }
            if !flag(&reply, "ok") {
                app.region_tip = text(&reply, "message");
                if app.regions_protocol == transport { app.regions_refreshed = Some(Instant::now()); }
                return;
            }
            let previous = app.settings.text("region", "");
            app.regions = vec![("Automatic".into(), "auto".into())];
            app.region_index = 0;
            for entry in reply.get("regions").and_then(Value::as_array).into_iter().flatten() {
                let Some(item) = entry.as_object() else { continue };
                let id = text(item, "id");
                app.regions.push((text(item, "name"), id.clone()));
                if id == previous { app.region_index = app.regions.len() - 1; }
            }
            if app.region_index > 0 { let id = app.regions[app.region_index].1.clone(); app.settings.set("region", id); }
            app.regions_protocol = transport;
            app.regions_refreshed = Some(Instant::now());
            app.region_tip = "Regions advertised by Riseup for the selected protocol.".into();
        });
    }

    fn poll(&mut self) {
        if self.smoke || self.polling || (self.operation_busy && self.intent != Intent::None) { return; }
        if self.window_visible && self.tab == 1 {
            self.refresh_regions(); self.refresh_vpngate_regions(); self.refresh_proton_regions(); self.refresh_auto_regions();
        }
        self.warm_automatic();
        self.polling = true;
        let epoch = self.generation;
        self.background(|| invoke("snapshot", "", ""), move |app, reply| app.snapshot(epoch, reply));
    }

    fn snapshot(&mut self, epoch: u64, reply: Object) {
        self.polling = false;
        if epoch != self.generation { self.poll_at = Some(Instant::now()); return; }
        if !flag(&reply, "ok") { self.error(&text(&reply, "message")); return; }
        self.latest = reply.clone();
        self.dns_state = child(&reply, "dns");
        self.offline_lock = flag(&reply, "offline_lock") || flag(&reply, "firewall_armed");
        self.tor_setup = reply.get("tor_setup").and_then(Value::as_bool).unwrap_or(true);
        self.firewall_armed = flag(&reply, "firewall_armed");
        if !self.initialized && !active(&state_of(&self.latest, self.provider())) {
            if let Some(provider) = VPN_PROVIDERS.iter().find(|p| active(&state_of(&self.latest, p))) {
                // Already connected at startup: Automatic keeps that provider
                // until the next connect compares again.
                if self.auto() { self.auto_pick = Some(AutoPick { provider: (*provider).into(), region: "auto".into(), protocol: "auto".into() }); }
                else { self.select_provider(provider); }
            }
        }
        let connected = VPN_PROVIDERS.iter().find(|p| state_of(&reply, p) == "connected").map(|p| p.to_string()).unwrap_or_default();
        if connected != self.active_provider {
            self.active_provider = connected;
            self.active_options = self.connection_options();
        }
        let provider = if self.active_provider.is_empty() { self.provider().to_owned() } else { self.active_provider.clone() };
        let snapshot = child(&reply, &provider);
        let next = {
            let s = text(&snapshot, "state");
            // Automatic before it has compared: nothing of its own is connected.
            if !s.is_empty() { s } else if provider.is_empty() { "disconnected".to_owned() } else { "unknown".to_owned() }
        };
        if next == "connected" {
            self.connected_base = snapshot.get("connected_seconds").and_then(Value::as_i64).unwrap_or(0);
            self.connected_clock = Some(Instant::now());
        } else { self.connected_clock = None; }
        let first_online = next == "connected" && self.vpn_state != next;
        self.initialized = true;
        if next != self.vpn_state {
            info(&format!("VPN state: {} {next} {}", self.selected_provider, text(&child(&reply, &provider), "message")));
        }
        self.vpn_state = next.clone();
        if next != "connected" {
            if self.intent != Intent::Connect { self.dns_setup = DnsSetup::Pending; }
        } else if self.default_dns() || self.dns_matches_selection() {
            if self.dns_setup == DnsSetup::Failed && self.notice.as_ref().is_some_and(|n| n.1.starts_with("Encrypted DNS setup failed:")) {
                self.notice = None;
                info("Encrypted DNS recovered.");
            }
            self.dns_setup = DnsSetup::Confirmed;
        } else if self.dns_setup == DnsSetup::Confirmed || first_online { self.dns_setup = DnsSetup::Failed; }
        if self.auto_connect_pending && !self.operation_busy && self.intent == Intent::None && next != "unknown" {
            self.auto_connect_pending = false;
            if next == "disconnected" {
                self.toggle_vpn(false);
                self.auto_connecting = self.operation_busy && self.intent == Intent::Connect;
            }
        }
    }

    fn run(&mut self, action: &str, a: &str, b: &str) {
        if self.operation_busy { return; }
        if action == "connect" || action == "auto_pick" || action.starts_with("warp_enroll") || action.starts_with("proton_enroll") { invoke("reset_cancel", "", ""); }
        self.operation_busy = true;
        self.generation += 1;
        self.notice = None;
        info(&format!("Request: {action} {a} {}", if action == "wireguard_import" { "" } else { b }));
        let started = Instant::now();
        let (action, a, b) = (action.to_owned(), a.to_owned(), b.to_owned());
        let (work_action, work_a, work_b) = (action.clone(), a.clone(), b.clone());
        self.background(move || invoke(&work_action, &work_a, &work_b), move |app, reply| app.finished(&action, &a, &b, started, reply));
    }

    fn finished(&mut self, action: &str, a: &str, b: &str, started: Instant, reply: Object) {
        self.operation_busy = false;
        self.generation += 1;
        if action.starts_with("warp_enroll") || action.starts_with("proton_enroll") { self.enrolling_warp = false; }
        if action == "auto_pick" { self.picking = false; }
        let message = text(&reply, "message");
        let ok = flag(&reply, "ok");
        if self.cancelling {
            self.cancelling = false;
            if action == "connect" && ok { self.request_vpn(true); return; }
            self.intent = Intent::None;
            info(&format!("Connection cancellation finished: {message}"));
            self.poll();
            return;
        }
        if !ok {
            warn(&format!("{action} failed after {} ms", started.elapsed().as_millis()));
            self.intent = Intent::None;
            self.restart_after_disconnect = false;
            if action == "connect" && self.fall_back(a, b, &message) { return; }
            if self.auto_retry(action, a) { return; }
            // At login the network can come up after the app. Retry a few times before reporting it.
            if action == "connect" && std::mem::take(&mut self.auto_connecting) && self.auto_connect_retries < 4 {
                self.auto_connect_retries += 1;
                let delay = 15 * u64::from(self.auto_connect_retries);
                info(&format!("Auto-connect failed; retrying in {delay} s: {message}"));
                self.auto_connect_retry_at = Some(Instant::now() + Duration::from_secs(delay));
                self.poll();
                return;
            }
            self.error(&format!("{action}: {message}"));
        } else {
            if action.starts_with("warp_enroll") || action.starts_with("proton_enroll") || (action == "wireguard_import" && a == "warp") {
                self.toggle_vpn(true);
                return;
            }
            if action == "auto_pick" {
                let pick = AutoPick { provider: text(&reply, "provider"), region: text(&reply, "region"), protocol: text(&reply, "protocol") };
                info(&format!("Automatic chose {} (region {}, protocol {}) in {} ms", pick.provider, pick.region, pick.protocol, started.elapsed().as_millis()));
                self.intent = Intent::None;
                if !VPN_PROVIDERS.contains(&pick.provider.as_str()) {
                    self.error("Automatic did not choose a known provider.");
                    self.poll();
                    return;
                }
                self.apply_pick(pick);
                self.begin_connect();
                return;
            }
            info(&format!("{action} succeeded in {} ms: {message}", started.elapsed().as_millis()));
            if action == "connect" {
                let dns_error = text(&reply, "dns_error");
                self.dns_setup = if dns_error.is_empty() { DnsSetup::Confirmed } else { DnsSetup::Failed };
                self.firewall_armed = self.offline_lock;
                self.intent = Intent::None;
                self.vpn_state = "connected".into();
                self.proton_retries = 0;
                self.proton_dns_retried = false;
                self.active_provider = a.into();
                self.active_options = b.into();
                self.connected_base = 0;
                self.connected_clock = Some(Instant::now());
                if !dns_error.is_empty() { self.error(&dns_error); }
            }
            if action == "disconnect" {
                self.intent = Intent::None;
                self.vpn_state = "disconnected".into();
                self.latest.insert(a.into(), state_object("disconnected"));
                self.active_provider.clear();
                self.connected_clock = None;
                self.firewall_armed = self.offline_lock;
                if std::mem::take(&mut self.restart_after_disconnect) {
                    if self.auto() && self.auto_pick.is_none() {
                        self.auto_failed.clear();
                        self.intent = Intent::Connect;
                        self.pick_automatic();
                    } else if self.provider() == "warp" && !self.using_masque() && state_of(&self.latest, "warp") == "needs_setup" {
                        self.enrolling_warp = true;
                        self.run("warp_enroll", "", "");
                    } else if self.provider() == "proton" {
                        self.start_proton_guest();
                    } else { self.request_vpn(false); }
                    return;
                }
            }
        }
        if action == "wireguard_import" && ok && !self.active_provider.is_empty() {
            self.active_options.clear();
            if a != self.active_provider { self.latest.insert(a.into(), state_object("disconnected")); }
            self.queue_refresh();
        }
        self.poll();
    }

    /// Retries a failed connect over the fallback transport. Returns true when it handled the failure.
    fn fall_back(&mut self, provider: &str, options: &str, message: &str) -> bool {
        let transport = options.split('/').nth(1).unwrap_or("");
        if provider == "riseup" && transport == "udp" && message.starts_with("OpenVPN") && self.automatic_fallback(provider) {
            // Automatic already compared WARP, so it moves on to TCP without asking.
            if !self.auto() && !self.settings.flag("riseupUdpAsked", false) {
                self.settings.set_flag("riseupUdpAsked", true);
                self.choosing_profile = true;
                let message = message.to_owned();
                self.prompt("UDP is blocked",
                    "This network blocks the UDP connection to Riseup VPN. Use Cloudflare WARP with MASQUE instead? It's faster and more secure.",
                    Some("Use Cloudflare MASQUE"), "Keep Riseup", move |app, masque| {
                        app.choosing_profile = false;
                        if masque {
                            app.set_warp_protocol(WARP_PROTOCOLS.iter().position(|p| p.0 == "masque").unwrap_or(0));
                            app.select_provider("warp");
                            app.request_vpn(false);
                        } else if !app.riseup_tcp_fallback() {
                            app.error(&format!("connect: {message}"));
                        }
                    });
                return true;
            }
            return self.riseup_tcp_fallback();
        }
        // Automatic retries Proton over Stealth when WireGuard does not get
        // through this network, once, before trying other servers.
        if provider == "proton" && transport == "wireguard" && !self.stealth_fallback && self.automatic_fallback(provider)
            && (message.contains("egress") || message.contains("handshake")) {
            if self.provider() != provider { return false; }
            info("Proton WireGuard failed; retrying over Stealth");
            self.stealth_fallback = true;
            self.start_proton_guest();
            return true;
        }
        // A Proton free server can be up but fail the egress check, or its
        // local agent can stay silent in this tunnel. Re-enroll a few times,
        // which picks another server, before giving up.
        if provider == "proton" && (message.contains("egress") || message.contains("handshake")
            || message.contains("local agent")) {
            if self.provider() != provider || self.proton_retries >= 3 { return false; }
            self.proton_retries += 1;
            info(&format!("Proton server failed the connectivity check; trying another ({}/3)", self.proton_retries));
            self.start_proton_on_another_server();
            return true;
        }
        // Encrypted DNS can fail on one Proton server (a far or busy one) and
        // work on the next, so try one other server before giving up.
        if provider == "proton" && message.contains("so your DNS lookups stay private") {
            if self.provider() != provider { return false; }
            // Give up after one other server; the next connect may retry again.
            if std::mem::take(&mut self.proton_dns_retried) { return false; }
            self.proton_dns_retried = true;
            info("Encrypted DNS failed on this Proton server; trying another");
            self.start_proton_on_another_server();
            return true;
        }
        if provider == "warp" && transport == "wireguard" && (message.contains("handshake") || message.contains("egress")) {
            if !self.automatic_fallback(provider) { return false; }
            info("WARP WireGuard failed; retrying over MASQUE");
            self.masque_fallback = true;
            if self.provider() != provider { return false; }
            self.request_vpn(false);
            return true;
        }
        false
    }

    /// Under Automatic, a provider that failed to connect is left out and the
    /// providers are compared again, up to three providers per connect.
    fn auto_retry(&mut self, action: &str, a: &str) -> bool {
        if !self.auto() || !matches!(action, "connect" | "warp_enroll" | "proton_enroll") { return false; }
        let failed = if action == "connect" { a.to_owned() } else { self.provider().to_owned() };
        if failed.is_empty() || self.auto_failed.contains(&failed) || self.auto_failed.len() >= 2 { return false; }
        info(&format!("Automatic: {failed} failed to connect; comparing the other providers"));
        self.auto_failed.push(failed);
        self.intent = Intent::Connect;
        self.pick_automatic();
        true
    }

    fn riseup_tcp_fallback(&mut self) -> bool {
        if !self.automatic_fallback("riseup") { return false; }
        info("Riseup UDP failed; retrying over TCP");
        self.tcp_fallback = true;
        if self.provider() != "riseup" { return false; }
        self.request_vpn(false);
        true
    }

    fn choose_wireguard_profile(&mut self) {
        if self.operation_busy || self.choosing_profile || !self.using_wireguard() || self.active_transition() { return; }
        self.choosing_profile = true;
        let provider = self.selected_provider.clone();
        let title = format!("{} setup", provider_title(&provider));
        let (sender, waker) = (self.jobs.0.clone(), self.waker.clone());
        std::thread::spawn(move || {
            let path = rfd::FileDialog::new().set_title(title).add_filter("WireGuard profiles", &["conf"]).pick_file();
            let _ = sender.send(Box::new(move |app: &mut App| {
                app.choosing_profile = false;
                if let Some(path) = path { app.run("wireguard_import", &provider, &path.to_string_lossy()); }
            }));
            waker.wake();
        });
    }

    fn request_vpn(&mut self, down: bool) {
        self.intent = if down { Intent::Disconnect } else { Intent::Connect };
        self.dns_setup = DnsSetup::Pending;
        if down { self.reconnect_at = None; }
        let provider = if down && !self.active_provider.is_empty() { self.active_provider.clone() } else { self.provider().to_owned() };
        let options = if down { String::new() } else { self.connection_options() };
        self.run(if down { "disconnect" } else { "connect" }, &provider, &options);
    }

    pub fn toggle_vpn(&mut self, profile_saved: bool) {
        if self.operation_busy && (self.intent == Intent::Connect || self.enrolling_warp) && !self.cancelling {
            self.cancelling = true;
            invoke("cancel_connect", "", "");
            return;
        }
        if self.operation_busy || self.choosing_profile || (!profile_saved && !self.view().power_enabled) { return; }
        self.auto_connect_pending = false;
        self.auto_connecting = false;
        self.auto_connect_retry_at = None;
        let down = active(&self.vpn_state) || self.intent == Intent::Connect;
        // Automatic compares the providers again on every connect.
        if !down && self.auto() && !profile_saved {
            self.auto_failed.clear();
            self.intent = Intent::Connect;
            self.pick_automatic();
            return;
        }
        // Warp MASQUE needs no setup here: the service registers it on first use.
        if !down && self.using_masque() { self.request_vpn(false); return; }
        // Proton re-enrolls on every connect, so the region takes effect and the
        // guest certificate stays fresh, rather than reusing a saved profile.
        if !down && self.provider() == "proton" && !profile_saved {
            self.start_proton_guest();
            return;
        }
        if !down && self.using_wireguard() && self.vpn_state == "needs_setup" && !profile_saved {
            if self.provider() == "warp" {
                self.enrolling_warp = true;
                self.run("warp_enroll", "", "");
            } else { self.set_tab(1); }
            return;
        }
        self.request_vpn(down);
    }

    fn cancel_auto_connect(&mut self) {
        self.auto_connect_pending = false;
        self.auto_connecting = false;
        self.auto_connect_retry_at = None;
    }

    fn set_tab(&mut self, index: usize) {
        if index == self.tab { return; }
        let forward = index > self.tab;
        self.tab = index;
        widgets::restart(&self.ctx, Id::unique("page-offset"), if forward { 15.0 } else { -15.0 }, 0.0);
        widgets::restart(&self.ctx, Id::unique("title-fade"), 0.45, 1.0);
        self.ctx.data_mut(|d| d.remove_by_type::<bool>());
        if index == 1 { self.refresh_regions(); }
    }

    // ----- Updates -----

    fn auto_update_tick(&mut self) {
        #[cfg(windows)]
        if self.updating { return; }
        if !self.auto_update || !self.updates_enabled { return; }
        if self.update_checked.is_none_or(|t| t.elapsed() > Duration::from_secs(6 * 60 * 60)) { self.check_updates(false); }
    }

    fn check_updates(&mut self, manual: bool) {
        self.update_checked = Some(Instant::now());
        self.updates_enabled = false;
        self.updates_label = "Checking…".into();
        self.background(|| invoke("check_updates", "", ""), move |app, reply| {
            app.updates_enabled = true;
            app.updates_label = "Check for updates".into();
            let release = text(&reply, "mustela");
            let version = release.strip_prefix('v').and_then(parse_version)
                .filter(|v| v.iter().all(|part| *part < 1_000_000_000));
            let Some(version) = version else {
                if manual {
                    let message = text(&reply, "message");
                    app.error(if message.is_empty() { "The release check is unavailable." } else { &message });
                }
                return;
            };
            if Some(version) <= parse_version(VERSION) {
                if manual { app.tell("Up to date", "You’re running the latest version of Mustela VPN."); }
                return;
            }
            app.offer_update(release, manual);
        });
    }

    #[cfg(windows)]
    fn offer_update(&mut self, release: String, manual: bool) {
        // Asked automatically once per release; Check for updates always asks.
        if !manual && self.settings.string("declinedUpdate") == Some(release.as_str()) {
            self.updates_label = "Update available".into();
            return;
        }
        if self.updating { return; }
        let body = format!("Mustela VPN {} is available. You have {VERSION}.\n\nDownload and install it now? The VPN disconnects while it updates.", &release[1..]);
        self.prompt("Update available", &body, Some("Update"), "Cancel", move |app, accepted| {
            if !accepted {
                app.settings.set("declinedUpdate", release);
                app.updates_label = "Update available".into();
                return;
            }
            app.install_update(release);
        });
    }

    #[cfg(windows)]
    fn install_update(&mut self, release: String) {
        self.updating = true;
        let progress = self.progress("Updating Mustela VPN", &format!("Downloading Mustela VPN {}…", &release[1..]));
        self.background(move || invoke("download_update", &release, "windows"), move |app, reply| {
            app.close_modal(progress);
            app.updating = false;
            let path = text(&reply, "path");
            if !flag(&reply, "ok") || path.is_empty() {
                let message = text(&reply, "message");
                app.error(if message.is_empty() { "The update could not be downloaded." } else { &message });
                return;
            }
            let Some(dir) = crate::diagnostics::data_directory() else { return };
            let source = PathBuf::from(&path);
            let installer = dir.join(source.file_name().unwrap_or_default());
            if !platform::save_update(&source, &installer, None) {
                app.error(&format!("Could not save the update to {}.", installer.display()));
                return;
            }
            if !platform::run_installer(&installer) {
                app.error("The update was downloaded but not started. Approve the administrator prompt to install it.");
                return;
            }
            app.quit();
        });
    }

    #[cfg(not(windows))]
    fn offer_update(&mut self, release: String, manual: bool) {
        // Asked automatically once per release; Check for updates always asks.
        if !manual && self.settings.string("declinedUpdate") == Some(release.as_str()) {
            self.updates_label = "Update available".into();
            return;
        }
        let image = platform::app_image();
        let body = if image.is_empty() {
            format!("Mustela VPN {} is available. You have {VERSION}.\n\nDownload it now?", &release[1..])
        } else {
            format!("Mustela VPN {} is available. You have {VERSION}.\n\nUpdate now? The AppImage keeps its name and location, \
                and the VPN disconnects while the service updates.", &release[1..])
        };
        self.prompt("Update available", &body, Some(if image.is_empty() { "Download" } else { "Update" }), "Cancel",
            move |app, accepted| {
                if accepted { app.download_app_image(release); return; }
                app.settings.set("declinedUpdate", release);
                app.updates_label = "Update available".into();
            });
    }

    #[cfg(not(windows))]
    fn download_app_image(&mut self, release: String) {
        let image = platform::app_image();
        if !image.is_empty() {
            match std::fs::canonicalize(&image) {
                Ok(destination) => self.download_to(release, destination, true),
                Err(_) => self.error("The installed AppImage could not be found."),
            }
            return;
        }
        let filename = format!("MustelaVPN-{release}-x86_64.AppImage");
        let (sender, waker) = (self.jobs.0.clone(), self.waker.clone());
        std::thread::spawn(move || {
            let mut dialog = rfd::FileDialog::new().set_title("Save Mustela VPN update").set_file_name(&filename)
                .add_filter("AppImage", &["AppImage"]);
            if let Some(home) = std::env::var_os("HOME") { dialog = dialog.set_directory(PathBuf::from(home).join("Downloads")); }
            let destination = dialog.save_file();
            let _ = sender.send(Box::new(move |app: &mut App| {
                if let Some(destination) = destination { app.download_to(release, destination, false); }
            }));
            waker.wake();
        });
    }

    #[cfg(not(windows))]
    fn download_to(&mut self, release: String, destination: PathBuf, replace: bool) {
        let image = platform::app_image();
        let metadata = |path: &str| std::fs::metadata(path).ok().map(|m| (m.len(), m.modified().ok()));
        let previous = metadata(&image);
        let mode = if replace { platform::file_mode(&destination) } else { Some(0o700) };
        self.updates_enabled = false;
        self.updates_label = "Downloading…".into();
        self.background(move || invoke("download_update", &release, "appimage"), move |app, reply| {
            app.updates_enabled = true;
            app.updates_label = "Check for updates".into();
            if !flag(&reply, "ok") { app.error(&text(&reply, "message")); return; }
            if replace && (std::fs::canonicalize(&image).ok() != Some(destination.clone()) || metadata(&image) != previous) {
                app.error("The installed AppImage changed during the download.");
                return;
            }
            if !platform::save_update(&PathBuf::from(text(&reply, "path")), &destination, mode) {
                app.error(&format!("Could not save the update to {}.", destination.display()));
                return;
            }
            if !replace {
                app.tell("Update ready", &format!("Open the AppImage to install or update the system service.\n\n{}", destination.display()));
                return;
            }
            app.prompt("Update ready", "Mustela VPN was updated. Restart it now to finish? The VPN service updates itself after the restart.",
                Some("Restart now"), "Later", move |app, restart| {
                    if !restart { return; }
                    // The new copy updates the service without asking again.
                    if platform::restart_app_image(&destination) { app.quit(); }
                    else { app.error("Could not restart Mustela VPN. Quit and reopen it to finish the update."); }
                });
        });
    }

    // ----- Window -----

    fn open_logs(&mut self) {
        let contents = self.log_path.as_ref().ok_or_else(|| "no log file".to_owned()).and_then(|path| {
            use std::io::{Read, Seek, SeekFrom};
            let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
            const TAIL: u64 = 256 * 1024;
            let size = file.metadata().map(|m| m.len()).unwrap_or(0);
            let mut skip_line = false;
            if size > TAIL { file.seek(SeekFrom::Start(size - TAIL)).map_err(|e| e.to_string())?; skip_line = true; }
            let mut bytes = Vec::new();
            file.take(TAIL).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
            let mut text = String::from_utf8_lossy(&bytes).into_owned();
            if skip_line { text = text.split_once('\n').map(|(_, rest)| rest.to_owned()).unwrap_or_default(); }
            Ok(text)
        });
        match contents {
            Ok(text) => { self.logs = Some(text); self.show_window(); }
            Err(e) => self.error(&format!("Could not read the application log: {e}")),
        }
    }

    fn show_window(&mut self) {
        self.window_visible = true;
        // Without a window, `run_windowless` returns and main.rs opens one.
        if self.windowless { self.waker.wake(); return; }
        self.ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        self.ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        self.ctx.send_viewport_cmd(ViewportCommand::Focus);
    }

    fn hide_window(&mut self) {
        self.window_visible = false;
        // Wayland cannot hide a window, so it is closed, and main.rs keeps the app running in the tray
        // and opens a new window when it is wanted again.
        if platform::wayland_window() {
            self.closing_window = true;
            self.ctx.send_viewport_cmd(ViewportCommand::Close);
        } else {
            self.ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }
    }

    pub fn quit(&mut self) {
        self.quitting = true;
        if self.windowless { self.waker.wake(); } else { self.ctx.send_viewport_cmd(ViewportCommand::Close); }
    }

    pub fn window_wanted(&self) -> bool { self.window_visible }
    pub fn quitting(&self) -> bool { self.quitting }
    /// Whether the last window closed to go to the tray rather than to quit.
    pub fn closed_to_tray(&self) -> bool { self.closing_window && !self.quitting }

    /// Moves the app to a new window's context: textures, fonts and style belong to one context.
    pub fn attach(&mut self, ctx: &egui::Context) {
        (self.palette, self.images) = prepare_context(ctx);
        self.ctx = ctx.clone();
        self.waker.set_context(Some(ctx.clone()));
        self.closing_window = false;
    }

    /// Runs the app in the tray with no window until one is wanted or the app quits.
    pub fn run_windowless(&mut self) {
        self.windowless = true;
        self.waker.set_context(None);
        while !self.window_visible && !self.quitting {
            self.tick();
            self.waker.wait(self.next_tick);
        }
        self.windowless = false;
    }

    /// Timers, background results and tray clicks. Runs even while the window is hidden.
    pub fn tick(&mut self) {
        while let Ok(job) = self.jobs.1.try_recv() { job(self); }
        if !self.windowless { self.window_tick(); }
        let events = self.tray.as_ref().map(Tray::poll).unwrap_or_default();
        for event in events {
            match event {
                tray::Event::Activate if self.window_visible => self.hide_window(),
                tray::Event::Activate | tray::Event::Open => { self.show_window(); self.poll(); }
                tray::Event::Toggle => self.toggle_vpn(false),
                tray::Event::Logs => self.open_logs(),
                tray::Event::Quit => self.quit(),
            }
        }
        self.background_tick();
    }

    /// The part of `tick` that reads the window's input.
    fn window_tick(&mut self) {
        // eframe makes the window visible once its first frame is painted, so hide it again right after.
        if self.hide_after_first_frame {
            if self.ctx.cumulative_pass_nr() > 0 {
                self.hide_after_first_frame = false;
                if !self.window_visible { self.hide_window(); }
            } else { self.ctx.request_repaint(); }
        }
        // The window came back without the tray, for example from the taskbar.
        if self.ctx.input(|i| i.events.contains(&egui::Event::WindowFocused(true))) { self.window_visible = true; }
        if self.ctx.input(|i| i.viewport().close_requested()) && !self.quitting && !self.closing_window {
            // Clicking the close button or pressing Alt+F4 focuses the window first, so a close request for a window
            // in the tray or in the background comes from the system: the desktop ending the session (on Wayland,
            // KWin closes every window at logout and reboot, then lists the ones that stayed open), an installer, or
            // taskkill. Quit instead of blocking it. The service keeps the tunnel and kill switch as they are.
            let from_user = self.window_visible && self.ctx.input(|i| i.viewport().focused) != Some(false);
            if self.close_to_tray && self.tray.is_some() && from_user {
                self.ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                self.hide_window();
            } else {
                info("Closing on a window close request");
                self.quitting = true;
            }
        }
    }

    /// Timers and polling, with or without a window.
    fn background_tick(&mut self) {
        if self.smoke { return; }
        let now = Instant::now();
        if self.startup_at.is_some_and(|t| now >= t) {
            self.startup_at = None;
            self.run("startup", "", "");
            self.refresh_regions();
        }
        if self.reconnect_at.is_some_and(|t| now >= t) { self.reconnect_at = None; self.refresh_connection(); }
        if self.auto_connect_retry_at.is_some_and(|t| now >= t) {
            self.auto_connect_retry_at = None;
            self.auto_connect_pending = true;
            self.poll();
        }
        if self.update_tick_at.is_some_and(|t| now >= t) {
            self.update_tick_at = Some(now + Duration::from_secs(60));
            self.auto_update_tick();
        }
        let view = self.view();
        if view.interval != self.poll_interval {
            self.poll_interval = view.interval;
            self.poll_at = Some(now + view.interval);
        }
        if self.poll_at.is_some_and(|t| now >= t) {
            self.poll_at = Some(now + self.poll_interval);
            self.poll();
        }
        if let Some(tray) = self.tray.as_mut() {
            tray.update(&format!("Mustela VPN · {}", view.text), view.tray_action, view.power_enabled);
        }
        let mut next = [self.poll_at, self.reconnect_at, self.update_tick_at, self.startup_at, self.auto_connect_retry_at].into_iter().flatten()
            .min().map_or(Duration::from_secs(60), |t| t.saturating_duration_since(now));
        // The connected-for clock ticks every second.
        if view.show_duration { next = next.min(Duration::from_millis(250)); }
        self.next_tick = next.max(Duration::from_millis(20));
        if !self.windowless { self.ctx.request_repaint_after(self.next_tick); }
    }

    /// After a system window move the button release never arrives, so egui
    /// would keep treating the button as held and stop showing hover effects.
    pub fn release_after_drag(&mut self, raw: &mut egui::RawInput) {
        if !std::mem::take(&mut self.drag_release) { return; }
        let pos = self.ctx.input(|i| i.pointer.latest_pos()).unwrap_or_default();
        raw.events.push(egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed: false,
            modifiers: Default::default() });
    }

    // ----- Drawing -----

    fn place(&mut self, rect: Rect, name: &'static str) -> Rect { self.placed.push((self.tab, name, rect)); rect }

    pub fn draw(&mut self, ui: &mut Ui) {
        self.placed.clear();
        // Follow the system when it switches between light and dark.
        let palette = Palette::new(ui.ctx().theme() == egui::Theme::Dark);
        if palette != self.palette { self.palette = palette; apply_style(ui.ctx(), &palette); }
        let palette = self.palette;
        let full = ui.max_rect();
        ui.painter().rect_filled(full, 0.0, palette.window);
        // Only empty space moves the window, so presses on controls always reach them.
        let background = ui.interact(full, Id::unique("window-drag"), Sense::click());
        if background.hovered() && ui.input(|i| i.pointer.primary_pressed()) && self.modals.is_empty() {
            ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
            self.drag_release = true;
        }
        let content = Rect::from_min_max(full.min + vec2(18.0, 14.0), full.max - vec2(18.0, 12.0));
        let view = self.view();
        self.draw_header(ui, content);
        let mut top = content.min.y + 36.0 + 8.0;
        if self.notice.is_some() {
            let rect = Rect::from_min_size(pos2(content.min.x, top), vec2(content.width(), 52.0));
            self.draw_notice(ui, rect);
            top += 52.0 + 8.0;
        }
        let page = Rect::from_min_max(pos2(content.min.x, top), content.max);
        self.page_rect = page;
        let offset = widgets::tween(ui.ctx(), Id::unique("page-offset"), 0.0, 0.145);
        let dim = widgets::tween(ui.ctx(), Id::unique("settings-dim"), if view.changing { 0.55 } else { 1.0 }, 0.155);
        let tab = self.tab;
        ui.scope_builder(egui::UiBuilder::new().max_rect(page.translate(vec2(offset, 0.0))), |ui| {
            ui.set_clip_rect(page.expand2(vec2(18.0, 0.0)));
            if tab > 0 { ui.multiply_opacity(dim); }
            let page = ui.max_rect();
            match tab {
                0 => self.connection_page(ui, page, &view),
                1 => self.provider_page(ui, page, &view),
                2 => self.dns_page(ui, page, &view),
                _ => self.settings_page(ui, page, &view),
            }
        });
        let offset = vec2(offset, 0.0);
        for entry in &mut self.placed { entry.2 = entry.2.translate(-offset); }
        self.draw_modal(ui.ctx());
        self.draw_logs(ui.ctx());
    }

    fn draw_header(&mut self, ui: &mut Ui, content: Rect) {
        let palette = self.palette;
        let y = content.min.y;
        let logo = Rect::from_min_size(pos2(content.min.x, y + 6.0), vec2(24.0, 24.0));
        ui.painter().image(self.images.mustela.id(), logo, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), Color32::WHITE);
        let title = ["Mustela VPN", "VPN Settings", "DNS Settings", "Settings"][self.tab];
        let opacity = widgets::tween(ui.ctx(), Id::unique("title-fade"), 1.0, 0.145);
        widgets::label(ui, pos2(logo.max.x + 10.0, y + 18.0), Align2::LEFT_CENTER, title, theme::bold(23.0), palette.text, opacity);
        let width = widgets::pill_width(ui, &TABS) + 6.0;
        let pill = Rect::from_min_size(pos2(content.max.x - width, y), vec2(width, 36.0));
        ui.painter().rect_filled(pill, 17.0, palette.alternate);
        let mut tab = self.tab;
        if widgets::pill_tabs(ui, pill.shrink(3.0), &TABS, &mut tab, &palette) { self.set_tab(tab); }
    }

    fn draw_notice(&mut self, ui: &mut Ui, rect: Rect) {
        let palette = self.palette;
        let (short, full) = self.notice.clone().unwrap_or_default();
        ui.painter().rect(rect, 10.0, palette.alternate, Stroke::new(1.0, theme::NOTICE_BORDER), StrokeKind::Inside);
        let logs_width = widgets::button_width(ui, "Logs");
        let logs_at = pos2(rect.max.x - 8.0 - logs_width, rect.center().y - 15.0);
        if widgets::button(ui, logs_at, Id::unique("logs"), "Logs", true, &palette)
            .on_hover_text("Open the Mustela VPN diagnostic log.").clicked() { self.open_logs(); }
        let area = Rect::from_min_max(rect.min + vec2(12.0, 8.0), pos2(logs_at.x - 6.0, rect.max.y - 8.0));
        let galley = ui.painter().layout(short, theme::regular(theme::REGULAR), palette.muted, area.width());
        let at = pos2(area.min.x, area.center().y - galley.size().y.min(area.height()) / 2.0);
        ui.painter().with_clip_rect(area).galley(at, galley, palette.muted);
        widgets::tip(ui, area, Id::unique("notice-text"), &full);
    }

    fn connection_page(&mut self, ui: &mut Ui, page: Rect, view: &View) {
        let palette = self.palette;
        let inner = Rect::from_min_max(page.min + vec2(12.0, 12.0 + 8.0), page.max - vec2(12.0, 8.0));
        let state_font = theme::semibold(25.0);
        let muted_font = theme::regular(theme::REGULAR);
        let state_h = widgets::text_height(ui, &state_font);
        let line = widgets::text_height(ui, &muted_font);
        let ctx = ui.ctx().clone();
        let location_reveal = widgets::tween(&ctx, Id::unique("reveal-location"), if view.location.is_empty() { 0.0 } else { 1.0 }, 0.145);
        let duration_reveal = widgets::tween(&ctx, Id::unique("reveal-duration"), if view.show_duration { 1.0 } else { 0.0 }, 0.145);
        let location_text = if view.location.is_empty() {
            ctx.data(|d| d.get_temp::<String>(Id::unique("last-location"))).unwrap_or_default()
        } else { ctx.data_mut(|d| d.insert_temp(Id::unique("last-location"), view.location.clone())); view.location.clone() };
        let rows = [(line, 1.0), (line, location_reveal), (line, duration_reveal), (line, if view.profile_missing { 1.0 } else { 0.0 })];
        let mut total = 108.0 + 26.0 + state_h + 6.0 + line;
        for (height, factor) in &rows[1..] { total += (height + 6.0) * factor; }
        let mut y = inner.min.y + ((inner.height() - total) / 2.0).max(0.0);
        let cx = inner.center().x;
        let power = self.place(Rect::from_center_size(pos2(cx, y + 54.0), vec2(108.0, 108.0)), "power");
        let response = widgets::power_button(ui, power, view.phase, view.power_enabled, &palette).on_hover_text(&view.power_tip);
        if response.clicked() { self.toggle_vpn(false); }
        if view.wireguard_setup_visible {
            let enabled = view.wireguard_setup_enabled;
            let mut choose = false;
            response.context_menu(|ui| {
                if ui.add_enabled(enabled, egui::Button::new("WireGuard setup…")).clicked() { choose = true; ui.close(); }
            });
            if choose { self.choose_wireguard_profile(); }
        }
        y += 108.0 + 26.0;
        let opacity = fade(&ctx, "state", &view.text);
        let rect = widgets::label(ui, pos2(cx, y), Align2::CENTER_TOP, &view.text, state_font, palette.text, opacity);
        self.place(rect, "state");
        widgets::tip(ui, rect, Id::unique("state-tip"), &view.state_tip);
        y += state_h + 6.0;
        let opacity = fade(&ctx, "endpoint", &view.endpoint);
        let rect = widgets::label(ui, pos2(cx, y), Align2::CENTER_TOP, &view.endpoint, muted_font.clone(), palette.muted, opacity);
        self.place(rect, "endpoint");
        widgets::tip(ui, rect, Id::unique("endpoint-tip"), &view.endpoint_tip);
        y += line;
        let reveal = |app: &mut App, ui: &mut Ui, y: &mut f32, factor: f32, text: &str, tip: &str, color: Color32, name: &'static str| {
            if factor <= 0.0 { return; }
            *y += 6.0 * factor;
            let rect = widgets::label(ui, pos2(cx, *y), Align2::CENTER_TOP, text, muted_font.clone(), color, factor);
            app.place(rect, name);
            widgets::tip(ui, rect, Id::unique(name), tip);
            *y += line * factor;
        };
        reveal(self, ui, &mut y, location_reveal, &location_text, "Where your traffic leaves the VPN", palette.muted, "location");
        let duration = self.duration_text();
        reveal(self, ui, &mut y, duration_reveal, &duration, "Time since the current VPN tunnel connected.", palette.muted, "duration");
        if view.profile_missing {
            reveal(self, ui, &mut y, 1.0, "WireGuard Profile Missing", "", theme::PROFILE_NOTICE, "profile-notice");
        }
    }

    fn cards(&mut self, ui: &mut Ui, page: Rect, y: &mut f32, cards: &[(&'static str, &'static str, &[&'static str], &str)], selected: &str, enabled: bool, dimmed: bool) -> Option<&'static str> {
        let palette = self.palette;
        let mut chosen = None;
        // VPN and DNS providers share one row size so both lists look the same.
        let (height, gap) = (42.0, 6.0);
        for (id, title, tags, tip) in cards {
            let rect = self.place(Rect::from_min_size(pos2(page.min.x, *y), vec2(page.width(), height)), "card");
            let image = match *id {
                "riseup" => Some(&self.images.riseup), "warp" => Some(&self.images.warp), "proton" => Some(&self.images.proton),
                "quad9" => Some(&self.images.quad9), "adguard" => Some(&self.images.adguard), _ => None,
            };
            let response = widgets::card(ui, rect, Card { id, title, tags, policy: privacy_policy(id), image,
                selected: selected == *id, enabled, dimmed }, &palette);
            let choice = if tip.is_empty() { response.choice } else { response.choice.on_hover_text(*tip) };
            if choice.clicked() { chosen = Some(*id); }
            if response.policy.is_some_and(|p| p.clicked()) {
                if let Some(url) = privacy_policy(id) { platform::open_url(url); }
            }
            *y += height + gap;
        }
        chosen
    }

    /// A settings row: the name on the left, with the control's tooltip, and the control on the right.
    fn row_label(&mut self, ui: &mut Ui, left: f32, center_y: f32, name: &str, tip: &str) {
        let rect = widgets::label(ui, pos2(left, center_y), Align2::LEFT_CENTER, name, theme::regular(theme::REGULAR), self.palette.text, 1.0);
        self.place(rect, "label");
        widgets::tip(ui, rect.expand2(vec2(0.0, 4.0)), Id::unique(("row-label", name)), tip);
    }

    fn combo_row(&mut self, ui: &mut Ui, panel: Rect, y: &mut f32, name: &'static str, items: &[String], current: usize, enabled: bool, tip: &str) -> Option<usize> {
        self.combo_row_with(ui, panel, y, name, items, current, enabled, tip, &[])
    }

    /// A combo row whose `unavailable` items are shown dimmed and cannot be picked.
    #[allow(clippy::too_many_arguments)]
    fn combo_row_with(&mut self, ui: &mut Ui, panel: Rect, y: &mut f32, name: &'static str, items: &[String], current: usize, enabled: bool, tip: &str, unavailable: &[usize]) -> Option<usize> {
        self.row_label(ui, panel.min.x, *y + 16.0, name, tip);
        let rect = self.place(Rect::from_min_size(pos2(panel.max.x - 180.0, *y), vec2(180.0, 32.0)), "combo");
        let (_, chosen) = widgets::combo(ui, rect, Id::unique(("combo", name, self.selected_provider.as_str())), items, current, enabled, &self.palette, tip, unavailable);
        *y += 32.0 + 6.0;
        chosen
    }

    fn switch_row(&mut self, ui: &mut Ui, panel: Rect, y: &mut f32, name: &'static str, on: bool, enabled: bool, tip: &str) -> bool {
        self.row_label(ui, panel.min.x, *y + 14.0, name, tip);
        let rect = self.place(Rect::from_min_size(pos2(panel.max.x - 48.0, *y), vec2(48.0, 28.0)), "switch");
        let clicked = widgets::switch(ui, rect, Id::unique(("switch", name)), on, enabled, &self.palette).on_hover_text(tip).clicked();
        *y += 28.0 + 6.0;
        clicked && enabled
    }

    /// "Route through": runs the connection inside Warp MASQUE or Proton
    /// Stealth, or directly.
    /// Every provider has it; choices that cannot carry this provider are shown
    /// but cannot be picked.
    fn route_row(&mut self, ui: &mut Ui, panel: Rect, y: &mut f32, view: &View, benefit: &str) {
        let labels: Vec<String> = ROUTES.iter().map(|r| r.1.to_owned()).collect();
        let unavailable: Vec<usize> = (0..ROUTES.len()).filter(|index| !self.route_usable(*index)).collect();
        let current = if self.layer_entry().is_empty() { 0 } else { self.route(&self.selected_provider) };
        let tip = format!("Run this VPN inside another one, such as You → Proton Stealth → VPN. {benefit}");
        if let Some(index) = self.combo_row_with(ui, panel, y, "Route through", &labels, current, view.protocol_enabled, &tip, &unavailable) {
            self.set_route(index);
        }
    }

    /// The "VPN protocol" row. Automatic is first in every provider's list.
    fn protocol_row(&mut self, ui: &mut Ui, panel: Rect, y: &mut f32, view: &View, protocols: &[(&str, &str)], current: usize, tip: &str) -> Option<usize> {
        let labels: Vec<String> = protocols.iter().map(|p| p.1.to_owned()).collect();
        self.combo_row(ui, panel, y, "VPN protocol", &labels, current, view.protocol_enabled, tip)
    }

    fn provider_page(&mut self, ui: &mut Ui, page: Rect, view: &View) {
        let mut y = page.min.y + 12.0;
        let selected = self.selected_provider.clone();
        let cards: [(&'static str, &'static str, &[&'static str], &str); 5] = [
            ("auto", "Automatic", &["Fastest Provider"], "Compare every provider and connect to the fastest, in its fastest region, with its fastest protocol."),
            ("riseup", "Riseup VPN", &["Open Source", "No Logs"], ""),
            ("warp", "Cloudflare WARP", &["Closed Source", "Minimal Logs"], ""),
            ("proton", "Proton VPN", &["Open Source", "No Logs"], ""),
            ("vpngate", "VPN Gate", &["Keeps logs for 3 Months"], VPNGATE_WARNING),
        ];
        if let Some(id) = self.cards(ui, page, &mut y, &cards, &selected, view.providers_enabled, !view.changing && !view.providers_enabled) {
            if view.providers_enabled { self.select_provider(id); }
        }
        let panel = Rect::from_min_max(pos2(page.min.x + 12.0, y + 8.0), pos2(page.max.x - 12.0, page.max.y));
        let mut y = panel.min.y;
        // Every provider shows the same rows in the same order: VPN region
        // (where the provider has regions), VPN protocol, Route through.
        match self.selected_provider.as_str() {
            "auto" => {
                let regions: Vec<String> = self.auto_regions.iter().map(|r| r.0.clone()).collect();
                if let Some(index) = self.combo_row(ui, panel, &mut y, "VPN region", &regions, self.auto_region_index,
                    view.protocol_enabled && regions.len() > 1,
                    "Countries any provider serves. Automatic compares every provider's fastest server anywhere. A country leaves out Cloudflare WARP, which has no regions.") {
                    self.set_auto_region(index);
                }
                if let Some(index) = self.protocol_row(ui, panel, &mut y, view, &AUTO_PROTOCOLS, self.auto_protocol_index,
                    "Automatic uses the chosen provider's fastest protocol (WireGuard, or OpenVPN over UDP) and falls back when this network blocks it. Choosing a protocol compares only the providers that offer it.") {
                    self.set_auto_protocol(index);
                }
            }
            "riseup" => {
                let regions: Vec<String> = self.regions.iter().map(|r| r.0.clone()).collect();
                let tip = self.region_tip.clone();
                if let Some(index) = self.combo_row(ui, panel, &mut y, "VPN region", &regions, self.region_index, view.region_enabled, &tip) {
                    self.set_region(index);
                }
                if let Some(index) = self.protocol_row(ui, panel, &mut y, view, &RISEUP_PROTOCOLS, self.protocol_index,
                    "Automatic uses UDP and retries over TCP when this network blocks UDP. Through Warp MASQUE it keeps to UDP.") {
                    self.set_protocol(index);
                }
                self.route_row(ui, panel, &mut y, view, "Riseup then sees the entry VPN's address instead of yours.");
            }
            "vpngate" => {
                let regions: Vec<String> = self.vpngate_regions.iter().map(|r| r.0.clone()).collect();
                if let Some(index) = self.combo_row(ui, panel, &mut y, "VPN region", &regions, self.vpngate_region_index,
                    view.protocol_enabled && regions.len() > 1, "Regions VPN Gate lists servers in right now. Automatic picks the best-rated servers anywhere.") {
                    self.set_vpngate_region(index);
                }
                if let Some(index) = self.protocol_row(ui, panel, &mut y, view, &VPNGATE_PROTOCOLS, self.vpngate_protocol_index,
                    "Each VPN Gate server offers one protocol. Automatic tries either, or UDP only through Warp MASQUE.") {
                    self.set_vpngate_protocol(index);
                }
                self.route_row(ui, panel, &mut y, view, "Recommended for VPN Gate: the volunteer server then sees the entry VPN's address instead of yours.");
            }
            "warp" => {
                if let Some(index) = self.protocol_row(ui, panel, &mut y, view, &WARP_PROTOCOLS, self.warp_protocol_index,
                    "Automatic uses WireGuard and retries over MASQUE when this network blocks WireGuard.") {
                    self.set_warp_protocol(index);
                }
                self.route_row(ui, panel, &mut y, view, "WARP already is Cloudflare, and runs on the same WireGuard engine as Proton Stealth, so neither is offered here.");
            }
            _ => {
                let regions: Vec<String> = self.proton_regions.iter().map(|r| r.0.clone()).collect();
                if let Some(index) = self.combo_row(ui, panel, &mut y, "VPN region", &regions, self.proton_region_index,
                    view.providers_enabled && regions.len() > 1, "Free Proton guest regions. Automatic picks an available server anywhere.") {
                    self.set_proton_region(index);
                }
                if let Some(index) = self.protocol_row(ui, panel, &mut y, view, &PROTON_PROTOCOLS, self.proton_protocol_index,
                    "Automatic uses WireGuard and retries over Stealth (WireGuard over TLS, which looks like HTTPS) when this network blocks WireGuard.") {
                    self.set_proton_protocol(index);
                }
                self.route_row(ui, panel, &mut y, view, "Through Warp MASQUE, Proton sees Cloudflare's address instead of yours. For Proton Stealth, choose Stealth as the VPN protocol.");
            }
        }
    }

    fn dns_page(&mut self, ui: &mut Ui, page: Rect, view: &View) {
        let mut y = page.min.y + 12.0;
        let selected = self.dns_provider.clone();
        let cards: [(&'static str, &'static str, &[&'static str], &str); 3] = [
            ("quad9", "Quad9", &["Malware Filtering", "No Logs"], "Use Quad9’s encrypted resolver on the Mustela VPN connection."),
            ("adguard", "AdGuard DNS", &["Ad Blocking", "Minimal Logs"], "Use AdGuard’s encrypted resolver on the Mustela VPN connection."),
            ("default", "VPN Default", &[], "Use DNS from the VPN profile."),
        ];
        if let Some(id) = self.cards(ui, page, &mut y, &cards, &selected, view.dns_editable, !view.changing && !view.dns_editable) {
            self.select_dns(id);
        }
        if !view.custom_dns { return; }
        let panel = Rect::from_min_max(pos2(page.min.x + 12.0, y + 8.0), pos2(page.max.x - 12.0, page.max.y));
        let mut y = panel.min.y;
        let modes = ["DoH3".to_owned(), "DoQ".to_owned()];
        if let Some(index) = self.combo_row(ui, panel, &mut y, "DNS protocol", &modes, self.dns_mode_index, view.dns_editable,
            "DoH3 uses HTTP/3 over QUIC. DoQ sends DNS directly over QUIC.") { self.set_dns_mode(index); }
        if self.switch_row(ui, panel, &mut y, "Enable Fallbacks", self.dns_fallback, view.dns_editable,
            "Try encrypted DNS over HTTP/2 with the same provider if the preferred protocol fails.") {
            let enabled = !self.dns_fallback;
            self.set_dns_fallback(enabled);
        }
    }

    fn settings_page(&mut self, ui: &mut Ui, page: Rect, view: &View) {
        let palette = self.palette;
        let panel = Rect::from_min_max(pos2(page.min.x, page.min.y + 12.0), page.max);
        let mut y = panel.min.y;
        if self.switch_row(ui, panel, &mut y, "Kill switch", self.offline_lock, view.offline_lock_enabled,
            "Block internet access even after disconnecting and at startup. Set up provider credentials first.") {
            // Automatic before it has compared primes Riseup's setup, as a
            // Riseup connect would.
            let (provider, options) = if self.provider().is_empty() {
                ("riseup".to_owned(), format!("auto/udp/{}", if self.default_dns() { "default".to_owned() } else { self.dns_selection() }))
            } else { (self.provider().to_owned(), self.connection_options()) };
            self.run(if self.offline_lock { "lock_off" } else { "lock_on" }, &provider, &options);
        }
        if self.switch_row(ui, panel, &mut y, "Use Tor in app", self.tor_setup, view.tor_enabled,
            "Send everything Mustela VPN fetches itself through Tor: provider setup and server and region lists. Update checks and downloads go directly to GitHub, which blocks Tor. Your VPN traffic does not use Tor.") {
            self.run(if self.tor_setup { "tor_setup_off" } else { "tor_setup_on" }, "", "");
        }
        if self.switch_row(ui, panel, &mut y, "Auto-connect at login", self.auto_connect, true,
            "Start Mustela VPN when you log in and connect to the selected VPN.") {
            let enabled = !self.auto_connect;
            // Auto-connect owns the login item: turning it on adds one and turning it off removes it.
            if !self.smoke && !platform::set_start_at_login(enabled) {
                self.error("Could not update the Mustela VPN login item.");
            } else {
                if !enabled { self.cancel_auto_connect(); }
                self.auto_connect = enabled;
                self.settings.set_flag("autoConnect", enabled);
            }
        }
        let update_tip = if cfg!(windows) {
            "Check for new versions automatically and offer to install them. Administrator approval is still required."
        } else { "Check for new versions automatically and offer to install them. The VPN service updates itself." };
        if self.switch_row(ui, panel, &mut y, "Auto update", self.auto_update, true, update_tip) {
            self.auto_update = !self.auto_update;
            self.settings.set_flag("autoUpdate", self.auto_update);
            if self.auto_update { self.update_checked = None; self.update_tick_at = Some(Instant::now()); }
        }
        if self.switch_row(ui, panel, &mut y, "Close to tray", self.close_to_tray, true,
            "Keep Mustela VPN in the system tray when the window is closed.") {
            self.close_to_tray = !self.close_to_tray;
            self.settings.set_flag("closeToTray", self.close_to_tray);
        }
        y += 8.0 - 6.0;
        let label = widgets::label(ui, pos2(panel.min.x, y + 15.0), Align2::LEFT_CENTER, &format!("Mustela VPN {VERSION}"),
            theme::regular(theme::REGULAR), palette.text, 1.0);
        self.place(label, "version");
        let text = self.updates_label.clone();
        let rect = self.place(Rect::from_min_size(pos2(panel.max.x - widgets::button_width(ui, &text), y), vec2(widgets::button_width(ui, &text), 30.0)), "button");
        if widgets::button(ui, rect.min, Id::unique("updates"), &text, self.updates_enabled, &palette).clicked() && self.updates_enabled {
            self.check_updates(true);
        }
    }

    fn draw_modal(&mut self, ctx: &egui::Context) {
        let palette = self.palette;
        let Some(modal) = self.modals.front() else { return };
        let (id, progress) = (modal.id, modal.progress);
        let (title, body, action, decline) = (modal.title.clone(), modal.body.clone(), modal.action.clone(), modal.decline.clone());
        let mut answer = None;
        let frame = egui::Frame::NONE.fill(palette.window).stroke(Stroke::new(1.0, palette.card_border))
            .corner_radius(12.0).inner_margin(egui::Margin::symmetric(18, 16));
        let response = egui::Modal::new(Id::unique(("modal", id))).frame(frame).backdrop_color(Color32::from_black_alpha(90)).show(ctx, |ui| {
            ui.set_width(384.0 - 36.0);
            ui.spacing_mut().item_spacing.y = 12.0;
            ui.label(egui::RichText::new(&title).font(theme::semibold(17.0)).color(palette.text));
            ui.add(egui::Label::new(egui::RichText::new(&body).font(theme::regular(theme::REGULAR)).color(palette.text)).wrap());
            if progress {
                let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 6.0), Sense::hover());
                ui.painter().rect_filled(rect, 4.0, palette.alternate);
                let t = (ui.input(|i| i.time) * 0.8).fract() as f32;
                let chunk = rect.width() * 0.3;
                let x = rect.min.x - chunk + (rect.width() + chunk) * t;
                let bar = Rect::from_min_max(pos2(x.max(rect.min.x), rect.min.y), pos2((x + chunk).min(rect.max.x), rect.max.y));
                ui.painter().rect_filled(bar, 4.0, theme::ACCENT);
                ui.ctx().request_repaint();
                return;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let primary = action.clone().unwrap_or_else(|| "Done".into());
                if dialog_button(ui, &primary, true, &palette).clicked() { answer = Some(true); }
                if action.is_some() && dialog_button(ui, &decline, false, &palette).clicked() { answer = Some(false); }
            });
        });
        if !progress && answer.is_none() && response.should_close() { answer = Some(false); }
        if let Some(accepted) = answer {
            if let Some(mut modal) = self.modals.pop_front() {
                if let Some(callback) = modal.answer.take() { callback(self, accepted); }
            }
        }
    }

    fn draw_logs(&mut self, ctx: &egui::Context) {
        let Some(contents) = self.logs.as_ref() else { return };
        let palette = self.palette;
        let mut close = false;
        ctx.show_viewport_immediate(egui::ViewportId::from_hash_of("mustela-logs"),
            egui::ViewportBuilder::default().with_title("Mustela VPN logs").with_inner_size([720.0, 440.0]),
            |ui, _| {
                egui::Frame::NONE.fill(palette.window).inner_margin(10).show(ui, |ui| {
                    ui.set_min_size(ui.available_size());
                    egui::Frame::NONE.fill(palette.base).stroke(Stroke::new(1.0, palette.card_border)).inner_margin(6).show(ui, |ui| {
                        egui::ScrollArea::both().stick_to_bottom(true).auto_shrink(false).show(ui, |ui| {
                            ui.add(egui::Label::new(egui::RichText::new(contents.as_str()).monospace().color(palette.text)).extend());
                        });
                    });
                });
                if ui.input(|i| i.viewport().close_requested()) { close = true; }
            });
        if close { self.logs = None; }
    }
}

fn prepare_context(ctx: &egui::Context) -> (Palette, Images) {
    theme::install_fonts(ctx);
    if let Ok(choice) = std::env::var("MUSTELA_THEME") {
        ctx.set_theme(if choice == "light" { egui::Theme::Light } else { egui::Theme::Dark });
    }
    let palette = Palette::new(ctx.theme() == egui::Theme::Dark);
    let images = Images::load(ctx);
    apply_style(ctx, &palette);
    (palette, images)
}

fn apply_style(ctx: &egui::Context, palette: &Palette) {
    let palette = *palette;
    ctx.global_style_mut(move |style| {
        style.interaction.tooltip_delay = 0.5;
        style.visuals.window_fill = palette.base;
        style.visuals.panel_fill = palette.window;
        style.visuals.override_text_color = Some(palette.text);
        style.visuals.window_stroke = Stroke::new(1.0, palette.card_border);
        style.visuals.window_corner_radius = 8.into();
        style.visuals.menu_corner_radius = 8.into();
    });
}

fn text_of(object: &Object, key: &str) -> String { text(object, key) }

/// Fades text back in from 45% opacity whenever it changes.
fn fade(ctx: &egui::Context, name: &str, value: &str) -> f32 {
    let id = Id::unique(("fade", name));
    let previous = ctx.data(|d| d.get_temp::<String>(id.with("text")));
    if previous.as_deref() != Some(value) {
        ctx.data_mut(|d| d.insert_temp(id.with("text"), value.to_owned()));
        if previous.is_some() { widgets::restart(ctx, id, 0.45, 1.0); }
    }
    widgets::tween(ctx, id, 1.0, 0.145)
}

fn dialog_button(ui: &mut Ui, text: &str, primary: bool, palette: &Palette) -> egui::Response {
    let font = theme::regular(theme::REGULAR);
    let size = vec2(widgets::text_width(ui, text, font.clone()) + 28.0, 30.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let hover = response.hovered();
    let (fill, ink, border) = if primary { (theme::ACCENT, theme::ACCENT_INK, theme::ACCENT) }
        else { (palette.alternate, palette.text, if hover { theme::ACCENT } else { palette.mid }) };
    ui.painter().rect(rect.shrink(0.5), 10.0, fill, Stroke::new(1.0, border), StrokeKind::Middle);
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, text, font, ink);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

impl eframe::App for App {
    fn logic(&mut self, _ctx: &egui::Context, _frame: &mut eframe::Frame) { self.tick(); }
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) { self.draw(ui); }
    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw_input: &mut egui::RawInput) { self.release_after_drag(raw_input); }
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] { self.palette.window.to_normalized_gamma_f32() }
}

/// One window of the app. The app itself is shared, so it lives on after the window closes.
pub struct Window(pub std::rc::Rc<std::cell::RefCell<App>>);

impl eframe::App for Window {
    fn logic(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) { self.0.borrow_mut().logic(ctx, frame); }
    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) { eframe::App::ui(&mut *self.0.borrow_mut(), ui, frame); }
    fn raw_input_hook(&mut self, ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        self.0.borrow_mut().raw_input_hook(ctx, raw_input);
    }
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] { self.0.borrow().clear_color(visuals) }
}
