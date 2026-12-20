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
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

mod benchmark;
pub(crate) use benchmark::BENCHMARK_PAIRS;
mod choices;
mod connection;
mod pages;
mod updates;
mod view;
mod windscribe;
mod window;
pub use window::Window;
use pages::prepare_context;

pub const VERSION: &str = mustela_core::VERSION;
pub const WIDTH: f32 = 548.0;
pub const HEIGHT: f32 = 550.0;

const TABS: [&str; 4] = ["Connection", "VPN", "DNS", "Settings"];
const VPN_PROVIDERS: [&str; 5] = ["riseup", "warp", "proton", "windscribe", "vpngate"];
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
/// The start of the error a Windscribe connect gets when the free data is used
/// up (`windscribe::OUT_OF_DATA` in the core).
const WINDSCRIBE_OUT_OF_DATA: &str = "Windscribe free data is used up";
/// Automatic's protocols: each one limits the comparison to the providers that
/// offer it. "Stealth / MASQUE" covers both protocols made to get through
/// blocking networks: Proton Stealth and Warp MASQUE.
const AUTO_PROTOCOLS: [(&str, &str); 5] = [("auto", "Automatic"), ("wireguard", "WireGuard"), ("stealth", "Stealth / MASQUE"),
    ("udp", "OpenVPN UDP"), ("tcp", "OpenVPN TCP")];
const VPNGATE_WARNING: &str = "VPN Gate servers are run by volunteers, not a company. They are not private: \
    the operator can see traffic that is not encrypted end to end, and VPN Gate keeps connection logs for 3 months.";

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
    /// Background jobs whose result has not been handled yet.
    jobs_running: std::sync::Arc<std::sync::atomic::AtomicUsize>,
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
    windscribe_regions: Vec<(String, String)>,
    windscribe_region_index: usize,
    windscribe_regions_refreshed: Option<Instant>,
    windscribe_regions_requested: bool,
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
    windscribe_retries: u32,
    /// The text of the modal input that was just answered.
    modal_text: Option<String>,
    /// Index into ROUTES for each provider, in VPN_PROVIDERS order.
    route_index: [usize; 5],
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
    /// "Benchmark now" in progress, and the results of the last run.
    benchmark: Option<benchmark::Benchmark>,
    benchmark_summary: String,
    /// When Automatic last compared in the background, so a connect finds
    /// every round trip already measured.
    auto_warmed: Option<Instant>,
    pub(crate) dns_provider: String,
    pub(crate) dns_mode_index: usize,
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
        "windscribe" => "https://windscribe.com/privacy",
        "vpngate" => "https://www.vpngate.net/en/about_abuse.aspx",
        "quad9" => "https://quad9.net/privacy/policy/",
        "adguard" => "https://adguard-dns.io/en/privacy.html",
        "controld" => "https://docs.controld.com/docs/free-dns",
        "cloudflare" => "https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/",
        _ => return None,
    })
}

const DEFAULT_DNS_PROVIDER: &str = "auto";
const DNS_PROVIDERS: [&str; 6] = [DEFAULT_DNS_PROVIDER, "quad9", "adguard", "controld", "cloudflare", "default"];
const DNS_PROTOCOLS: [(&str, &str); 6] = [
    ("auto", "Automatic"), ("h3", "DoH3"), ("h2", "DoH2"), ("dot", "DoT"), ("doq", "DoQ"), ("dnscrypt", "DNSCrypt"),
];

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

fn dns_title(id: &str) -> &'static str {
    match id {
        "auto" => "Automatic",
        "quad9" => "Quad9",
        "adguard" => "AdGuard DNS",
        "controld" => "Control D",
        "cloudflare" => "Cloudflare 1.1.1.1",
        "default" => "VPN Default",
        _ => "Encrypted DNS",
    }
}

fn provider_title(id: &str) -> &'static str {
    match id { "riseup" => "Riseup VPN", "warp" => "Cloudflare WARP", "proton" => "Proton VPN", "windscribe" => "Windscribe", "vpngate" => "VPN Gate", _ => "" }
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
    route_summary_with_dns(provider, options, None)
}

fn route_summary_with_dns(provider: &str, options: &str, active_dns: Option<(&str, &str)>) -> String {
    let name = |key: &str| -> String {
        match key {
            "riseup" => "Riseup", "warp" => "Warp", "proton" => "Proton", "windscribe" => "Windscribe", "vpngate" => "VPN Gate", "udp" => "UDP", "tcp" => "TCP",
            "masque" => "Masque", "wireguard" => "WireGuard", "stealth" => "Stealth",
            "h3" => "DoH3", "h2" => "DoH2", "dot" => "DoT", "doq" => "DoQ", "dnscrypt" => "DNSCrypt", _ => "",
        }.to_owned()
    };
    let (entry, options) = options.split_once('>').map_or(("", options), |(entry, rest)| (entry, rest));
    let field = |index: usize| options.split('/').nth(index).unwrap_or("");
    let (configuration, protocol) = active_dns.unwrap_or_else(|| {
        let mode = field(2);
        mode.split_once('-').unwrap_or((mode, ""))
    });
    let resolver = if configuration.is_empty() || configuration == "default" {
        "VPN Default".to_owned()
    } else if configuration == "system" {
        "System DNS".to_owned()
    } else {
        let id = configuration.split_once('_').map_or(configuration, |(provider, _)| provider);
        let title = if id == "adguard" { "AdGuard" } else { dns_title(id) };
        let protocol = name(protocol);
        if provider == AUTO && entry.is_empty() && field(1) == "auto" && id == DEFAULT_DNS_PROVIDER && protocol.is_empty() {
            return "Automatic".to_owned();
        }
        if protocol.is_empty() { title.to_owned() } else { format!("{title} {protocol}") }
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
        let mut settings = settings;
        migrate_dns_protocol(&mut settings);
        let mut dns_provider = settings.text("dnsProfile", DEFAULT_DNS_PROVIDER);
        if !DNS_PROVIDERS.contains(&dns_provider.as_str()) { dns_provider = DEFAULT_DNS_PROVIDER.into(); }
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
            jobs_running: Default::default(),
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
            windscribe_regions: vec![("Automatic".into(), "auto".into())],
            windscribe_region_index: 0,
            windscribe_regions_refreshed: None,
            windscribe_regions_requested: false,
            windscribe: Object::new(),
            windscribe_checked: None,
            windscribe_checking: false,
            windscribe_busy: false,
            windscribe_connect_after: false,
            windscribe_offered: false,
            windscribe_retries: 0,
            modal_text: None,
            route_index: VPN_PROVIDERS.map(|provider| saved_route(&settings, provider)),
            warp_protocol_index: choice(&WARP_PROTOCOLS, settings.string("warpProtocol")),
            proton_protocol_index: choice(&PROTON_PROTOCOLS, settings.string("protonProtocol")),
            auto_regions: vec![("Automatic".into(), "auto".into())],
            auto_region_index: 0,
            auto_regions_refreshed: None,
            auto_regions_requested: false,
            // "masque" was Warp MASQUE's own choice before it joined Proton Stealth's.
            auto_protocol_index: choice(&AUTO_PROTOCOLS, settings.string("autoProtocol").map(|id| if id == "masque" { "stealth" } else { id })),
            auto_pick: None,
            auto_failed: Vec::new(),
            picking: false,
            benchmark: None,
            benchmark_summary: String::new(),
            auto_warmed: None,
            dns_mode_index: DNS_PROTOCOLS.iter().position(|(id, _)| settings.string("dnsMode") == Some(*id)).unwrap_or(0),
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
            decline: decline.into(), progress: false, answer: Some(Box::new(answer)), id: self.next_modal, art: None, input: None });
        self.ctx.request_repaint();
        self.next_modal
    }

    /// A prompt with a text field, and `art` (monospace) above it when given.
    /// `answer` gets the field's text when the action is chosen, else None.
    pub(super) fn ask(&mut self, title: &str, body: &str, art: Option<&str>, value: &str, action: &str,
        answer: impl FnOnce(&mut App, Option<String>) + 'static) {
        self.next_modal += 1;
        self.modals.push_back(Modal { title: title.into(), body: body.into(), action: Some(action.into()), decline: "Cancel".into(),
            progress: false, id: self.next_modal, art: art.map(Into::into), input: Some(value.into()),
            answer: Some(Box::new(move |app: &mut App, accepted: bool| {
                let text = app.modal_text.take();
                answer(app, if accepted { text } else { None });
            })) });
        self.ctx.request_repaint();
    }

    pub fn tell(&mut self, title: &str, body: &str) { self.prompt(title, body, None, "Cancel", |_, _| {}); }

    #[cfg(windows)]
    pub(super) fn progress(&mut self, title: &str, body: &str) -> u64 {
        self.next_modal += 1;
        self.modals.push_back(Modal { title: title.into(), body: body.into(), action: None, decline: String::new(),
            progress: true, answer: None, id: self.next_modal, art: None, input: None });
        self.next_modal
    }

    #[cfg(windows)]
    pub(super) fn close_modal(&mut self, id: u64) { self.modals.retain(|m| m.id != id); }

    pub(super) fn queue_refresh(&mut self) {
        if self.vpn_state == "connected" && !self.active_provider.is_empty() {
            self.reconnect_at = Some(Instant::now() + Duration::from_millis(250));
        }
    }

    pub(super) fn refresh_connection(&mut self) {
        if self.operation_busy || self.choosing_profile || self.vpn_state != "connected" || self.active_provider.is_empty() { return; }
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
        let dir = std::env::temp_dir().join(format!("mustela-dns-migrate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let open = |text: &str| {
            let path = dir.join("settings.ini");
            std::fs::write(&path, text).unwrap();
            let mut settings = Settings::open(path);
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
        let _ = std::fs::remove_dir_all(&dir);
    }
}
