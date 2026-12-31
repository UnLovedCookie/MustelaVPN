//! Connections: the Android form of the desktop's change(), status and
//! request (core/src/desktop.rs), for one tunnel at a time.
//!
//! Options use the desktop's form, "region/transport/dns": "auto/udp/default" for Riseup,
//! "endpoint/wireguard/quad9-h3-fallback" for WARP or Proton over
//! WireGuard, "endpoint/masque/default" for WARP over MASQUE.
use crate::tun::Interface;
use crate::{failure, object, quote, success};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

enum Engine {
    WireGuard(crate::wireguard::Session),
    Masque(crate::masque::Session),
    /// openvpn.rs keeps its own interface, which OpenVPN 3 may replace.
    OpenVpn,
}

struct Active {
    id: u64,
    provider: String,
    options: String,
    /// What runs: a VPN Gate server decides its own, whatever `options` asks for.
    protocol: String,
    engine: Engine,
    /// The layer the engine's connection runs through. Closed after it.
    entry: Option<crate::masque_entry::Entry>,
    interface: Option<Interface>,
    since: Instant,
    exit: Option<(String, String)>,
    city: Option<String>,
    mode: String,
    message: String,
}

impl Active {
    /// Stops the engine, then closes the interface: until then the
    /// interface still captures traffic, so nothing leaves outside the VPN.
    fn stop(self) {
        // The tailnet first: its sockets must not outlive the tunnel that carries them.
        crate::tailnet::stop();
        match self.engine {
            Engine::WireGuard(session) => session.stop(),
            Engine::Masque(session) => session.stop(),
            Engine::OpenVpn => crate::openvpn::stop(),
        }
        drop(self.entry);
        drop(self.interface);
    }
}

/// Serializes connects, disconnects and failure handling.
static BUSY: Mutex<()> = Mutex::new(());
static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);
/// The provider being connected, for status.
static CONNECTING: Mutex<Option<String>> = Mutex::new(None);
/// Why the last connection failed or stopped on its own.
static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);
static IDS: AtomicU64 = AtomicU64::new(1);

fn lock<T>(mutex: &'static Mutex<T>) -> MutexGuard<'static, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

use crate::connect_options::{dns_advice, parse as options, Options};

/// Saved WireGuard profiles, in the app's private storage.
fn profile_path(provider: &str) -> Option<std::path::PathBuf> {
    matches!(provider, "warp" | "proton" | "windscribe").then(|| crate::sys::path(&format!("/usr/local/mustela/state/{provider}/profile.conf")))
}

fn read_profile(provider: &str) -> Result<String, String> {
    let path = profile_path(provider).ok_or("Unknown WireGuard provider")?;
    let text = std::fs::read_to_string(&path).map_err(|_| match provider {
        "warp" => "Connect to WARP first to create its profile.",
        "windscribe" => "Windscribe connects with your hashed account: choose a region and connect.",
        _ => "Connect as a Proton guest first.",
    })?;
    crate::wireguard_profile::validate(&text)
}

fn save_profile(provider: &str, text: &str) -> Result<(), String> {
    let profile = crate::wireguard_profile::validate(text)?;
    let path = profile_path(provider).ok_or("Unknown WireGuard provider")?;
    crate::user::write_private(&path, profile.as_bytes())?;
    // A new profile may name another endpoint.
    let _ = std::fs::remove_file(path.with_file_name("endpoint"));
    Ok(())
}

/// The profile with its Endpoint as an address. A host name is resolved
/// over the setup route and remembered for when that fails, as on the desktop.
pub(crate) fn pinned(provider: &str) -> Result<(String, SocketAddr), String> {
    let profile = read_profile(provider)?;
    let cache = profile_path(provider).ok_or("Unknown WireGuard provider")?.with_file_name("endpoint");
    let mut text = String::new();
    let mut endpoint = None;
    for line in profile.lines() {
        match line.split_once('=').map(|(key, value)| (key.trim(), value.trim())) {
            Some(("Endpoint", value)) => {
                let cached = std::fs::read_to_string(&cache).ok().and_then(|stored| {
                    let (original, address) = stored.split_once('\n')?;
                    (original == value).then(|| address.trim().parse::<SocketAddr>().ok()).flatten()
                });
                let address = match value.parse::<SocketAddr>() {
                    Ok(address) => address,
                    Err(_) => crate::wireguard_profile::resolve(value).or_else(|error| cached.ok_or(error))?,
                };
                crate::user::write_private(&cache, format!("{value}\n{address}").as_bytes())?;
                text.push_str(&format!("Endpoint = {address}\n"));
                endpoint = Some(address);
            }
            _ => { text.push_str(line); text.push('\n'); }
        }
    }
    Ok((text, endpoint.ok_or("Missing WireGuard endpoint")?))
}

/// Waits until an encrypted resolver answers through the tunnel, as the
/// desktop waits for its DNS service: each compatible resolver is probed and
/// the first to answer is used. A resolver that refuses this exit (REFUSED)
/// keeps refusing, so that ends the wait at once.
fn select_dns(resolver: &std::sync::Arc<crate::tunnel_dns::Resolver>) -> Result<String, String> {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(15);
    loop {
        crate::attempt::check()?;
        if resolver.stopped() { return Err("The tunnel closed.".into()); }
        match resolver.select() {
            Ok(status) => {
                crate::timing("DNS resolver choice", started);
                let name = status.resolver.map(|id| format!("{id}, ")).unwrap_or_default();
                return Ok(format!("{name}{}", status.protocol));
            }
            Err(error) if error.contains("rcode 5") || Instant::now() >= deadline =>
                return Err(format!("Encrypted DNS setup failed: {error}")),
            Err(_) => std::thread::sleep(Duration::from_millis(500)),
        }
    }
}

/// The Windscribe region the app last enrolled for, for a retry on another server.
static WINDSCRIBE_REGION: Mutex<String> = Mutex::new(String::new());
/// The Daily Accounts setting, from the `settings` request.
static WINDSCRIBE_DAILY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn daily_accounts() -> bool { WINDSCRIBE_DAILY.load(std::sync::atomic::Ordering::Acquire) }

/// The connect options (connect_options.rs) for these choices.
fn connect_value(region: &str, protocol: &str, mode: &str) -> String {
    format!("{region}/{protocol}/{mode}")
}

/// Proton guest profiles are short-lived, so each attempt enrolls a fresh
/// one for the chosen region (the options' first field), as the desktop does.
fn proton_attempt(value: &str, another: bool) -> Result<Active, String> {
    let parsed = options(value)?;
    if !matches!(parsed.protocol, "wireguard" | "stealth") { return Err("Choose a Proton protocol.".into()); }
    let region = if parsed.region == "endpoint" { "auto" } else { parsed.region };
    let pinned_options = connect_value("endpoint", parsed.protocol, parsed.mode);
    crate::attempt::check()?;
    save_profile("proton", &crate::proton::enroll(region, parsed.protocol == "stealth", another)?.0)?;
    start_once("proton", &pinned_options).map(|mut active| { active.options = value.to_owned(); active })
}

/// A new Windscribe profile for `region`, on another server when `another`.
fn windscribe_enroll(region: &str, another: bool) -> Result<(), String> {
    use crate::windscribe::{enroll, routed, signed_in_again, Ask, Enrollment};
    let region = if region.is_empty() { "auto" } else { region };
    let enrollment = routed(|| match enroll(region, Ask { another, daily: daily_accounts(), ..Ask::default() })? {
        Enrollment::Rotation(reply) => {
            // A new account resumes, an old one re-authenticated. A captcha needs the Windscribe page.
            let rotated = signed_in_again(&reply)?;
            enroll(region, Ask { resume: rotated, reauthenticated: !rotated, ..Ask::default() })
        }
        profile => Ok(profile),
    })?;
    match enrollment {
        Enrollment::Profile(config, _) => save_profile("windscribe", &config),
        Enrollment::Rotation(_) => Err("Windscribe needs you to sign in again.".into()),
    }
}
/// Registers a free WARP device when none is saved or its key is over a day old, as the
/// desktop does, so connections on different days are not linked by one key. The caller holds BUSY.
fn warp_profile() -> Result<(), String> {
    let saved = read_profile("warp").is_ok();
    if saved && profile_path("warp").is_some_and(|path| crate::wireguard::key_current(&path)) { return Ok(()); }
    crate::warp::keep_old(saved, register_warp)
}
fn register_warp() -> Result<(), String> {
    let directory = crate::sys::path("/usr/local/mustela/state/warp");
    crate::user::private_dir(&directory)?;
    let profile = crate::warp::next_key(&directory.join("profile.conf"), || crate::warp::enroll(&directory))?;
    save_profile("warp", &profile)?;
    let _ = std::fs::remove_file(directory.join("wireguard-registration.json"));
    Ok(())
}
/// Registers the next WARP keys, for WireGuard and MASQUE, once the VPN is off.
fn register_warp_ahead() {
    let directory = crate::sys::path("/usr/local/mustela/state/warp");
    let used = directory.join("profile.conf").is_file();
    crate::warp::register_ahead(directory.join("profile.conf"), false, tunnel_up, move || crate::warp::enroll(&directory));
    // Whoever uses WARP gets a MASQUE key too: without one Automatic cannot test its speed.
    crate::warp::register_ahead(crate::sys::path(crate::connect_ip::IDENTITY), used, tunnel_up, crate::warp::enroll_masque);
}
fn windscribe_profile(region: &str) -> Result<(), String> { windscribe_enroll(region, false) }
fn windscribe_another_server() -> Result<(), String> { windscribe_enroll(&lock(&WINDSCRIBE_REGION).clone(), true) }

/// Connects, and moves to what the shared fallback rules (core/src/fallback.rs)
/// name when an attempt fails: another transport, or another server. `value` is
/// the app's own choice, "region/protocol/dns"; only an "auto" protocol
/// may move to another transport.
fn start(provider: &str, value: &str) -> Result<Active, String> {
    use crate::fallback::{next, Failure, Next};
    let Options { region, protocol, mode, .. } = options(value)?;
    let fallback_allowed = protocol == "auto";
    // WARP has no regions, and Windscribe's profile was made for its region.
    let region = if matches!(provider, "warp" | "windscribe") { "endpoint" } else { region };
    let mut value = connect_value(region, crate::providers::first_transport(provider, protocol), mode);
    let (mut proton_retries, mut proton_dns_retried, mut windscribe_retries) = (0, false, 0);
    let mut another = false;
    loop {
        let attempt = match provider {
            "proton" => proton_attempt(&value, another),
            "windscribe" if another => windscribe_another_server().and_then(|()| start_once(provider, &value)),
            _ => start_once(provider, &value),
        };
        let error = match attempt { Ok(active) => return Ok(active), Err(error) => error };
        if crate::attempt::cancelled() { return Err(error); }
        let step = next(&Failure {
            provider, transport: value.split('/').nth(1).unwrap_or(""), message: &error,
            fallback_allowed,
            automatic_provider: false, stealth_available: crate::proton::stealth::AVAILABLE,
            proton_retries, proton_dns_retried, windscribe_retries,
        });
        another = false;
        match step {
            Some(Next::RiseupTcp) => value = value.replacen("/udp/", "/tcp/", 1),
            Some(Next::WarpMasque) => value = value.replacen("/wireguard/", "/masque/", 1),
            Some(Next::ProtonAnotherServer { dns }) => { another = true; if dns { proton_dns_retried = true } else { proton_retries += 1 } }
            Some(Next::WindscribeAnotherServer) => { another = true; windscribe_retries += 1; }
            Some(Next::ProtonStealth) => value = value.replacen("/wireguard/", "/stealth/", 1),
            None => return Err(error),
        }
        crate::log::warn(&format!("{error} Trying again ({step:?})."));
    }
}

/// Automatic: asks the shared comparison (core/src/auto/) for a provider,
/// region and protocol, and connects with it. A provider or protocol that
/// fails is skipped and the comparison runs again, up to four times, as the
/// desktop's Automatic does. The value is "region/protocol/dns" with
/// Automatic's region and protocol choices.
fn start_auto(value: &str) -> Result<Active, String> {
    let Options { region, protocol, mode, .. } = options(value)?;
    let mut skip: Vec<String> = Vec::new();
    let mut last = String::new();
    for _ in 0..4 {
        crate::attempt::check()?;
        let request = if skip.is_empty() { protocol.to_owned() } else { format!("{protocol} skip={}", skip.join(",")) };
        let pick = match crate::auto::pick(region, &request) {
            Ok(pick) => crate::json::parse(&pick)?,
            Err(error) => return Err(if last.is_empty() { error } else { last }),
        };
        let text = |key: &str| pick.get(key).and_then(crate::json::Json::text).unwrap_or("").to_owned();
        let (provider, chosen_region, chosen) = (text("provider"), text("region"), text("protocol"));
        // WARP and Windscribe use their saved profile; the others take the region in the options.
        let target = if matches!(provider.as_str(), "riseup" | "proton" | "vpngate") { chosen_region.as_str() } else { "endpoint" };
        let value = connect_value(target, &chosen, mode);
        // Automatic keeps the user's address from VPN Gate's volunteers, as on the desktop.
        let value = if provider == "vpngate" { format!("{MASQUE_ENTRY}{value}") } else { value };
        crate::log::info(&format!("Automatic: connecting {provider} ({value})."));
        let attempt = match provider.as_str() {
            "windscribe" => windscribe_profile(&chosen_region).and_then(|()| start_once(&provider, &value)),
            "proton" => proton_attempt(&value, false),
            "warp" if chosen == "wireguard" => warp_profile().and_then(|()| start_once(&provider, &value)),
            _ => start_once(&provider, &value),
        };
        match attempt {
            Ok(active) => return Ok(active),
            Err(error) => {
                // VPN Gate was the only provider there, so nothing is left to try.
                if crate::attempt::cancelled() || provider == "vpngate" { return Err(error); }
                crate::log::warn(&format!("{error} Automatic tries the next best."));
                skip.push(format!("{provider}:{chosen}"));
                last = error;
            }
        }
    }
    Err(last)
}

/// Connects over OpenVPN and checks encrypted DNS, on up to three more
/// servers when a resolver refuses one (`refused` says whether another server
/// is worth trying). `worked` runs once DNS is verified and names the city and country.
fn openvpn_rounds(
    what: &str,
    active: &impl Fn(Engine, Option<Interface>, Option<(String, String)>, Option<String>, String) -> Active,
    connect: impl Fn() -> Result<crate::openvpn::Connected, String>,
    worked: impl Fn(Option<Ipv4Addr>) -> Option<(String, String)>,
    refused: impl Fn(Option<Ipv4Addr>) -> bool,
) -> Result<Active, String> {
    let mut last = String::new();
    for round in 0..4 {
        if round != 0 { crate::log::warn(&format!("{last} Retrying on another {what}.")); }
        let connected = connect()?;
        let server = connected.session.server;
        let upstream = match &connected.session.resolver {
            Some(resolver) => select_dns(resolver).map(Some),
            None => Ok(None),
        };
        match upstream {
            Ok(upstream) => {
                let (city, exit) = worked(server).map(|(city, country)| (city, (country, String::new()))).unzip();
                let message = match upstream { Some(upstream) => format!("{} Encrypted DNS is on ({upstream}).", connected.message), None => connected.message };
                return Ok(Active { protocol: connected.protocol.to_owned(), ..active(Engine::OpenVpn, None, exit, city, message) });
            }
            Err(error) => {
                let other = error.contains("rcode 5") && refused(server);
                crate::openvpn::stop();
                last = error;
                if !other || crate::attempt::cancelled() { break; }
            }
        }
    }
    Err(format!("{last} {}", dns_advice(&last)))
}

/// Checks a new tunnel: that traffic leaves it where it should (`egress`) and, beside that,
/// that an encrypted resolver answers through it. A DNS error says why the VPN disconnects
/// instead of using unencrypted DNS. After an error the caller stops the resolver, which
/// ends a search still running.
pub(crate) fn verify<T>(resolver: Option<&std::sync::Arc<crate::tunnel_dns::Resolver>>, egress: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    let dns = resolver.cloned().map(|resolver| {
        let source = crate::attempt::source();
        std::thread::spawn(move || crate::attempt::scoped(source, || select_dns(&resolver)))
    });
    let egress = egress()?;
    if let Some(dns) = dns {
        dns.join().map_err(|_| "The DNS check failed.")?.map_err(|error| format!("{error} {}", dns_advice(&error)))?;
    }
    Ok(egress)
}

/// The desktop's prefix for a connection routed through Warp MASQUE. Only VPN Gate has it here.
const MASQUE_ENTRY: &str = "masque>";

fn start_once(provider: &str, value: &str) -> Result<Active, String> {
    let layered = value.strip_prefix(MASQUE_ENTRY);
    let parsed = options(layered.unwrap_or(value))?;
    let encrypted = parsed.custom_dns();
    let Options { region, protocol, mode, .. } = parsed;
    let id = IDS.fetch_add(1, Ordering::Relaxed);
    let active = |engine, interface, exit: Option<(String, String)>, city, message: String| Active {
        id, provider: provider.to_owned(), options: value.to_owned(), protocol: protocol.to_owned(), engine, entry: None, interface,
        since: Instant::now(), exit, city, mode: mode.to_owned(), message,
    };
    match provider {
        "riseup" => {
            // Refusals steer only this connect's retries, as on the desktop.
            struct ForgetTried;
            impl Drop for ForgetTried { fn drop(&mut self) { crate::riseup::forget_tried(); } }
            let _forget = ForgetTried;
            openvpn_rounds("Riseup gateway", &active, || crate::riseup::connect(region, protocol, mode),
                |server| {
                    if let Some(ip) = server {
                        if encrypted { crate::riseup::record_dns(ip, true); }
                        crate::riseup::remember_gateway(ip, region, protocol, mode);
                    }
                    server.and_then(crate::riseup::location)
                },
                // Only a refusal (rcode 5) says the resolver blocks this gateway; a timeout says nothing about it.
                |server| server.is_some_and(|ip: Ipv4Addr| crate::riseup::record_dns(ip, false)))
        }
        "warp" if region == "endpoint" && protocol == "masque" => {
            crate::masque::prepare()?;
            crate::attempt::check()?;
            let interface = crate::masque::interface(encrypted)?.establish()?;
            let session = crate::masque::start(mode, &interface)?;
            let exit = Some(session.exit.clone());
            Ok(active(Engine::Masque(session), Some(interface), exit, None, "MASQUE tunnel egress verified.".into()))
        }
        "vpngate" => {
            let entry = layered.map(|_| crate::masque_entry::Entry::open()).transpose()?;
            openvpn_rounds("VPN Gate server", &active, || crate::vpngate_connect::connect(region, protocol, mode, entry.as_ref()),
                |server| server.and_then(crate::vpngate_connect::location),
                |_| crate::vpngate::record_dns_failure("")).map(|active| Active { entry, ..active })
        }
        "warp" | "proton" | "windscribe" if region == "endpoint" && (protocol == "wireguard" || (provider == "proton" && protocol == "stealth")) => {
            if provider == "warp" { warp_profile()?; }
            let (profile, endpoint) = pinned(provider)?;
            let profile = crate::wireguard::parse(&profile, endpoint)?;
            let session_name = match provider { "warp" => "Mustela VPN · WARP", "windscribe" => "Mustela VPN · Windscribe", _ => "Mustela VPN · Proton VPN" };
            crate::attempt::check()?;
            let interface = profile.interface(session_name, encrypted)?.establish()?;
            let session = crate::wireguard::start(crate::wireguard::Provider::from_id(provider).ok_or("Unknown WireGuard provider")?, profile, mode, &interface, protocol == "stealth")?;
            let exit = Some(session.exit.clone());
            Ok(active(Engine::WireGuard(session), Some(interface), exit, None, "GotaTun WireGuard tunnel egress verified.".into()))
        }
        _ => Err("Unsupported VPN provider or protocol.".into()),
    }
}

/// Takes the active tunnel out of the shared state, so stopping it never
/// holds the lock that a failing engine's own thread may need.
fn take_active() -> Option<Active> { lock(&ACTIVE).take() }

pub(crate) fn connect(provider: &str, value: &str) -> String {
    crate::attempt::reset();
    let _busy = lock(&BUSY);
    let started = Instant::now();
    // Switching providers: the old tunnel's interface stays until the new
    // one replaces it, or until the old kill switch's blocking interface does.
    if let Some(previous) = take_active() { previous.stop(); }
    *lock(&CONNECTING) = Some(provider.to_owned());
    *lock(&LAST_ERROR) = None;
    // A connect that succeeds had a network, whatever was reported before.
    OFFLINE.store(false, std::sync::atomic::Ordering::Release);
    NO_NETWORK.store(false, std::sync::atomic::Ordering::Release);
    crate::log::info(&format!("Connecting {provider} ({value})."));
    let result = crate::attempt::scoped(crate::attempt::DESKTOP, || if provider == "auto" { start_auto(value) } else { start(provider, value) });
    *lock(&CONNECTING) = None;
    match result {
        Ok(active) => {
            // An OpenVPN session that ended between connecting and now has
            // already reported itself to nobody; treat it as a failure.
            if matches!(active.engine, Engine::OpenVpn) && !crate::openvpn::alive() {
                active.stop();
                return failure("OpenVPN stopped during activation.");
            }
            let message = active.message.clone();
            crate::timing("The whole connect", started);
            crate::log::info(&message);
            if active.provider == "windscribe" { watch_windscribe(active.id); }
            *lock(&ACTIVE) = Some(active);
            crate::tailnet::start();
            success(&message)
        }
        Err(error) => {
            let error = if crate::attempt::scoped(crate::attempt::DESKTOP, crate::attempt::cancelled) {
                crate::attempt::CANCELLED.to_owned()
            } else { error };
            crate::log::warn(&error);
            *lock(&LAST_ERROR) = Some(error.clone());
            failure(&error)
        }
    }
}

/// How often a Windscribe account's data use is checked while connected, if the tunnel carried this many bytes since.
const DATA_CHECK: (Duration, usize) = (Duration::from_secs(60), 10 << 20);

/// Replaces the account of Windscribe connection `id` once its data is used up, while it stays connected.
/// Ends with the connection, or when Windscribe wants a captcha, which only the open app can show.
fn watch_windscribe(mut id: u64) {
    std::thread::spawn(move || {
        let mut checked = 0;
        loop {
            std::thread::sleep(DATA_CHECK.0);
            let carried = match lock(&ACTIVE).as_ref() {
                Some(Active { id: running, engine: Engine::WireGuard(session), .. }) if *running == id => session.traffic(),
                _ => return,
            };
            if carried.saturating_sub(checked) < DATA_CHECK.1 { continue; }
            checked = carried;
            if !crate::windscribe::account_summary().is_ok_and(|summary| summary.contains(r#""replace":true"#)) { continue; }
            match crate::attempt::scoped(crate::attempt::DESKTOP, || renew_windscribe(id)) {
                Ok(renewed) => (id, checked) = (renewed, 0),
                Err(error) => { crate::log::warn(&format!("The Windscribe account could not change while connected: {error}")); return; }
            }
        }
    });
}

/// Makes a new Windscribe account and moves connection `id` to it: a second tunnel starts beside the
/// old one, whose interface Android keeps until the new one takes its place. Returns the new id.
fn renew_windscribe(id: u64) -> Result<u64, String> {
    use crate::windscribe::{renew, Enrollment};
    let Enrollment::Profile(profile, _) = renew()? else { return Err("Windscribe asks for a captcha first.".into()) };
    let _busy = lock(&BUSY);
    let options = lock(&ACTIVE).as_ref().filter(|active| active.id == id).map(|active| active.options.clone()).ok_or("The connection ended.")?;
    save_profile("windscribe", &profile)?;
    crate::tailnet::stop();
    let mut active = match start_once("windscribe", &options) {
        Ok(active) => active,
        Err(error) => {
            // The new interface may have replaced the old one, so the old tunnel cannot go on: the app connects anew.
            tunnel_failed("The Windscribe account changed.");
            return Err(error);
        }
    };
    let renewed = active.id;
    let old = {
        let mut current = lock(&ACTIVE);
        if let Some(old) = current.as_ref() { active.since = old.since; }
        current.replace(active)
    };
    if let Some(Active { engine: Engine::WireGuard(session), interface, .. }) = old {
        session.stop();
        if let Some(interface) = interface { interface.release(); }
    }
    crate::tailnet::start();
    crate::log::info("The Windscribe account changed without disconnecting.");
    crate::bridge::status_changed();
    Ok(renewed)
}

/// The provider of the active WireGuard tunnel, if that is what is up.
pub(crate) fn wireguard_provider() -> Option<crate::wireguard_profile::Provider> {
    lock(&ACTIVE).as_ref().filter(|active| matches!(active.engine, Engine::WireGuard(_)))
        .and_then(|active| crate::wireguard_profile::Provider::from_id(&active.provider))
}

/// Whether a tunnel is up.
pub(crate) fn tunnel_up() -> bool { lock(&ACTIVE).is_some() }

pub(crate) fn disconnect() -> String {
    crate::attempt::cancel();
    let _busy = lock(&BUSY);
    match take_active() {
        Some(active) => {
            let provider = active.provider.clone();
            active.stop();
            crate::log::info(&format!("Disconnected {provider}."));
            register_warp_ahead();
            success("Disconnected.")
        }
        None => success("Not connected."),
    }
}

pub(crate) fn cancel() { crate::attempt::cancel(); }

/// Set when Android reports no usable network at all, so the app shows the
/// tunnel as reconnecting at once; OpenVPN itself only notices later.
static OFFLINE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(crate) fn offline() -> bool { OFFLINE.load(std::sync::atomic::Ordering::Acquire) }

/// Set while there is no network at all. It ends as soon as one appears, when
/// OFFLINE waits for the networks to settle.
static NO_NETWORK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(crate) fn no_network() -> bool { NO_NETWORK.load(std::sync::atomic::Ordering::Acquire) }

pub(crate) fn network_changed() {
    OFFLINE.store(false, std::sync::atomic::Ordering::Release);
    NO_NETWORK.store(false, std::sync::atomic::Ordering::Release);
    crate::riseup::network_changed();
    if let Some(active) = lock(&ACTIVE).as_ref() {
        if let Some(entry) = &active.entry { entry.network_changed(); }
        match &active.engine {
            Engine::Masque(session) => session.network_changed(),
            Engine::OpenVpn => crate::openvpn::network_changed(),
            // The new network may block the port in use, so WireGuard does not just roam.
            Engine::WireGuard(session) => session.network_changed(),
        }
    }
}

/// Called by an engine whose tunnel stopped on its own. The work runs on a
/// new thread: the caller may be a thread that stopping the engine joins.
pub(crate) fn tunnel_failed(reason: &str) {
    let id = lock(&ACTIVE).as_ref().map(|active| active.id);
    let reason = reason.to_owned();
    std::thread::spawn(move || {
        let _busy = lock(&BUSY);
        let taken = {
            let mut active = lock(&ACTIVE);
            if id.is_some() && active.as_ref().map(|active| active.id) == id { active.take() } else { None }
        };
        let Some(active) = taken else { return };
        active.stop();
        crate::log::warn(&reason);
        *lock(&LAST_ERROR) = Some(reason.clone());
        crate::bridge::tunnel_down(&reason);
    });
}

/// Called when the OpenVPN server stays silent through a reconnect. A VPN Gate volunteer
/// may be gone for good, so the app connects again, to one that answers; true when it does.
pub(crate) fn server_silent() -> bool {
    let volunteer = lock(&ACTIVE).as_ref().is_some_and(|active| active.provider == "vpngate");
    if volunteer { tunnel_failed("The VPN Gate server stopped answering."); }
    volunteer
}

/// The Home line for an active connection, naming the resolver Automatic DNS chose.
fn route(active: &Active) -> String {
    let resolver = match &active.engine {
        Engine::WireGuard(session) => session.resolver.clone(),
        Engine::Masque(session) => session.resolver.clone(),
        Engine::OpenVpn => crate::openvpn::resolver(),
    }.and_then(|resolver| resolver.status());
    let (configuration, configured) = active.mode.split_once('-').unwrap_or((&active.mode, ""));
    let id = resolver.as_ref().and_then(|status| status.resolver).unwrap_or(configuration);
    let entry = if active.entry.is_some() { "masque" } else { "" };
    crate::providers::connected_summary(entry, &active.provider, &active.protocol, (id, resolver.as_ref().map_or(configured, |status| status.protocol)))
}

/// Starts, restarts or stops Tailscale after its switch or an option changed. Waits for a
/// connect in progress, so call it on a thread of its own; the last choice wins.
fn switch_tailscale(change: crate::tailnet::Change) {
    use crate::tailnet::{enabled, sign_out, start, stop, Change};
    let _busy = lock(&BUSY);
    if change != Change::Nothing || !enabled() { stop(); }
    if change == Change::SignOut {
        if let Err(error) = sign_out() { crate::log::warn(&format!("Tailscale could not sign out: {error}")); }
    }
    if enabled() && tunnel_up() { start(); }
}

pub(crate) fn status() -> String {
    // The app polls status, which is a cheap moment to free an idle Tor client.
    crate::control_http::tor::release_idle();
    let mut fields = vec![("ok", "true".to_owned())];
    let connecting = lock(&CONNECTING).clone();
    let active = lock(&ACTIVE);
    if let Some(active) = active.as_ref() {
        let reconnecting = offline()
            || match &active.engine {
                Engine::OpenVpn => crate::openvpn::reconnecting(),
                Engine::WireGuard(session) => session.reconnecting(),
                Engine::Masque(_) => false,
            };
        fields.push(("state", quote(if reconnecting { "reconnecting" } else { "connected" })));
        fields.push(("provider", quote(&active.provider)));
        fields.push(("options", quote(&active.options)));
        fields.push(("message", quote(&active.message)));
        fields.push(("dns", quote(&active.mode)));
        fields.push(("connected_seconds", active.since.elapsed().as_secs().to_string()));
        fields.push(("route", quote(&route(active))));
        if let Some((country, colo)) = &active.exit {
            if !country.is_empty() { fields.push(("country", quote(country))); }
            if !colo.is_empty() { fields.push(("colo", quote(colo))); }
        }
        if let Some(city) = &active.city { fields.push(("city", quote(city))); }
        let resolver = match &active.engine {
            Engine::WireGuard(session) => session.resolver.clone(),
            Engine::Masque(session) => session.resolver.clone(),
            Engine::OpenVpn => crate::openvpn::resolver(),
        };
        if let Some(resolver) = resolver {
            let (queries, errors) = resolver.counts();
            fields.push(("dns_queries", queries.to_string()));
            fields.push(("dns_errors", errors.to_string()));
            if let Some(status) = resolver.status() {
                fields.push(("dns_protocol", quote(status.protocol)));
                if let Some(id) = status.resolver { fields.push(("dns_resolver", quote(id))); }
            }
        }
    } else if let Some(provider) = connecting {
        fields.push(("state", quote("connecting")));
        fields.push(("provider", quote(&provider)));
    } else {
        fields.push(("state", quote("disconnected")));
        if let Some(error) = lock(&LAST_ERROR).as_ref() { fields.push(("message", quote(error))); }
    }
    drop(active);
    fields.push(("tailscale", crate::tailnet::status()));
    fields.push(("kill_switch", crate::kill_switch::armed().to_string()));
    fields.push(("tor_setup", crate::kill_switch::tor_setup_enabled().to_string()));
    object(&fields)
}

pub(crate) fn request(action: &str, first: &str, second: &str) -> String {
    let result = match action {
        // What both apps show: provider and DNS cards, on/off settings, and the line for a chosen route.
        "providers" => return crate::providers::table(),
        "switches" => return crate::switches::table(),
        // The colors and the map, and where a region (its country code and name) is on the map.
        "design" => return crate::design::json(),
        "map_spot" => {
            let mut fields = vec![("ok", "true".to_owned())];
            if let Some((x, y)) = crate::map::place(&first.to_lowercase(), second) { fields.extend([("x", x.to_string()), ("y", y.to_string())]); }
            return object(&fields);
        }
        "route_summary" => return object(&[("ok", "true".into()), ("route", quote(&crate::providers::route_summary(first, second)))]),
        // Automatic's region menu.
        "auto_regions" => crate::attempt::scoped(crate::attempt::DESKTOP, || { crate::attempt::reset(); crate::auto::regions() }),
        // The ids of the switches (switches.rs) that are on, sent at start and whenever one changes,
        // so setup requests made while disconnected take the right route.
        "settings" => {
            let on = |id: &str| first.split(' ').any(|on| on == id);
            crate::kill_switch::arm(on(crate::switches::KILL_SWITCH));
            crate::kill_switch::set_tor(on(crate::switches::TOR_SETUP));
            WINDSCRIBE_DAILY.store(on(crate::switches::DAILY_ACCOUNTS), std::sync::atomic::Ordering::Release);
            if crate::tailnet::enable(on(crate::switches::TAILSCALE)) {
                std::thread::spawn(|| switch_tailscale(crate::tailnet::Change::Nothing));
            }
            crate::tailnet::block_incoming(on(crate::switches::TAILSCALE_BLOCK));
            Ok(success("Settings applied."))
        }
        // One of Tailscale's options (tailnet.rs): its id and what the user typed.
        "tailscale" => crate::tailnet::set(first, second).map(|change| {
            if change != crate::tailnet::Change::Nothing { std::thread::spawn(move || switch_tailscale(change)); }
            success("Saved.")
        }),
        // Android lost its last network; network_changed clears this.
        "network_lost" => {
            OFFLINE.store(true, std::sync::atomic::Ordering::Release);
            NO_NETWORK.store(true, std::sync::atomic::Ordering::Release);
            Ok(success("Network lost."))
        }
        "network_found" => {
            NO_NETWORK.store(false, std::sync::atomic::Ordering::Release);
            Ok(success("Network found."))
        }
        // The desktop's filtering choices for one DNS provider, in its order, and
        // the DNS protocols that the filtering choice `second` does not offer.
        "dns_configurations" => {
            let rows: Vec<String> = crate::dns::dns_configurations(first).map(|(id, label)|
                crate::object(&[("id", crate::quote(id)), ("label", crate::quote(label))])).collect();
            let unavailable: Vec<String> = crate::providers::DNS_PROTOCOLS.iter().map(|(id, _)| *id)
                .filter(|id| !crate::dns::valid_mode(&format!("{second}-{id}"))).map(quote).collect();
            Ok(crate::object(&[("ok", "true".into()), ("configurations", format!("[{}]", rows.join(","))),
                ("unavailable", format!("[{}]", unavailable.join(",")))]))
        }
        "dns_mode" => Ok(object(&[("ok", "true".into()), ("mode", quote(&crate::dns::offered_mode(first, second)))])),
        // The release newer than this app, or "", and its checked APK. No connect or cancel stops these.
        "check_updates" => crate::control_http::control_get("release-mustela").map(|reply| {
            let release = crate::release::latest_tag(&reply).filter(|tag| crate::release::newer_than_running(tag));
            object(&[("ok", "true".into()), ("release", quote(release.unwrap_or_default()))])
        }),
        "download_update" => crate::release::stage(&format!("apk {first}"))
            .map(|path| object(&[("ok", "true".into()), ("path", quote(&path.to_string_lossy()))])),
        "riseup_regions" => crate::attempt::scoped(crate::attempt::DESKTOP, || { crate::attempt::reset(); crate::riseup::regions(crate::providers::first_transport("riseup", first)) }),
        "proton_regions" => crate::attempt::scoped(crate::attempt::DESKTOP, || { crate::attempt::reset(); crate::control::read_service_data(crate::proton::REGIONS) }),
        "vpngate_regions" => crate::attempt::scoped(crate::attempt::DESKTOP, || { crate::attempt::reset(); crate::vpngate::regions() }),
        "windscribe_enroll" => crate::attempt::scoped(crate::attempt::DESKTOP, || {
            crate::attempt::reset();
            let _busy = lock(&BUSY);
            let region = if first.is_empty() { "auto" } else { first };
            *lock(&WINDSCRIBE_REGION) = region.to_owned();
            let ask = crate::windscribe::Ask { daily: daily_accounts(), ..crate::windscribe::Ask::parse(second)? };
            match crate::windscribe::routed(|| crate::windscribe::enroll(region, ask))? {
                crate::windscribe::Enrollment::Profile(config, _) => {
                    save_profile("windscribe", &config)?;
                    Ok(crate::object(&[("ok", "true".into()), ("message", quote("Windscribe profile ready."))]))
                }
                // The sign-in changed; the screen asks for a profile again.
                crate::windscribe::Enrollment::Rotation(reply) => Ok(crate::service_api::with_ok(&reply)),
            }
        }),
        "windscribe_regions" => crate::attempt::scoped(crate::attempt::DESKTOP, || { crate::attempt::reset(); crate::control::read_service_data(crate::windscribe::REGIONS) }),
        "windscribe_account" | "windscribe_signup" | "windscribe_captcha" => {
            let message = match action {
                "windscribe_account" => crate::windscribe::ACCOUNT.to_owned(),
                "windscribe_signup" => crate::windscribe::SIGNUP.to_owned(),
                _ => format!("{}{}", crate::windscribe::CAPTCHA, first.trim()),
            };
            crate::attempt::scoped(crate::attempt::DESKTOP, || { crate::attempt::reset(); crate::control::read_service_data(&message) })
                .map(|data| crate::service_api::with_ok(&data))
        }
        _ => Err("Unsupported operation".into()),
    };
    result.unwrap_or_else(|error| failure(&error))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dns_protocols_a_resolver_lacks_are_reported() {
        assert!(request("dns_configurations", "cloudflare", "cloudflare").contains(r#""unavailable":["doq","dnscrypt"]"#));
        assert!(request("dns_configurations", "quad9", "quad9").contains(r#""unavailable":[]"#));
        assert!(request("dns_mode", "cloudflare", "doq").contains(r#""mode":"cloudflare-auto""#));
    }
    #[test]
    fn status_without_a_tunnel_reports_settings() {
        let text = status();
        assert!(text.contains(r#""state":"disconnected""#));
        assert!(text.contains(r#""kill_switch":"#));
    }
}
