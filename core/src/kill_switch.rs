//! A runtime-only firewall controlled by the administrator-authorized desktop user.
#[cfg(unix)]
use crate::checked;
use crate::{Runner, System};
use crate::sys::{self, ipc};
use std::{fs, io, net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicBool, Ordering}, thread, time::{Duration, Instant}};

pub(crate) const OWNER_FILE: &str = "/usr/local/mustela/owner";
const TOR_OFF: &str = "/usr/local/mustela/state/tor-setup-off";
const LOCK: &str = "/usr/local/mustela/state/block-offline";
const PREFERENCES: &str = "/run/mustela-preferences";
const ARMED: &str = "/run/mustela-killswitch-armed";
const TABLE: &str = "mustela_killswitch";
const COMMENT: &str = "Mustela VPN kill switch";
static FIREWALL_UPDATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
const MAX_REQUEST: u64 = 32_768;

/// The desktop user the installer authorized: a UID on Linux, a SID on Windows.
pub(crate) fn owner() -> Option<String> {
    let owner = fs::read_to_string(sys::path(OWNER_FILE)).ok()?.trim().to_owned();
    let valid = if cfg!(windows) { owner.starts_with("S-1-") && owner != "S-1-5-18" }
        else { owner.parse::<u32>().is_ok_and(|uid| uid != 0) };
    valid.then_some(owner)
}

pub(crate) fn available() -> bool {
    owner() == Some(sys::user_id()) && ipc::available()
}

pub(crate) fn armed() -> bool { crate::sys::path(ARMED).exists() }
pub(crate) fn offline_armed() -> bool { fs::read_to_string(crate::sys::path(ARMED)).as_deref().ok() == Some("offline") }

pub(crate) fn request(message: &str) -> Result<(), String> {
    exchange(message, false).map(drop)
}

pub(crate) fn read_service_data(request: &str) -> Result<String, String> {
    exchange(request,true)
}

pub(crate) fn fetch_https(resource: &str) -> Result<String, String> {
    exchange(&format!("https {resource}"), true)
}

fn exchange(message: &str, expect_data: bool) -> Result<String, String> {
    let cancellable = crate::attempt::source() == crate::attempt::DESKTOP
        && ["wireguard ", "openvpn ", "masque ", "masque-prepare", "warp-enroll", "https ", "riseup-prepare", "wireguard-endpoint ",
            "wireguard-layer ", "masque-layer ", crate::masque::ENDPOINT_REQUEST, "openvpn-vpngate ", "proton-enroll ", crate::vpngate::RESOURCE]
            .iter().any(|prefix| message.starts_with(prefix));
    if cancellable && crate::attempt::cancelled() {
        return Err(crate::attempt::CANCELLED.into());
    }
    let mut stream = ipc::Client::connect().map_err(|e| {
        if cfg!(windows) && e.kind() == std::io::ErrorKind::NotFound {
            return "The Mustela VPN service is not running. Reinstall Mustela VPN, or start the \"Mustela VPN Service\" in Services. \
                Details are in C:\\ProgramData\\MustelaVPN\\service.log.".to_string();
        }
        format!("Mustela VPN firewall service is unavailable: {e}")
    })?;
    // A release download can take several minutes.
    let seconds = if message.starts_with("release-download ") || message.starts_with("service-update ") { 1000 }
        else if message == "sync" || cancellable || message == "masque-prepare" || message.starts_with("https ")
        || message.starts_with("wireguard ") || message.starts_with("openvpn ") || message.starts_with("masque ")
        || message.starts_with("wireguard-layer ") || message.starts_with("masque-layer ") || message.starts_with("openvpn-vpngate ") || message == crate::vpngate::RESOURCE
        || message == crate::proton::REGIONS
        { 90 } else { 16 };
    stream.send(message.as_bytes()).map_err(|e| e.to_string())?;
    let mut output = Vec::new();
    let mut buffer = [0; 1024];
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        if cancellable && crate::attempt::cancelled() {
            drop(stream);
            // The service handles requests in order. Wait for the abandoned
            // request to finish rolling back before another connect is allowed.
            crate::attempt::scoped(-1, || request("sync"))?;
            return Err(crate::attempt::CANCELLED.into());
        }
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(size) if output.len() + size <= (if expect_data { 65_544 } else { 4096 }) =>
                output.extend_from_slice(&buffer[..size]),
            Ok(_) => return Err("Mustela VPN service response is too long.".into()),
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
                && Instant::now() < deadline => {},
            Err(error) => return Err(error.to_string()),
        }
    }
    let reply = String::from_utf8_lossy(&output);
    match reply.as_ref() {
        "ok" if !expect_data => Ok(String::new()),
        data if expect_data && data.starts_with("data\n") => Ok(data[5..].into()),
        "" => Err("No response from the Mustela VPN firewall service.".into()),
        _ => Err(reply.into_owned()),
    }
}

pub(crate) fn prepare(device: &str, protocol: &str, endpoints: &[SocketAddr], guard: bool) -> Result<(), String> {
    let mut message = format!("arm {device} {protocol}");
    for endpoint in endpoints { message.push_str(&format!(" {endpoint}")); }
    crate::user::write_private(&crate::user::data_dir()?.join(format!("{device}.firewall")),message.as_bytes())?;
    if guard {request(&message)} else {Ok(())}
}

pub(crate) fn release() -> Result<(), String> {
    if available() { request("release") } else { Ok(()) }
}

fn preference(path: &str, marker: &str) -> bool {
    if sys::is_admin() { return sys::path(path).is_file(); }
    fs::read_to_string(sys::path(PREFERENCES)).is_ok_and(|settings| settings.lines().any(|line| line == marker))
}

pub(crate) fn tor_setup_enabled() -> bool { !preference(TOR_OFF,"tor-off") }

pub(crate) fn locked() -> bool { preference(LOCK,"locked") }

fn publish_preferences() -> Result<(),String> {
    let mut preferences=String::new();
    if locked() { preferences.push_str("locked\n"); }
    if !tor_setup_enabled() { preferences.push_str("tor-off\n"); }
    fs::write(sys::path(PREFERENCES),preferences).map_err(|error|error.to_string())
}

pub(crate) fn set_lock(enable: bool) -> Result<(), String> {
    request(if enable { "lock" } else { "unlock" })
}

pub(crate) fn after_disconnect() -> Result<(), String> {
    if locked() { request("idle") } else { release() }
}

pub(crate) fn restore() -> Result<(), String> {
    after_disconnect_service().and(publish_preferences())
}

#[derive(Clone, Copy)]
pub(crate) enum SetupRoute { Normal, Tor, Direct }

#[cfg_attr(windows, allow(dead_code))]
fn idle_rules(route: SetupRoute) -> String {
    let enrollment = match route {
        SetupRoute::Normal => String::new(),
        SetupRoute::Tor => format!(
            "meta skuid 0 meta mark {} meta l4proto tcp accept;", crate::tor_setup::RELAY_MARK),
        SetupRoute::Direct => format!(
            "meta skuid 0 meta mark {} tcp dport {{ 80, 443 }} accept;", crate::control_http::SETUP_MARK),
    };
    format!(r#"table inet {TABLE} {{
    comment "{COMMENT}";
    chain outbound {{ type filter hook output priority filter; policy drop;
        oifname "lo" accept;
        meta skuid 0 udp sport 68 udp dport 67 accept;
        {enrollment}
    }}
    chain transit {{ type filter hook forward priority filter; policy drop; }}
}}"#)
}

#[cfg(unix)]
fn idle<R: Runner>(r: &R, route: SetupRoute) -> Result<(), String> {
    let mut script = idle_rules(route);
    if exists(r)? { script.insert_str(0, &format!("delete table inet {TABLE}\n")); }
    checked(r, "nft", &[&script], 6)?;
    fs::write(crate::sys::path(ARMED), "offline").map_err(|e| e.to_string())
}

#[cfg(windows)]
fn idle<R: Runner>(_: &R, route: SetupRoute) -> Result<(), String> {
    windows::idle(route)?;
    fs::write(sys::path(ARMED), "offline").map_err(|e| e.to_string())
}

/// The Windows Filtering Platform form of the nftables rules above.
#[cfg(windows)]
mod windows {
    use super::SetupRoute;
    use crate::sys::wfp::{self, Endpoint, Setup};
    use std::net::SocketAddr;
    use std::sync::Mutex;

    /// The last armed rule set, re-applied once the tunnel adapter exists.
    static ARMED_RULE: Mutex<Option<(String, String, Vec<SocketAddr>)>> = Mutex::new(None);

    pub(super) fn installed() -> Result<bool, String> { wfp::installed() }
    pub(super) fn clear() -> Result<(), String> {
        if let Ok(mut rule) = ARMED_RULE.lock() { *rule = None; }
        wfp::clear()
    }
    pub(super) fn idle(route: SetupRoute) -> Result<(), String> {
        if let Ok(mut rule) = ARMED_RULE.lock() { *rule = None; }
        wfp::block_offline(match route {
            SetupRoute::Normal => Setup::None, SetupRoute::Tor => Setup::Tor, SetupRoute::Direct => Setup::Direct,
        })
    }
    fn apply(device: &str, protocol: &str, endpoints: &[SocketAddr]) -> Result<(), String> {
        // WireGuard's transport belongs to the service, as the socket mark does on Linux.
        // Proton Stealth carries WireGuard over TCP; an entry layer may use either.
        let mut rules: Vec<_> = endpoints.iter().map(|address| Endpoint { address: *address,
            tcp: matches!(protocol, "tcp" | "stealth"), service_only: matches!(protocol, "wireguard" | "stealth" | "layer") }).collect();
        if protocol == "layer" {
            rules.extend(endpoints.iter().map(|address| Endpoint { address: *address, tcp: true, service_only: true }));
        }
        let endpoints = rules;
        // A layered VPN uses both adapters; only the entry layer's server is reached directly.
        let tunnels: &[&str] = if protocol == "layer" { &[device, crate::LAYER_TUNNEL] } else { &[device] };
        wfp::block_except_tunnel(tunnels, &endpoints)
    }
    pub(super) fn arm(_: &str, device: &str, protocol: &str, endpoints: &[SocketAddr]) -> Result<(), String> {
        apply(device, protocol, endpoints)?;
        if let Ok(mut rule) = ARMED_RULE.lock() { *rule = Some((device.into(), protocol.into(), endpoints.to_vec())); }
        Ok(())
    }
    /// Adds the tunnel adapter to an armed kill switch after the adapter appears.
    pub(crate) fn refresh_tunnel() -> Result<(), String> {
        let rule = ARMED_RULE.lock().map_err(|_| "Firewall state unavailable")?.clone();
        match rule { Some((device, protocol, endpoints)) => apply(&device, &protocol, &endpoints), None => Ok(()) }
    }
}
#[cfg(windows)]
pub(crate) use windows::refresh_tunnel;

pub(crate) fn with_control_https<T>(host: &str, request: impl FnOnce(SetupRoute) -> Result<T, String>) -> Result<T, String> {
    if !offline_armed() { return request(SetupRoute::Normal); }
    let _update = FIREWALL_UPDATE.lock().map_err(|_| "Firewall update lock failed")?;
    if !locked() || !offline_armed() {
        return Err("Offline VPN setup requests require the kill switch to be idle.".into());
    }
    crate::attempt::check()?;
    // With the Tor setting on, every request uses Tor except GitHub's (update
    // checks and downloads), which GitHub blocks over Tor. The rest use the
    // scoped direct HTTPS exception.
    let route = if tor_setup_enabled() && !crate::control_http::github_host(host) { SetupRoute::Tor } else { SetupRoute::Direct };
    crate::attempt::scoped(-1, || idle(&System, route))?;
    let result = request(route);
    // Restore the original block even when the desktop cancels the request.
    crate::attempt::scoped(-1, || idle(&System, SetupRoute::Normal))?;
    result
}

pub(crate) fn control_url(resource: &str) -> Option<&'static str> {
    Some(match resource {
        "riseup-gateways" => "https://api.black.riseup.net/3/config/eip-service.json",
        "riseup-cert" => "https://api.black.riseup.net/3/cert",
        "riseup-ca" => "https://black.riseup.net/ca.crt",
        // Fetched over plain HTTP: see control_get.
        "vpngate-servers" => "http://www.vpngate.net/api/iphone/",
        "release-mustela" => {
            static RELEASE_URL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
            RELEASE_URL.get_or_init(|| format!("https://api.github.com/repos/{}/releases/latest",
                option_env!("MUSTELA_RELEASE_REPOSITORY").unwrap_or("UnLovedCookie/MustelaVPN"))).as_str()
        }
        _ => return None,
    })
}

pub(crate) fn control_get(resource: &str) -> Result<String, String> {
    let (host, path) = control_url(resource).and_then(|url| url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")))
        .and_then(|url| url.split_once('/')).ok_or("Unknown VPN control request.")?;
    let limit = if resource == crate::vpngate::RESOURCE { crate::vpngate::LIST_LIMIT } else { crate::control_http::LIMIT };
    // VPN Gate's HTTPS server offers only ciphers rustls refuses, so its
    // list comes over plain HTTP (through Tor when the Tor setting is on).
    let reply = if resource == crate::vpngate::RESOURCE {
        crate::control_http::plain_get(host, &format!("/{path}"), limit)?
    } else {
        crate::control_http::request_limited(host, &format!("/{path}"), http::Method::GET,
            &[("user-agent", "Mustela VPN")], "", limit)?
    };
    if reply.status != 200 { return Err(format!("VPN control endpoint returned HTTP {}", reply.status)); }
    Ok(reply.body)
}

#[cfg(unix)]
fn exists<R: Runner>(r: &R) -> Result<bool, String> {
    let reply = r.run("nft", &["list", "table", "inet", TABLE], 4)?;
    if !reply.success && reply.err.contains("No such file or directory") { return Ok(false); }
    let marker = format!("comment \"{COMMENT}\"");
    if reply.success && reply.out.lines().any(|line| line.trim().trim_end_matches(';') == marker) {
        return Ok(true);
    }
    if reply.success { Err("The firewall table name is already in use.".into()) }
    else { Err(format!("Could not inspect the Mustela VPN firewall: {}", reply.err.trim())) }
}

#[cfg_attr(windows, allow(dead_code))]
fn rules(device: &str, protocol: &str, endpoints: &[SocketAddr]) -> String {
    // A layered VPN uses both adapters; only the entry layer's server is reached directly.
    let layer = if protocol == "layer" { format!("        oifname \"{}\" accept;\n", crate::LAYER_TUNNEL) } else { String::new() };
    let mut script = format!(r#"table inet {TABLE} {{
    comment "{COMMENT}";
    chain outbound {{ type filter hook output priority filter; policy drop;
        oifname "lo" accept;
        oifname "{device}" accept;
{layer}        meta skuid 0 udp sport 68 udp dport 67 ip daddr {{ 255.255.255.255, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }} accept;
"#);
    use std::fmt::Write as _;
    if endpoints.iter().any(SocketAddr::is_ipv6) {
        script.push_str("        ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept;\n");
    }
    for peer in endpoints {
        let family = if peer.is_ipv4() { "ip" } else { "ip6" };
        // An entry layer's socket belongs to the service (root). The MASQUE
        // layer's QUIC socket gets the service mark only after its handshake,
        // so the layer rule matches the owner instead.
        // Proton Stealth (WireGuard over TLS) uses TCP with WireGuard's mark,
        // and an entry layer may be Stealth too.
        let sockets: &[&str] = match protocol {
            "wireguard" => &["meta mark 42427 udp"],
            "stealth" => &["meta mark 42427 tcp"],
            "layer" => &["meta skuid 0 udp", "meta skuid 0 tcp"],
            other => &[other],
        };
        for socket in sockets {
            let _ = writeln!(script, "        {family} daddr {} {socket} dport {} accept;", peer.ip(), peer.port());
        }
    }
    let _ = write!(script, r#"    }}
    chain transit {{ type filter hook forward priority filter; policy drop;
        oifname "{device}" accept;
        iifname "{device}" ct state {{ established, related }} accept;
    }}
}}"#);
    script
}

pub(crate) fn service_arm(device:&str,endpoint:SocketAddr) -> Result<(),String> {
    apply(&System,&format!("arm {device} udp {endpoint}"))
}

pub(crate) fn after_disconnect_service() -> Result<(), String> {
    apply(&System, "idle")
}

fn apply<R: Runner>(r: &R, message: &str) -> Result<(), String> {
    if message == "sync" { return Ok(()); }
    if message == "wireguard-stop" {
        let started = std::time::Instant::now();
        crate::gota::stop()?;
        crate::timing("WireGuard stop", started);
        // A WireGuard exit may run inside a MASQUE entry layer.
        crate::layer::stop_service()?;
        let firewall = after_disconnect_service();
        let dns = crate::routing_service::cleanup();
        crate::timing("WireGuard disconnect in the service", started);
        return firewall.and(dns);
    }
    if let Some(args) = message.strip_prefix("wireguard ") {
        return crate::gota::start(args);
    }
    if message == "openvpn-stop" {
        crate::openvpn::stop()?;
        // An entry layer serves only the OpenVPN session.
        crate::layer::stop_service()?;
        let firewall = after_disconnect_service();
        return firewall.and(crate::routing_service::cleanup());
    }
    if let Some(args) = message.strip_prefix("openvpn ") {
        return crate::openvpn::start(args);
    }
    if let Some(args) = message.strip_prefix("openvpn-vpngate ") {
        return crate::openvpn::start_vpngate(args);
    }
    if let Some(args) = message.strip_prefix("wireguard-layer ") {
        return crate::gota::start_layer(args);
    }
    if let Some(args) = message.strip_prefix("masque-layer ") {
        return crate::masque::start_layer(args);
    }
    if message=="masque-prepare"{return crate::masque::endpoint().map(|_|());}
    if message == "masque-stop" {
        let tunnel = crate::masque::stop();
        // A MASQUE exit may run inside a Proton Stealth entry layer.
        let tunnel = tunnel.and_then(|()| crate::layer::stop_service());
        let firewall = after_disconnect_service();
        return tunnel.and(firewall).and(crate::routing_service::cleanup());
    }
    if let Some(args)=message.strip_prefix("masque ") {
        let (mode,guard)=args.split_once(' ').ok_or("Invalid MASQUE request")?;
        if !matches!(guard,"guard"|"open"){return Err("Invalid guard mode".into());}
        return crate::masque::start(mode,guard=="guard");
    }
    if let Some(device)=message.strip_prefix("live-masque ") {
        if device!=crate::masque::DEVICE || crate::masque::active().is_none(){return Err("No active MASQUE tunnel".into());}
        return apply(r,&format!("live arm {device} udp {}",crate::masque::endpoint()?));
    }
    let _update = FIREWALL_UPDATE.try_lock().map_err(|_| "The firewall is busy with an app request. Try again when it finishes.")?;
    if let Some(rule) = message.strip_prefix("live ") {
        let device = rule.split_whitespace().nth(1).ok_or("Missing tunnel")?;
        if !rule.starts_with("arm ") || !crate::tunnel_has_ipv4_route(r, device) {
            return Err("VPN route changed while enabling the kill switch".into());
        }
        return enable(r, || arm(r, rule));
    }
    match message {
        "tor-setup-on" => remove_marker(crate::sys::path(TOR_OFF)),
        "tor-setup-off" => fs::write(crate::sys::path(TOR_OFF), "off").map_err(|error| error.to_string()),
        "lock" => enable(r, || idle(r, SetupRoute::Normal)),
        "idle" if locked() => idle(r, SetupRoute::Normal),
        "release" if locked() => Err("Turn off the kill switch first.".into()),
        "idle" | "release" => clear(r),
        "unlock" => {
            remove_marker(crate::sys::path(LOCK))?;
            clear(r)
        }
        _ => arm(r, message),
    }
}

fn enable<R: Runner>(r: &R, configure: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    let previous = locked();
    fs::write(crate::sys::path(LOCK), "1").map_err(|error| error.to_string())?;
    if let Err(error) = configure() {
        if !previous {
            remove_marker(crate::sys::path(LOCK))?;
            clear(r)?;
        }
        return Err(error);
    }
    Ok(())
}

fn remove_marker(path: impl AsRef<std::path::Path>) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

fn clear<R: Runner>(r: &R) -> Result<(), String> {
    #[cfg(unix)]
    if exists(r)? { checked(r, "nft", &["delete", "table", "inet", TABLE], 5)?; }
    #[cfg(windows)]
    { let _ = r; if windows::installed()? { windows::clear()?; } }
    remove_marker(crate::sys::path(ARMED))
}

fn arm<R: Runner>(r: &R, message: &str) -> Result<(), String> {
    let mut args = message.split_ascii_whitespace();
    let (Some("arm"), Some(device), Some(protocol @ ("udp" | "tcp" | "wireguard" | "stealth" | "layer"))) =
        (args.next(), args.next(), args.next()) else { return Err("Invalid firewall request.".into()); };
    if device != crate::TUNNEL { return Err("Invalid firewall request.".into()); }
    let endpoints = args.map(str::parse::<SocketAddr>).collect::<Result<Vec<_>,_>>()
        .map_err(|_| "The kill switch needs numeric VPN endpoints.")?;
    if endpoints.is_empty() || endpoints.len() > 1024 || endpoints.iter().any(|peer| {
        let ip: IpAddr = peer.ip();
        peer.port() == 0 || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast()
            || matches!(peer, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.ip().to_ipv4_mapped().is_some())
    }) { return Err("Invalid VPN endpoints for the kill switch.".into()); }
    #[cfg(unix)]
    let script = {
        let mut script = rules(device, protocol, &endpoints);
        if exists(r)? { script.insert_str(0, &format!("delete table inet {TABLE}\n")); }
        script
    };
    // Publish the marker before applying the rule so a lost reply can still be recovered.
    let was_armed = armed();
    fs::write(crate::sys::path(ARMED), device).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    let applied = checked(r, "nft", &[&script], 6).map(drop);
    #[cfg(windows)]
    let applied = { let _ = r; windows::arm(message, device, protocol, &endpoints) };
    if let Err(error) = applied {
        if !was_armed { let _ = fs::remove_file(crate::sys::path(ARMED)); }
        return Err(error);
    }
    Ok(())
}

fn is_download(message: &str) -> bool {
    message.starts_with("https ") || message == crate::proton::REGIONS || message == crate::vpngate::RESOURCE
}

/// The reply to a download request (see `is_download`).
fn download(message: &str) -> Result<String, String> {
    if message == crate::proton::REGIONS {
        return crate::proton::regions().map(|regions| format!("data\n{regions}"));
    }
    if message == crate::vpngate::RESOURCE {
        return crate::vpngate::service_summary().map(|summary| format!("data\n{summary}"));
    }
    let resource = message.strip_prefix("https ").ok_or("Unknown download.")?;
    control_get(resource).map(|body| format!("data\n{body}"))
}

pub(crate) fn start(stop: &'static AtomicBool) -> Result<Option<thread::JoinHandle<()>>, String> {
    let Some(uid) = owner() else { return Ok(None); };
    let listener = ipc::Listener::bind()?;
    Ok(Some(thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok(mut stream) => {
                    if stop.load(Ordering::Relaxed) { break; }
                    let request = stream.read_request(MAX_REQUEST);
                    if stream.peer().as_deref() != Some(uid.as_str()) { continue; }
                    if let Some(args) = request.as_deref().and_then(|message| message.strip_prefix("release-download ")) {
                        let args = args.to_owned();
                        thread::spawn(move || {
                            let reply = crate::attempt::scoped(stream.source(), || crate::update::stage(&args))
                                .map(|path| format!("data\n{}", path.display()))
                                .unwrap_or_else(|error| error);
                            stream.reply(reply.as_bytes());
                        });
                        continue;
                    }
                    // Automatic's Proton comparison times servers for up to
                    // a second, so it runs beside other requests.
                    if let Some(args) = request.as_deref().and_then(|message| message.strip_prefix(crate::proton::FASTEST)) {
                        let args = args.to_owned();
                        thread::spawn(move || {
                            let reply = crate::proton::service_fastest(&args).map(|data| format!("data\n{data}"))
                                .unwrap_or_else(|error| error);
                            stream.reply(reply.as_bytes());
                        });
                        continue;
                    }
                    // Downloads (provider lists, setup files) can take seconds
                    // over Tor. They change no tunnel state, so they run beside
                    // other requests: a background refresh used to hold up the
                    // next connect until it finished (5 to 10 s for Riseup).
                    if let Some(message) = request.as_deref().filter(|message| is_download(message)) {
                        let message = message.to_owned();
                        thread::spawn(move || {
                            let reply = crate::attempt::scoped(stream.source(), || download(&message))
                                .unwrap_or_else(|error| error);
                            stream.reply(reply.as_bytes());
                        });
                        continue;
                    }
                    if let Some(tag) = request.as_deref().and_then(|message| message.strip_prefix("service-update ")) {
                        let tag = tag.to_owned();
                        thread::spawn(move || {
                            let reply = crate::attempt::scoped(stream.source(), || crate::update::update_service(&tag))
                                .map(|()| String::from("ok"))
                                .unwrap_or_else(|error| error);
                            stream.reply(reply.as_bytes());
                        });
                        continue;
                    }
                    let response = if let Some(message) = request {
                        let result = crate::attempt::scoped(stream.source(), || {
                            if message == "warp-enroll" {
                                return crate::wireguard::service_enroll_warp().map(|()| String::from("ok"));
                            }
                            if let Some(request) = message.strip_prefix("proton-enroll") {
                                return crate::wireguard::service_enroll_proton(request.trim()).map(|()| String::from("ok"));
                            }
                            if message == crate::masque::ENDPOINT_REQUEST {
                                return crate::masque::endpoint().map(|endpoint| format!("data\n{endpoint}"));
                            }
                            if let Some(id) = message.strip_prefix("wireguard-endpoint ") {
                                let provider=crate::wireguard::Provider::from_id(id).ok_or("Unknown WireGuard provider")?;
                                // A second line marks a Proton Stealth (TCP) peer for the kill switch.
                                let stealth = if crate::wireguard::stealth(provider) { "\nstealth" } else { "" };
                                return crate::wireguard::pinned_profile(provider,false)
                                    .map(|(_,endpoint)| format!("data\n{endpoint}{stealth}"));
                            }
                            for (prefix,legacy) in [("wireguard-import ",false),("wireguard-migrate ",true)] {
                                if let Some(payload)=message.strip_prefix(prefix) {
                                    let (id,profile)=payload.split_once(' ').ok_or("Missing WireGuard profile")?;
                                    let provider=crate::wireguard::Provider::from_id(id).ok_or("Unknown WireGuard provider")?;
                                    return crate::wireguard::service_import(provider,profile,legacy).map(|()| String::from("ok"));
                                }
                            }
                            if message=="riseup-prepare" {
                                return crate::riseup::service_credentials().map(|()| String::from("ok"));
                            }
                            if let Some(payload)=message.strip_prefix("riseup-migrate ") {
                                let (name,pem)=payload.split_once(' ').ok_or("Missing Riseup credential")?;
                                return crate::riseup::service_import(name,pem).map(|()| String::from("ok"));
                            }
                            apply(&System, &message).map(|()| String::from("ok"))
                        });
                        let result = result.and_then(|reply| {
                            if matches!(message.as_str(),"lock"|"unlock"|"tor-setup-on"|"tor-setup-off") ||
                                message.starts_with("live ") || message.starts_with("live-masque ") { publish_preferences()?; }
                            if message == "unlock" && crate::openvpn::active().is_none()
                                && crate::gota::active().is_none() && crate::masque::active().is_none() {
                                crate::routing_service::cleanup()?;
                            }
                            Ok(reply)
                        });
                        result.unwrap_or_else(|error| error)
                    } else { "Invalid firewall request.".into() };
                    stream.reply(response.as_bytes());
                    crate::routing_service::notify_change();
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                // A Windows pipe client can disconnect before its connection completes.
                Err(e) if cfg!(windows) && !stop.load(Ordering::Relaxed) => {
                    eprintln!("Mustela VPN firewall listener: {e}");
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => { eprintln!("Mustela VPN firewall listener: {e}"); break; }
            }
        }
        drop(listener);
    })))
}

pub(crate) fn stop(handle: thread::JoinHandle<()>) {
    ipc::wake();
    let _ = handle.join();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn setup_exceptions_are_separate_and_limited_to_marked_service_sockets() {
        let offline = idle_rules(SetupRoute::Normal);
        let tor = idle_rules(SetupRoute::Tor);
        let direct = idle_rules(SetupRoute::Direct);
        assert!(!offline.contains("meta mark"));
        assert!(tor.contains("meta skuid 0 meta mark 42428 meta l4proto tcp accept"));
        assert!(!tor.contains("42429"));
        assert!(direct.contains("meta skuid 0 meta mark 42429 tcp dport { 80, 443 } accept"));
        assert!(!direct.contains("42428"));
        for rules in [offline, tor, direct] {
            assert_eq!(rules.matches("policy drop").count(), 2);
            assert!(!rules.contains("udp dport 53"));
        }
    }
    #[test]
    fn github_requests_never_use_tor() {
        for host in ["api.github.com", "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"] {
            assert!(crate::control_http::github_host(host), "{host}");
        }
        for host in ["api.black.riseup.net", "www.vpngate.net", "notgithub.com", "github.com.example"] {
            assert!(!crate::control_http::github_host(host), "{host}");
        }
    }
    #[test]
    fn control_requests_use_only_fixed_provider_resources() {
        assert!(control_url("riseup-gateways").unwrap().ends_with("/3/config/eip-service.json"));
        assert!(control_url("vpngate-servers").unwrap().starts_with("http://www.vpngate.net/"));
        for target in ["https://example.com/", "riseup-cert/other", "release-mustela\nanything"] {
            assert!(control_url(target).is_none());
        }
    }
    #[test]
    fn firewall_rules_default_to_drop_and_scope_transport_exceptions() {
        let endpoints = ["192.0.2.4:2408".parse().unwrap(), "[2001:db8::4]:2408".parse().unwrap()];
        let script = rules("mustela0", "udp", &endpoints);
        assert_eq!(script.matches("policy drop").count(), 2);
        assert!(script.contains("ip daddr 192.0.2.4 udp dport 2408 accept"));
        assert!(script.contains("ip6 daddr 2001:db8::4 udp dport 2408 accept"));
        assert!(script.contains("oifname \"mustela0\" accept"));
        assert!(!script.contains("oifname \"wlan0\" accept"));
        assert!(!script.contains(crate::LAYER_TUNNEL));
        // Proton Stealth admits only the service's marked TCP connection to its server.
        let stealth = rules("mustela0", "stealth", &["192.0.2.5:443".parse().unwrap()]);
        assert!(stealth.contains("ip daddr 192.0.2.5 meta mark 42427 tcp dport 443 accept"));
        assert!(!stealth.contains("udp dport 443"));
    }

    #[test]
    fn layered_rules_admit_both_adapters_and_only_the_entry_server() {
        let script = rules("mustela0", "layer", &["192.0.2.4:2408".parse().unwrap()]);
        assert!(script.contains("oifname \"mustela0\" accept"));
        // The rules name the platform's entry adapter, which differs on Windows.
        assert!(script.contains(&format!("oifname \"{}\" accept", crate::LAYER_TUNNEL)));
        assert!(script.contains("ip daddr 192.0.2.4 meta skuid 0 udp dport 2408 accept"));
        // A Proton Stealth entry layer reaches its server over TCP.
        assert!(script.contains("ip daddr 192.0.2.4 meta skuid 0 tcp dport 2408 accept"));
        assert_eq!(script.matches("policy drop").count(), 2);
    }

    #[test]
    fn invalid_firewall_requests_are_rejected_before_nft() {
        struct NoCommands;
        impl Runner for NoCommands {
            fn run(&self, _: &str, _: &[&str], _: u64) -> Result<crate::Reply, String> {
                panic!("invalid request reached nft");
            }
        }
        for request in ["arm wlan0 udp 192.0.2.4:2408", "arm arbitrary0 tcp 192.0.2.4:2408",
            "arm mustela0 udp peer.example:2408", "arm mustela0 udp 127.0.0.1:53",
            "arm mustela0 udp [::ffff:192.0.2.4]:2408", "arm mustela0 udp 192.0.2.4:0"] {
            assert!(apply(&NoCommands, request).is_err(), "{request}");
        }
    }
}
