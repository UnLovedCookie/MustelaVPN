//! The kill switch: a runtime-only firewall (nftables on Linux, WFP on
//! Windows) that the service applies for the authorized desktop user.
#[cfg(unix)]
use crate::checked;
use crate::{Runner, System};
use crate::sys;
use std::{fs, io, net::{IpAddr, SocketAddr}};

const TOR_OFF: &str = "/usr/local/mustela/state/tor-setup-off";
const LOCK: &str = "/usr/local/mustela/state/block-offline";
const PREFERENCES: &str = "/run/mustela-preferences";
const ARMED: &str = "/run/mustela-killswitch-armed";
const TABLE: &str = "mustela_killswitch";
const COMMENT: &str = "Mustela VPN kill switch";
/// DHCP keeps the physical network configured, and reaches only the local network.
#[cfg_attr(windows, allow(dead_code))]
const DHCP: &str = "meta skuid 0 udp sport 68 udp dport 67 ip daddr { 255.255.255.255, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept;";
/// Serializes firewall changes. It is held only while rules are written,
/// never for a whole download: a setup request (a provider list over Tor can
/// take many seconds) used to hold it throughout, so a connect or disconnect
/// that arrived meanwhile failed with "The firewall is busy". The counts are
/// the setup requests in flight that need the offline block opened for them.
static FIREWALL_UPDATE: std::sync::Mutex<Openings> = std::sync::Mutex::new(Openings { tor: 0, direct: 0, probe: 0 });

/// Setup requests and Automatic's comparisons (`probe`) in flight while the kill switch blocks offline traffic.
#[derive(Clone, Copy, Default)]
struct Openings { tor: usize, direct: usize, probe: usize }

impl Openings {
    fn route(&mut self, route: SetupRoute) -> Option<&mut usize> {
        match route { SetupRoute::Normal => None, SetupRoute::Tor => Some(&mut self.tor), SetupRoute::Direct => Some(&mut self.direct) }
    }
}

/// The firewall lock. Its data is only counts, so a panic elsewhere while it
/// was held must not leave every later request failing.
fn firewall_update() -> std::sync::MutexGuard<'static, Openings> {
    FIREWALL_UPDATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether the kill switch stops Automatic's timing and speed tests from reaching servers: they run in
/// the service, which opens the offline block for them (`with_probe_window`), but not while a tunnel is armed.
pub(crate) fn probes_blocked() -> bool { armed() && !(offline_armed() && sys::is_admin()) }
pub(crate) fn armed() -> bool { crate::sys::path(ARMED).exists() }
pub(crate) fn offline_armed() -> bool { fs::read_to_string(crate::sys::path(ARMED)).as_deref().ok() == Some("offline") }

/// Saved for turning the kill switch on later in the connection.
pub(crate) const RULE: &str = "firewall-rule";

pub(crate) fn prepare(device: &str, protocol: &str, endpoints: &[SocketAddr], guard: bool) -> Result<(), String> {
    let mut message = format!("arm {device} {protocol}");
    for endpoint in endpoints { message.push_str(&format!(" {endpoint}")); }
    crate::store::save(RULE, &message)?;
    if guard {crate::control::request(&message)} else {Ok(())}
}

pub(crate) fn release() -> Result<(), String> {
    if crate::control::available() { crate::control::request("release") } else { Ok(()) }
}

fn preference(path: &str, marker: &str) -> bool {
    if sys::is_admin() { return sys::path(path).is_file(); }
    fs::read_to_string(sys::path(PREFERENCES)).is_ok_and(|settings| settings.lines().any(|line| line == marker))
}

pub(crate) fn tor_setup_enabled() -> bool { !preference(TOR_OFF,"tor-off") }

pub(crate) fn locked() -> bool { preference(LOCK,"locked") }

pub(crate) fn publish_preferences() -> Result<(),String> {
    let mut preferences=String::new();
    if locked() { preferences.push_str("locked\n"); }
    if !tor_setup_enabled() { preferences.push_str("tor-off\n"); }
    fs::write(sys::path(PREFERENCES),preferences).map_err(|error|error.to_string())
}

pub(crate) fn set_lock(enable: bool) -> Result<(), String> {
    crate::control::request(if enable { "lock" } else { "unlock" })
}

pub(crate) fn after_disconnect() -> Result<(), String> {
    if locked() { crate::control::request("idle") } else { release() }
}

pub(crate) fn restore() -> Result<(), String> {
    after_disconnect_service().and(publish_preferences())
}

#[derive(Clone, Copy)]
pub(crate) enum SetupRoute { Normal, Tor, Direct }

#[cfg_attr(windows, allow(dead_code))]
fn idle_rules(open: Openings) -> String {
    let mut enrollment = String::new();
    if open.tor > 0 {
        enrollment.push_str(&format!("meta skuid 0 meta mark {} meta l4proto tcp accept;", crate::control_http::tor::RELAY_MARK));
    }
    if open.direct > 0 {
        enrollment.push_str(&format!("\n        meta skuid 0 meta mark {} tcp dport 443 accept;", crate::control_http::SETUP_MARK));
    }
    // Automatic's timing and speed tests: the service's sockets carrying the tunnels' own mark.
    #[cfg(unix)]
    if open.probe > 0 {
        enrollment.push_str(&format!("\n        meta skuid 0 meta mark {} accept;", crate::gota::MARK));
    }
    format!(r#"table inet {TABLE} {{
    comment "{COMMENT}";
    chain outbound {{ type filter hook output priority filter; policy drop;
        oifname "lo" accept;
        {DHCP}
        {enrollment}
    }}
    chain transit {{ type filter hook forward priority filter; policy drop; }}
}}"#)
}

/// The rules in force, for `repair`.
#[cfg(unix)]
static CURRENT: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// Replaces the firewall table in one step.
#[cfg(unix)]
fn install<R: Runner>(r: &R, rules: String) -> Result<(), String> {
    let replace = if exists(r)? { format!("delete table inet {TABLE}\n") } else { String::new() };
    crate::nft::apply(r, &(replace + &rules))?;
    *CURRENT.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = rules;
    Ok(())
}

/// Puts the rules back if another program removed them.
#[cfg(unix)]
pub(crate) fn repair() -> Result<(), String> {
    let _update = firewall_update();
    let rules = CURRENT.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    if !armed() || rules.is_empty() || exists(&System)? { return Ok(()); }
    eprintln!("Mustela VPN: another program removed the kill switch, so it is being restored");
    install(&System, rules)
}

#[cfg(unix)]
fn idle<R: Runner>(r: &R, open: Openings) -> Result<(), String> {
    install(r, idle_rules(open))?;
    fs::write(crate::sys::path(ARMED), "offline").map_err(|e| e.to_string())
}

#[cfg(windows)]
fn idle<R: Runner>(_: &R, open: Openings) -> Result<(), String> {
    windows::idle(open)?;
    fs::write(sys::path(ARMED), "offline").map_err(|e| e.to_string())
}

/// The Windows Filtering Platform form of the nftables rules above.
#[cfg(windows)]
mod windows {
    use super::Openings;
    use crate::sys::wfp::{self, Endpoint};
    use std::net::SocketAddr;
    use std::sync::Mutex;

    /// The last armed rule set, re-applied once the tunnel adapter exists.
    static ARMED_RULE: Mutex<Option<(String, String, Vec<SocketAddr>)>> = Mutex::new(None);

    pub(super) fn installed() -> Result<bool, String> { wfp::installed() }
    pub(super) fn clear() -> Result<(), String> {
        if let Ok(mut rule) = ARMED_RULE.lock() { *rule = None; }
        wfp::clear()
    }
    pub(super) fn idle(open: Openings) -> Result<(), String> {
        if let Ok(mut rule) = ARMED_RULE.lock() { *rule = None; }
        wfp::block_offline(open.tor > 0, open.direct > 0, open.probe > 0)
    }
    fn apply(device: &str, protocol: &str, endpoints: &[SocketAddr]) -> Result<(), String> {
        // MASQUE uses UDP (HTTP/3) and falls back to TCP (HTTP/2); an entry layer may use either.
        let transports: &[bool] = match protocol { "tcp" | "stealth" => &[true], "masque" | "layer" => &[false, true], _ => &[false] };
        let endpoints: Vec<_> = endpoints.iter()
            .flat_map(|address| transports.iter().map(|tcp| Endpoint { address: *address, tcp: *tcp })).collect();
        // A layered VPN uses both adapters; only the entry layer's server is reached directly.
        // Tailscale's leads only to the client in the service, whose own packets take the tunnel.
        let mut tunnels = vec![device, crate::TAILNET_TUNNEL];
        if protocol == "layer" { tunnels.push(crate::LAYER_TUNNEL); }
        wfp::block_except_tunnel(&tunnels, &endpoints)
    }
    pub(super) fn arm(_: &str, device: &str, protocol: &str, endpoints: &[SocketAddr]) -> Result<(), String> {
        apply(device, protocol, endpoints)?;
        if let Ok(mut rule) = ARMED_RULE.lock() { *rule = Some((device.into(), protocol.into(), endpoints.to_vec())); }
        Ok(())
    }
    /// Adds the tunnel adapter to an armed kill switch after the adapter appears.
    pub(crate) fn refresh_tunnel() -> Result<(), String> {
        let _update = super::firewall_update();
        let rule = ARMED_RULE.lock().map_err(|_| "Firewall state unavailable")?.clone();
        match rule { Some((device, protocol, endpoints)) => apply(&device, &protocol, &endpoints), None => Ok(()) }
    }
}
#[cfg(windows)]
pub(crate) use windows::refresh_tunnel;

pub(crate) fn with_control_https<T>(host: &str, request: impl FnOnce(SetupRoute) -> Result<T, String>) -> Result<T, String> {
    if !offline_armed() { return request(SetupRoute::Normal); }
    // With the Tor setting on, every request uses Tor except to hosts that
    // refuse Tor, which use the scoped direct HTTPS exception.
    let route = if tor_setup_enabled() && !crate::control_http::refuses_tor(host) { SetupRoute::Tor } else { SetupRoute::Direct };
    {
        let mut open = firewall_update();
        if !locked() || !offline_armed() {
            return Err("Offline VPN setup requests require the kill switch to be idle.".into());
        }
        crate::attempt::check()?;
        let mut wanted = *open;
        if let Some(count) = wanted.route(route) { *count += 1; }
        // Requests beside this one may have opened the same route already.
        if open.route(route).is_some_and(|count| *count == 0) {
            crate::attempt::scoped(-1, || idle(&System, wanted))?;
        }
        *open = wanted;
    }
    // The lock is released while the request runs, so a connect, disconnect
    // or other setup request is not held up by a slow download.
    let result = request(route);
    // Close this request's opening even when the desktop cancels it. A
    // connect that armed the tunnel rules meanwhile already removed it.
    let mut open = firewall_update();
    if let Some(count) = open.route(route) { *count = count.saturating_sub(1); }
    let closes = open.route(route).is_some_and(|count| *count == 0);
    if closes && locked() && offline_armed() {
        crate::attempt::scoped(-1, || idle(&System, *open))?;
    }
    result
}

/// Runs `work` (Automatic's comparison, in the service) with the offline block open to the
/// service's marked sockets, as `with_control_https` does for a setup request.
pub(crate) fn with_probe_window<T>(work: impl FnOnce() -> T) -> Result<T, String> {
    if !offline_armed() { return Ok(work()); }
    {
        let mut open = firewall_update();
        if !locked() || !offline_armed() {
            return Err("Offline VPN comparisons require the kill switch to be idle.".into());
        }
        crate::attempt::check()?;
        let mut wanted = *open;
        wanted.probe += 1;
        if open.probe == 0 { crate::attempt::scoped(-1, || idle(&System, wanted))?; }
        *open = wanted;
    }
    let result = work();
    let mut open = firewall_update();
    open.probe = open.probe.saturating_sub(1);
    if open.probe == 0 && locked() && offline_armed() { crate::attempt::scoped(-1, || idle(&System, *open))?; }
    Ok(result)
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
    // Tailscale's adapter leads only to the client in the service, whose own packets take the tunnel.
    let tailnet = crate::TAILNET_TUNNEL;
    let mut script = format!(r#"table inet {TABLE} {{
    comment "{COMMENT}";
    chain outbound {{ type filter hook output priority filter; policy drop;
        oifname "lo" accept;
        oifname "{device}" accept;
        oifname "{tailnet}" accept;
{layer}        {DHCP}
"#);
    use std::fmt::Write as _;
    if endpoints.iter().any(SocketAddr::is_ipv6) {
        script.push_str("        ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept;\n");
    }
    for peer in endpoints {
        let family = if peer.is_ipv4() { "ip" } else { "ip6" };
        // The sockets of MASQUE and of an entry layer belong to the service
        // (root); MASQUE's QUIC socket has no mark, so these rules match the
        // owner. OpenVPN's must match the mark: with kernel offload its
        // packets keep the owner of the app that sent them, but carry the
        // socket's mark. Only a privileged program can set one.
        // Proton Stealth (WireGuard over TLS) uses TCP with the same mark,
        // and an entry layer may be Stealth too.
        let sockets: &[&str] = match protocol {
            "masque" | "layer" => &["meta skuid 0 udp", "meta skuid 0 tcp"],
            "tcp" | "stealth" => &["meta mark 42427 tcp"],
            _ => &["meta mark 42427 udp"],
        };
        for socket in sockets {
            let _ = writeln!(script, "        {family} daddr {} {socket} dport {} accept;", peer.ip(), peer.port());
        }
    }
    let _ = write!(script, r#"    }}
    chain transit {{ type filter hook forward priority filter; policy drop;
        oifname "{device}" accept;
        iifname "{device}" {}
    }}
}}"#, crate::nft::REPLIES);
    script
}

/// The rule for a MASQUE tunnel: UDP to its HTTP/3 endpoint and TCP to the
/// HTTP/2 endpoint it falls back to, both on port 443.
pub(crate) fn masque_rule(device: &str, endpoint: SocketAddr) -> String {
    let tcp = match endpoint { SocketAddr::V4(v4) => crate::connect_ip::tcp_peer(*v4.ip()), other => other };
    format!("arm {device} masque {endpoint} {tcp}")
}

pub(crate) fn service_arm_masque(device:&str,endpoint:SocketAddr) -> Result<(),String> {
    apply(&System,&masque_rule(device, endpoint))
}

pub(crate) fn after_disconnect_service() -> Result<(), String> {
    apply(&System, "idle")
}

/// Applies a firewall request in the service: `arm ...`, `live ...`, `lock`,
/// `unlock`, `idle`, `release`, `tor-setup-on` or `tor-setup-off`.
pub(crate) fn apply<R: Runner>(r: &R, message: &str) -> Result<(), String> {
    if message == "sync" { return Ok(()); }
    // Waits only for another rule change: setup downloads do not hold the
    // lock while they run.
    let open = firewall_update();
    if let Some(rule) = message.strip_prefix("live ") {
        let device = rule.split_whitespace().nth(1).ok_or("Missing tunnel")?;
        if !rule.starts_with("arm ") || !crate::tunnel_has_ipv4_route(device) {
            return Err("VPN route changed while enabling the kill switch".into());
        }
        eprintln!("Mustela VPN: the app turns the kill switch on, with a VPN connected");
        return enable(r, || arm(r, rule));
    }
    if matches!(message, "lock" | "unlock") { eprintln!("Mustela VPN: the app turns the kill switch {}", if message == "lock" { "on" } else { "off" }); }
    match message {
        "tor-setup-on" => remove_marker(crate::sys::path(TOR_OFF)),
        "tor-setup-off" => fs::write(crate::sys::path(TOR_OFF), "off").map_err(|error| error.to_string()),
        // Setup requests still running keep their openings.
        "lock" => enable(r, || idle(r, *open)),
        "idle" if locked() => idle(r, *open),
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
    let (Some("arm"), Some(device), Some(protocol @ ("udp" | "tcp" | "masque" | "wireguard" | "stealth" | "layer"))) =
        (args.next(), args.next(), args.next()) else { return Err("Invalid firewall request.".into()); };
    if device != crate::TUNNEL { return Err("Invalid firewall request.".into()); }
    let endpoints = args.map(str::parse::<SocketAddr>).collect::<Result<Vec<_>,_>>()
        .map_err(|_| "The kill switch needs numeric VPN endpoints.")?;
    if endpoints.is_empty() || endpoints.len() > 1024 || endpoints.iter().any(|peer| {
        let ip: IpAddr = peer.ip();
        peer.port() == 0 || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast()
            || matches!(peer, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.ip().to_ipv4_mapped().is_some())
    }) { return Err("Invalid VPN endpoints for the kill switch.".into()); }
    // Publish the marker before applying the rule so a lost reply can still be recovered.
    let was_armed = armed();
    fs::write(crate::sys::path(ARMED), device).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    let applied = install(r, rules(device, protocol, &endpoints));
    #[cfg(windows)]
    let applied = { let _ = r; windows::arm(message, device, protocol, &endpoints) };
    if let Err(error) = applied {
        if !was_armed { let _ = fs::remove_file(crate::sys::path(ARMED)); }
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn setup_exceptions_are_separate_and_limited_to_marked_service_sockets() {
        let offline = idle_rules(Openings::default());
        let tor = idle_rules(Openings { tor: 1, direct: 0, probe: 0 });
        let direct = idle_rules(Openings { tor: 0, direct: 2, probe: 0 });
        let both = idle_rules(Openings { tor: 1, direct: 1, probe: 0 });
        assert!(both.contains("meta mark 42428 meta l4proto tcp accept") && both.contains("meta mark 42429 tcp dport 443 accept"));
        assert_eq!(both.matches("policy drop").count(), 2);
        assert!(!offline.contains("meta mark"));
        #[cfg(unix)]
        {
            let probe = idle_rules(Openings { probe: 1, ..Openings::default() });
            assert!(probe.contains("meta skuid 0 meta mark 42427 accept;") && !probe.contains("42428") && !probe.contains("42429"));
        }
        assert!(tor.contains("meta skuid 0 meta mark 42428 meta l4proto tcp accept"));
        assert!(!tor.contains("42429"));
        assert!(direct.contains("meta skuid 0 meta mark 42429 tcp dport 443 accept"));
        assert!(!direct.contains("42428"));
        for rules in [offline, tor, direct] {
            assert_eq!(rules.matches("policy drop").count(), 2);
            assert!(!rules.contains("udp dport 53"));
        }
    }
    #[test]
    fn firewall_rules_default_to_drop_and_scope_transport_exceptions() {
        let endpoints = ["192.0.2.4:2408".parse().unwrap(), "[2001:db8::4]:2408".parse().unwrap()];
        let script = rules("mustela0", "udp", &endpoints);
        assert_eq!(script.matches("policy drop").count(), 2);
        assert!(script.contains("ip daddr 192.0.2.4 meta mark 42427 udp dport 2408 accept"));
        assert!(script.contains("ip6 daddr 2001:db8::4 meta mark 42427 udp dport 2408 accept"));
        assert!(script.contains("oifname \"mustela0\" accept"));
        assert!(!script.contains("oifname \"wlan0\" accept"));
        assert!(!script.contains(crate::LAYER_TUNNEL));
        // OpenVPN and Proton Stealth admit only the service's marked connection to its server.
        let masque = rules("mustela0", "masque", &["162.159.198.1:443".parse().unwrap(), "162.159.198.2:443".parse().unwrap()]);
        for host in ["162.159.198.1", "162.159.198.2"] {
            assert!(masque.contains(&format!("ip daddr {host} meta skuid 0 udp dport 443 accept;")));
            assert!(masque.contains(&format!("ip daddr {host} meta skuid 0 tcp dport 443 accept;")));
        }
        assert_eq!(masque_rule("mustela0", "162.159.198.1:443".parse().unwrap()),
            "arm mustela0 masque 162.159.198.1:443 162.159.198.2:443");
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
