//! A control plane. Established system backends handle encryption and packets.
pub mod atomic;
mod attempt;
mod control_http;
mod json;
use json::{failure, object, quote, success};
mod dns;
/// Opens a file of the user's own, such as the log, to append to. Refuses a link.
pub fn append_private_file(path: &std::path::Path) -> std::io::Result<std::fs::File> { sys::append_private_file(path) }
/// Prepares the app's process. Call it first, while the process has one thread.
pub fn start_app() { #[cfg(unix)] sys::app_group::drop_rights(); }
/// Whether this is the installed app, the only one that may use the service. On Windows the service alone checks that.
pub fn is_installed_app() -> bool {
    #[cfg(unix)] { sys::app_group::is_installed_app() }
    #[cfg(windows)] { true }
}
/// The installed app.
#[cfg(unix)] pub use sys::app_group::APP;
/// Whether this process has root or administrator rights.
pub fn is_admin() -> bool { sys::is_admin() }
/// A country's English name from its 2-letter code; the code itself when unknown.
pub fn country_name(code: &str) -> String { proton::country_title(code) }
pub use dns::{dns_configurations, offered_mode as dns_mode, valid_mode as valid_dns_mode};
mod runner;
use runner::checked;
pub use runner::{Reply, Runner, System};
mod desktop;
use desktop::State;
pub use desktop::{invoke, request};
mod session;
mod dns_setup;
mod routing_service;
mod ipv6;
mod connect_options;
mod md5;
pub mod fallback;
pub mod providers;
pub mod switches;
pub mod design;
pub mod map;
mod control;
mod service_api;
pub mod store;
use service_api::with_ok;
mod kill_switch;
mod masque;
#[cfg(unix)]
mod mtu;
#[cfg(unix)]
mod route_guard;
#[cfg(unix)]
mod firewall_watch;
#[cfg_attr(windows, allow(dead_code))]
mod nft;
mod connect_ip;
mod fair_queue;
mod openvpn;
mod openvpn_profile;
pub mod openvpn3_client;
mod user;
mod wireguard;
mod wireguard_profile;
mod wireguard_watch;
pub mod signing;
mod release;
mod update;
pub use update::service_version;
mod warp;
mod proton;
mod windscribe;
mod gota;
mod layer;
mod setup_hops;
mod setup_route;
mod setup_tunnel;
mod auto;
pub use auto::openvpn_speed;
#[allow(dead_code)] mod tunnel_stream;
mod vpngate;
mod vpngate_connect;
mod sys;
mod riseup_servers;
/// Android builds these packets. Here only Tailscale reads one.
#[allow(dead_code)] mod packet;
mod tailnet;
mod tailnet_link;
pub mod riseup;
use std::time::{Duration, Instant};

#[cfg(unix)]
pub const TUNNEL: &str = "mustela0";
/// The Wintun adapter's name, shown in Windows network settings.
#[cfg(windows)]
pub const TUNNEL: &str = "MustelaVPN";
/// The entry layer's adapter when one VPN runs inside another.
#[cfg(unix)]
pub const LAYER_TUNNEL: &str = "mustela1";
#[cfg(windows)]
pub const LAYER_TUNNEL: &str = "MustelaVPN-Entry";
/// Tailscale's adapter, beside the tunnel's (tailnet_link.rs).
pub(crate) const TAILNET_TUNNEL: &str = if cfg!(windows) { "MustelaVPN-Tailscale" } else { "mustela-ts" };
const SHORT: u64 = 5;
const DNS_PRIVATE: &str = "Mustela VPN disconnected so your DNS lookups stay private. Try again, or choose another region.";
/// The release version, shared by the desktop app and the service.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn wait_for_release(name: &str, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    while sys::interface_exists(name) {
        if Instant::now() >= deadline { return false; }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

/// True when a new tunnel may take the adapter name `name`. Callers check
/// first that none of this service's tunnels is running.
///
/// Windows deletes an adapter asynchronously, so one from a tunnel that just
/// stopped can linger for a moment, and one left by a service that exited
/// with its tunnel up, or whose removal Windows holds back, can stay for
/// minutes. After two seconds such an adapter is removed. If it still holds
/// the name, the new tunnel goes ahead anyway: on Windows each tunnel creates
/// its own adapter, and Wintun renames a stale one with the same name aside.
pub(crate) fn tunnel_released(name: &str) -> bool {
    if wait_for_release(name, Duration::from_secs(2)) { return true; }
    if openvpn::holds_adapter() {
        eprintln!("Mustela VPN: adapter {name} still belongs to the OpenVPN session");
        return false;
    }
    match sys::remove_stale_tunnel(name) {
        Ok(true) => eprintln!("Mustela VPN: removed stale adapter {name} left by an earlier tunnel"),
        Ok(false) => {}
        Err(error) => eprintln!("Mustela VPN: could not remove stale adapter {name}: {error}"),
    }
    // An adapter Windows is still deleting has no device left to remove; it
    // usually disappears within a few seconds.
    if wait_for_release(name, Duration::from_secs(8)) { return true; }
    if cfg!(windows) {
        eprintln!("Mustela VPN: stale adapter {name} remains; the new tunnel will take its name");
        return true;
    }
    false
}
/// Logs how long a connect step took, to the service journal, so a slow
/// connect shows which step the time went to.
pub(crate) fn timing(step: &str, since: Instant) {
    eprintln!("Mustela VPN timing: {step} took {} ms", since.elapsed().as_millis());
}

static LOGGER: std::sync::OnceLock<fn(&str, &str)> = std::sync::OnceLock::new();

/// Whether this computer has a network route (a default gateway; always true on
/// Windows, which cannot tell). The desktop app uses it to connect when an internet connection comes up (Auto connect).
pub fn online() -> bool { cfg!(windows) || sys::network_id().is_some() }

/// Sends the core's diagnostics to `logger` (the desktop's log) instead of standard error.
pub fn set_logger(logger: fn(&str, &str)) { let _ = LOGGER.set(logger); }

pub(crate) fn diagnostic(level: &str, message: &str) {
    match LOGGER.get() {
        Some(logger) => logger(level, message),
        None => eprintln!("[{level}] {message}"),
    }
}

// nmcli terse records escape colons/backslashes, including in profile names.
fn fields(line: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut part = String::new();
    let mut escaped = false;
    for c in line.chars() {
        if escaped { part.push(c); escaped = false; }
        else if c == '\\' { escaped = true; }
        else if c == ':' { result.push(std::mem::take(&mut part)); }
        else { part.push(c); }
    }
    if escaped { part.push('\\'); }
    result.push(part);
    result
}

#[derive(Clone, Debug)]
struct Profile { name: String }
fn valid_uuid(value: &str) -> bool {
    value.len() == 36 && value.bytes().enumerate().all(|(i, b)| {
        if [8, 13, 18, 23].contains(&i) { b == b'-' } else { b.is_ascii_hexdigit() }
    })
}
fn profiles<R: Runner>(runner: &R) -> Result<Vec<Profile>, String> {
    let args = ["--terse", "--escape", "yes", "--fields", "UUID,NAME,TYPE", "connection", "show", "--active"];
    let text = match checked(runner, "nmcli", &args, SHORT) {
        Ok(text) => text,
        Err(error) if error == "nmcli is not installed" || error.contains("NetworkManager is not running") =>
            return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    Ok(text.lines().filter_map(|line| {
        let v = fields(line);
        if v.len() == 3 && ["vpn", "wireguard"].contains(&v[2].as_str()) && valid_uuid(&v[0]) {
            Some(Profile { name: v[1].clone() })
        } else { None }
    }).collect())
}

fn tunnel_has_ipv4_route(interface: &str) -> bool {
    let target = std::net::Ipv4Addr::new(1, 1, 1, 1);
    #[cfg(windows)]
    return sys::net::routes_via(interface, target.into());
    #[cfg(unix)]
    sys::netlink::routes_via(interface, target)
}
fn ensure_nm_clear<R: Runner>(runner: &R) -> Result<(), String> {
    let active = profiles(runner)?;
    if !active.is_empty() {
        return Err(format!("Disconnect the other VPN first: {}",
            active.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ")));
    }
    Ok(())
}
fn ensure_other_vpn_idle()->Result<(),String> {
    if sys::interface_exists("CloudflareWARP") {
        return Err("Disconnect the existing Cloudflare WARP tunnel first.".into());
    }
    Ok(())
}

fn is_timeout(error: &str) -> bool {
    let message=error.to_ascii_lowercase();
    message.contains("timed out") || message.contains("timeout") || message.contains("curl: (28)")
}

/// The service executable's modes, which need no desktop session.
pub fn run_service() -> i32 {
    let result = std::panic::catch_unwind(|| {
        let args: Vec<_> = std::env::args().skip(1).collect();
        let admin = sys::is_admin();
        let result = match args.first().map(String::as_str) {
            Some("--recover-network") if args.len()==1 && admin => routing_service::recover_network().map(|_|String::new()),
            Some("--restore-firewall") if args.len()==1 && admin => kill_switch::restore().map(|_|String::new()),
            #[cfg(unix)]
            Some("--dns-router") if args.len()==1 && admin => routing_service::serve().map(|_|String::new()),
            // CI runs this as the service would to test the self-update
            // path with a package it placed in the update cache.
            Some("--apply-service-update") if args.len()==2 && admin =>
                update::apply_service_update(std::path::Path::new(&args[1])).map(|_|String::new()),
            #[cfg(windows)]
            Some("--dns-router") if args.len()==1 && sys::is_local_system() =>
                sys::service::dispatch(routing_service::serve, routing_service::request_stop).map(|_|String::new()),
            #[cfg(windows)]
            Some("--install-service") if args.len()==2 && admin =>
                sys::service::install(&args[1], &sys::path(crate::control::OWNER_FILE)).map(|_|"Mustela VPN service installed.".into()),
            #[cfg(unix)]
            Some("--install-service") if args.len()==3 && admin =>
                sys::service::install(&args[1], &args[2]).map(|_|"Mustela VPN service installed.".into()),
            Some("--uninstall-service") if args.len()==1 && admin => sys::service::uninstall().map(|_|String::new()),
            _ => Err("Invalid internal application mode".into()),
        };
        match result { Ok(message) => { if !message.is_empty() { println!("{message}"); } 0 },
            Err(message) => {
                // The Windows build has no console, so keep setup errors where the installer can show them.
                #[cfg(windows)]
                sys::service::log(&format!("{}: {message}", args.join(" ")));
                eprintln!("{message}"); 1
            } }
    });
    result.unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escaped_unicode_profile_names() {
        assert_eq!(fields(r"uuid:Montréal\: VPN\\profile:vpn"),
            vec!["uuid", "Montréal: VPN\\profile", "vpn"]);
    }
    #[test]
    fn json_escaping() {
        assert_eq!(quote("a\"\\\n\u{0}é"), "\"a\\\"\\\\\\n\\u0000é\"");
    }
    #[test]
    fn unknown_requests_fail_cleanly() {
        assert!(invoke("unsupported", "", "").contains("Unsupported operation"));
    }
}
