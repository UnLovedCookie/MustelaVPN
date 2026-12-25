//! Service-owned Riseup OpenVPN lifecycle.
//!
//! On Windows the OpenVPN 3 client uses a Wintun adapter that the service
//! creates and owns, and configures it itself through netsh. Its profile
//! ends with a marker line; the service then keeps the client's standard
//! input open and closes it to ask for a clean disconnect.
#[cfg(unix)]
use crate::checked;
use crate::{dns, ipv6, kill_switch, riseup, System};
use std::{
    fs,
    io::Write,
    net::{Ipv4Addr, SocketAddrV4},
    process::{Child, Command, Stdio},
    sync::{atomic::{AtomicU32, Ordering}, Mutex},
    thread,
    time::{Duration, Instant},
};

const DEVICE: &str = riseup::IFACE;
const DIRECTORY: &str = "/run/mustela-openvpn";
pub(crate) const STATUS: &str = "/run/mustela-openvpn-status";
/// Which provider the running OpenVPN session belongs to: riseup or vpngate.
const PROVIDER: &str = "/run/mustela-openvpn-provider";
use crate::openvpn3_client::{PROFILE_END, READY};
static PROCESS: Mutex<Option<Child>> = Mutex::new(None);
/// The servers of the current session. OpenVPN routes each one it tries
/// through the physical network; a client that is killed, or that was
/// reconnecting, can leave those host routes behind.
#[cfg_attr(windows, allow(dead_code))]
static SERVERS: Mutex<Vec<Ipv4Addr>> = Mutex::new(Vec::new());
/// The Wintun adapter the Windows client attaches to. Dropping it removes the adapter.
#[cfg(windows)]
static ADAPTER: Mutex<Option<std::sync::Arc<wintun_bindings::Adapter>>> = Mutex::new(None);

/// Removes the Riseup adapter. A failed lock still releases it.
#[cfg(windows)]
fn release_adapter() {
    drop(ADAPTER.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take());
}

/// True while a Riseup session uses the service's Riseup adapter. An adapter
/// left without a client, as after a failed connect, is released here.
pub(crate) fn holds_adapter() -> bool {
    #[cfg(windows)]
    {
        let held = ADAPTER.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_some();
        if !held { return false; }
        match PROCESS.try_lock() {
            Ok(process) if process.is_none() => {
                eprintln!("Mustela VPN: releasing the Riseup adapter left by an earlier session");
                release_adapter();
                false
            }
            _ => true,
        }
    }
    #[cfg(unix)]
    { false }
}

pub fn active() -> Option<(String, String)> {
    if !crate::sys::interface_exists(DEVICE) { return None; }
    let state = fs::read_to_string(crate::sys::path(STATUS)).ok()?;
    let mut fields = state.split_whitespace();
    let id = fields.next()?;
    let mode = fields.next()?;
    (crate::valid_uuid(id) && (mode == "default" || dns::valid_mode(mode)))
        .then(|| (id.into(), mode.into()))
}

/// The provider of the running or starting OpenVPN session.
pub(crate) fn provider() -> Option<String> {
    let name = fs::read_to_string(crate::sys::path(PROVIDER)).ok()?;
    matches!(name.trim(), "riseup" | "vpngate").then(|| name.trim().to_owned())
}

pub(crate) fn connected_gateway(uuid: &str) -> Option<Ipv4Addr> {
    let state = fs::read_to_string(crate::sys::path(STATUS)).ok()?;
    let mut fields = state.split_whitespace();
    if fields.next()? != uuid { return None; }
    fields.nth(1)?.parse().ok()
}

/// The running session's transport: a VPN Gate server decides its own, whatever was asked for.
pub(crate) fn protocol() -> Option<&'static str> {
    let state = fs::read_to_string(crate::sys::path(STATUS)).ok()?;
    match state.split_whitespace().nth(3)? { "udp" => Some("udp"), "tcp" => Some("tcp"), _ => None }
}

#[cfg(windows)]
fn provider_dns(servers: &str) -> Result<(), String> {
    let servers: Vec<std::net::IpAddr> = servers.lines().filter_map(|line| line.parse::<Ipv4Addr>().ok())
        .map(Into::into).collect();
    if servers.is_empty() { return Err("OpenVPN 3 did not report an IPv4 DNS server for the VPN.".into()); }
    crate::sys::dns::route_all(&servers)
}

/// Creates the adapter for the client.
#[cfg(windows)]
fn create_adapter() -> Result<(), String> {
    let adapter = crate::sys::adapter::create_wintun(DEVICE)?;
    *ADAPTER.lock().map_err(|_| "OpenVPN adapter state unavailable")? = Some(adapter);
    if let Err(error) = crate::sys::net::skip_duplicate_address_detection(DEVICE) {
        eprintln!("Mustela VPN OpenVPN adapter: {error}");
    }
    Ok(())
}

#[cfg(unix)]
fn provider_dns(servers: &str) -> Result<(), String> {
    let servers: Vec<_> = servers.lines().filter_map(|line| line.parse::<Ipv4Addr>().ok())
        .map(|ip| ip.to_string()).collect();
    if servers.is_empty() { return Err("OpenVPN 3 did not report an IPv4 DNS server for the VPN.".into()); }
    let mut args = vec!["dns", DEVICE];
    args.extend(servers.iter().map(String::as_str));
    checked(&System, "resolvectl", &args, 5)?;
    checked(&System, "resolvectl", &["domain", DEVICE, "~."], 5)?;
    Ok(())
}

/// The index of the tunnel link that `adopt_link` last set up.
static LINK: AtomicU32 = AtomicU32::new(0);
/// Changes whenever a reconnect recreated the tunnel link, whose DNS settings went with the old one.
pub(crate) fn link() -> u32 { LINK.load(Ordering::Relaxed) }

/// Labels the tunnel link and gives it the provider's DNS servers unless encrypted DNS is chosen.
fn adopt_link(mode: &str, servers: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        checked(&System, "ip", &["link", "set", "dev", DEVICE, "alias", "Mustela VPN OpenVPN 3"], 4)?;
        LINK.store(crate::sys::netlink::link_index(DEVICE), Ordering::Relaxed);
    }
    if mode == "default" { provider_dns(servers)?; }
    Ok(())
}

/// Gives a link that a reconnect just recreated its DNS settings back. The client process calls it
/// at once, because until then lookups go to the local network's DNS server. The first connect
/// has no `STATUS` yet, and `launch` sets that one up.
#[cfg(unix)]
pub(crate) fn restore_dns() -> Result<(), String> {
    let (Some((_, mode)), Ok(servers)) = (active(), fs::read_to_string(crate::sys::path(READY))) else { return Ok(()); };
    if mode == "default" { return provider_dns(&servers); }
    checked(&System, "resolvectl", &["dns", DEVICE, dns::ADDRESS], 5)?;
    checked(&System, "resolvectl", &["domain", DEVICE, "~."], 5).map(drop)
}

/// Adopts the new link after OpenVPN reconnected, so encrypted DNS is set up on it again too.
#[cfg(unix)]
fn follow_link() -> Result<(), String> {
    if crate::sys::netlink::link_index(DEVICE) == link() || !crate::tunnel_has_ipv4_route(DEVICE) { return Ok(()); }
    let (Some((_, mode)), Ok(servers)) = (active(), fs::read_to_string(crate::sys::path(READY))) else { return Ok(()); };
    eprintln!("Mustela VPN OpenVPN reconnected on a new link; setting up its DNS again");
    adopt_link(&mode, &servers)
}

/// What one OpenVPN session needs from its provider.
struct Plan {
    provider: &'static str,
    protocol: &'static str,
    endpoints: Vec<SocketAddrV4>,
    /// Provider-specific directives and inline credentials.
    body: String,
    /// How long the server gets to bring the tunnel up.
    wait: Duration,
}

/// A 1280-byte entry layer less the IP and UDP headers (28) and OpenVPN's (24), with some room.
const LAYERED_MTU: u16 = 1220;
/// A comment line that tells the OpenVPN 3 client (openvpn3_client.rs) not to
/// use the kernel offload (DCO) for this profile.
pub(crate) const NO_OFFLOAD: &str = "# mustela: no-dco";

fn valid_mode(mode: &str) -> bool { mode == "default" || dns::valid_mode(mode) }

/// `openvpn <mode> <protocol> <remotes>`: a Riseup session.
pub fn start(request: &str) -> Result<(), String> {
    let mut fields = request.split_ascii_whitespace();
    let (Some(mode), Some(protocol), Some(remotes)) =
        (fields.next(), fields.next(), fields.next())
        else { return Err("Incomplete OpenVPN request.".into()); };
    let protocol = match protocol { "udp" => "udp", "tcp" => "tcp", _ => return Err("Invalid OpenVPN request.".into()) };
    if fields.next().is_some() || !valid_mode(mode) {
        return Err("Invalid OpenVPN request.".into());
    }
    let endpoints = remotes.split(',').map(|value| {
        let endpoint = value.parse::<SocketAddrV4>().map_err(|_| "Invalid OpenVPN endpoint")?;
        if !riseup::public_ipv4(*endpoint.ip()) || endpoint.port() == 0 { return Err("Invalid OpenVPN endpoint"); }
        Ok(endpoint)
    }).collect::<Result<Vec<_>, _>>()?;
    if endpoints.len() > 96 { return Err("Too many OpenVPN endpoints.".into()); }
    let body = crate::openvpn_profile::riseup_credentials(&riseup::credential_directory())?;
    launch(mode, Plan { provider: "riseup", protocol, endpoints, body, wait: Duration::from_secs(30) })
}

/// `openvpn-vpngate <mode> <address>`: a session with one VPN Gate server
/// from the list the service downloaded. The desktop names only the address.
pub fn start_vpngate(request: &str) -> Result<(), String> {
    let mut fields = request.split_ascii_whitespace();
    let (Some(mode), Some(address), None) = (fields.next(), fields.next(), fields.next())
        else { return Err("Invalid VPN Gate request.".into()); };
    if !valid_mode(mode) { return Err("Invalid VPN Gate request.".into()); }
    let address = address.parse().map_err(|_| "Invalid VPN Gate server address.")?;
    let (endpoint, tcp, body) = crate::vpngate::service_profile(address)?;
    // VPN Gate runs SoftEther, which never pushes the peer-id that the
    // kernel's OpenVPN offload needs: with it the client restarted every
    // 3 s ("No peer-id pushed by server") until the 30 s limit, on every server.
    let body = format!("{NO_OFFLOAD}\n{body}");
    // One server, often a home line: one that has not answered within 12 s
    // (UDP polls it for 5 s at a time) is usually gone, and the desktop has
    // other servers to try. A working one connected in 0.6 to 10.6 s.
    launch(mode, Plan { provider: "vpngate", protocol: if tcp { "tcp" } else { "udp" }, endpoints: vec![endpoint], body,
        wait: crate::vpngate::SERVER_WAIT })?;
    // A volunteer server can finish the OpenVPN handshake and then forward
    // nothing (one did on the laptop, and Automatic kept choosing it), so
    // check that sites answer before the desktop calls it connected. On
    // failure the desktop moves on to the next server.
    let start = std::time::Instant::now();
    let checked = crate::wireguard::probe_reachable(DEVICE, "VPN Gate");
    crate::timing("VPN Gate egress check", start);
    if let Err(error) = &checked {
        eprintln!("Mustela VPN: VPN Gate server {} {error}", endpoint.ip());
        stop()?;
    }
    checked
}

fn launch(mode: &str, plan: Plan) -> Result<(), String> {
    let Plan { provider, protocol, endpoints, body, wait } = plan;
    let mut process = PROCESS.lock().map_err(|_| "OpenVPN process lock failed")?;
    // No client runs, so an adapter left by an earlier session is unused.
    #[cfg(windows)]
    if process.is_none() { release_adapter(); }
    // A layered session runs inside an entry layer on its own adapter.
    let entry_busy = crate::gota::active().is_some() && !crate::gota::layered();
    if entry_busy || process.is_some() || crate::masque::active().is_some() ||
        !crate::tunnel_released(DEVICE) {
        return Err("Disconnect the active tunnel before starting OpenVPN.".into());
    }
    crate::ensure_nm_clear(&System)?;
    let id = crate::sys::random_uuid()?;
    let id = id.as_str();
    let mut config = format!("client\ndev {DEVICE}\ndev-type tun\nnobind\nredirect-gateway def1\n{body}");
    // Inside a layer, OpenVPN's packets must fit the entry tunnel's 1280-byte MTU
    // (MASQUE or Proton Stealth). The adapter's MTU does that whoever moves the packets;
    // `mssfix` is not applied when the kernel offload carries them.
    if crate::layer::layered() { config.push_str(&format!("tun-mtu {LAYERED_MTU}\npull-filter ignore \"tun-mtu\"\n")); }
    // The service sets the resolvers and blocks IPv6 itself, as on Linux.
    // block-ipv6 also keeps the client from routing IPv6 to the adapter.
    #[cfg(windows)]
    config.push_str("block-ipv6\npull-filter ignore \"dhcp-option\"\npull-filter ignore \"dns \"\npull-filter ignore \"block-outside-dns\"\n");
    let remotes: Vec<std::net::SocketAddr> = endpoints.iter().map(|endpoint| (*endpoint).into()).collect();
    config.push_str(&crate::openvpn_profile::remotes(protocol, &remotes));
    fs::write(crate::sys::path(PROVIDER), provider).map_err(|e| e.to_string())?;
    if let Ok(mut servers) = SERVERS.lock() {
        *servers = endpoints.iter().map(|endpoint| *endpoint.ip()).collect();
    }
    crate::sys::create_private_dir(&crate::sys::path(DIRECTORY)).map_err(|e| e.to_string())?;
    let result = (|| {
        ipv6::sync(&System, &[id.into()])?;
        #[cfg(unix)]
        crate::route_guard::prepare("-4", &endpoints.iter().map(|endpoint| *endpoint.ip()).collect::<Vec<_>>())?;
        eprintln!("Mustela VPN starting {provider} OpenVPN 3 ({protocol}, DNS {mode})");
        #[cfg(unix)]
        let child = Command::new("/proc/self/exe").arg("--openvpn3-client").stdin(Stdio::piped())
            .spawn().map_err(|error| error.to_string())?;
        #[cfg(windows)]
        let child = {
            create_adapter()?;
            let mut command = Command::new(std::env::current_exe().map_err(|error| error.to_string())?);
            // No console window; output goes to the service log.
            std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
            command.arg("--openvpn3-client").stdin(Stdio::piped()).spawn().map_err(|error| error.to_string())?
        };
        *process = Some(child);
        // Standard input stays open: closing it asks the client to disconnect.
        let input = process.as_mut().and_then(|child| child.stdin.as_mut()).ok_or("OpenVPN 3 profile pipe unavailable.")?;
        input.write_all(format!("{config}{PROFILE_END}\n").as_bytes()).and_then(|_| input.flush())
            .map_err(|error| error.to_string())?;
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            crate::attempt::check()?;
            if let Some(exit) = process.as_mut().unwrap().try_wait().map_err(|e| e.to_string())? {
                // A clean exit before the tunnel came up is the server ending
                // the session, as VPN Gate's do with AUTH_FAILED when full.
                return Err(if exit.success() { "The server ended the session before the tunnel came up (it may be full).".into() }
                    else { format!("OpenVPN exited with {exit}. See the Mustela VPN service journal.") });
            }
            if let Ok(servers) = fs::read_to_string(crate::sys::path(READY)) {
                if crate::tunnel_has_ipv4_route(DEVICE) {
                    // The adapter now exists, so an armed kill switch can admit it.
                    #[cfg(windows)]
                    kill_switch::refresh_tunnel()?;
                    adopt_link(mode, &servers)?;
                    crate::attempt::check()?;
                    let remote = servers.lines().next().and_then(|line| line.strip_prefix("remote "))
                        .and_then(|value| value.parse::<Ipv4Addr>().ok())
                        .filter(|address| endpoints.iter().any(|endpoint| endpoint.ip() == address));
                    let remote = remote.map_or_else(|| "-".to_owned(), |address| address.to_string());
                    fs::write(crate::sys::path(STATUS), format!("{id} {mode} {remote} {protocol}")).map_err(|e| e.to_string())?;
                    return Ok(());
                }
            }
            thread::sleep(Duration::from_millis(25));
        }
        Err(format!("OpenVPN did not establish a tunnel route within {} seconds. See the Mustela VPN service journal.", wait.as_secs()))
    })();
    if result.is_err() {
        stop_process(&mut process)?;
    }
    result
}

fn stop_process(process: &mut Option<Child>) -> Result<(), String> {
    // Remove the adapter however stopping ends, even on an early error.
    // Removing it also removes any route the client left on it.
    #[cfg(windows)]
    struct Release;
    #[cfg(windows)]
    impl Drop for Release { fn drop(&mut self) { release_adapter(); } }
    #[cfg(windows)]
    let _release = Release;
    #[cfg(windows)]
    if let Err(error) = crate::sys::dns::clear() { eprintln!("Mustela VPN DNS cleanup: {error}"); }
    if let Some(mut child) = process.take() {
        // Closing standard input asks the client to disconnect and remove its routes.
        drop(child.stdin.take());
        if child.try_wait().map_err(|e| e.to_string())?.is_none() {
            // The child is still unreaped, so its PID is ours even if it exits
            // immediately after try_wait. SIGTERM also works before management starts.
            #[cfg(unix)] {
                extern "C" { fn kill(pid: i32, signal: i32) -> i32; }
                if unsafe { kill(child.id() as i32, 15) } != 0 {
                    eprintln!("Mustela VPN could not signal OpenVPN: {}", std::io::Error::last_os_error());
                }
            }
            for _ in 0..150 {
                if child.try_wait().map_err(|e| e.to_string())?.is_some() { break; }
                thread::sleep(Duration::from_millis(20));
            }
            if child.try_wait().map_err(|e| e.to_string())?.is_none() {
                child.kill().map_err(|e| e.to_string())?;
                child.wait().map_err(|e| e.to_string())?;
            }
        }
    }
    let _ = fs::remove_file(crate::sys::path(STATUS));
    let _ = fs::remove_file(crate::sys::path(PROVIDER));
    #[cfg(unix)]
    {
        crate::route_guard::release();
        remove_server_routes();
    }
    let links = if crate::sys::path(DIRECTORY).exists() {
        let removed = crate::routing_service::remove_orphan_link(DEVICE);
        let runtime = fs::remove_dir_all(crate::sys::path(DIRECTORY)).map_err(|error| error.to_string());
        removed.and(runtime)
    } else { Ok(()) };
    #[cfg(windows)]
    release_adapter();
    links.and(ipv6::sync(&System, &[]))
}

/// Removes the host routes OpenVPN added for its servers. The client is
/// stopped, so any route left to one of them is stale.
#[cfg(unix)]
fn remove_server_routes() {
    let servers = SERVERS.lock().map(|mut servers| std::mem::take(&mut *servers)).unwrap_or_default();
    for server in servers {
        let host = format!("{server}/32");
        // A server tried more than once can have more than one route.
        for _ in 0..8 {
            if !checked(&System, "ip", &["-4", "route", "show", "exact", &host], 4).is_ok_and(|routes| !routes.trim().is_empty()) { break; }
            if let Err(error) = checked(&System, "ip", &["-4", "route", "del", &host], 4) {
                eprintln!("Mustela VPN: could not remove the route to {server}: {error}");
                break;
            }
            eprintln!("Mustela VPN: removed a stale route to OpenVPN server {server}");
        }
    }
}

pub fn stop() -> Result<(), String> {
    let mut process = PROCESS.lock().map_err(|_| "OpenVPN process lock failed")?;
    stop_process(&mut process)
}

pub fn reap() -> Result<(), String> {
    let Ok(mut process) = PROCESS.try_lock() else { return Ok(()); };
    if let Some(child) = process.as_mut() {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            eprintln!("Mustela VPN OpenVPN stopped unexpectedly ({status})");
            kill_switch::after_disconnect_service()?;
            stop_process(&mut process)?;
            // An entry layer serves only this session.
            crate::layer::stop_service()?;
            return Ok(());
        }
        // The next pass tries again: the new link can still be coming up.
        #[cfg(unix)]
        if let Err(error) = follow_link() { eprintln!("Mustela VPN OpenVPN link: {error}"); }
    }
    Ok(())
}

// Include an in-progress session so the IPv6 block stays up during negotiation.
pub fn ipv6_lease() -> bool { crate::sys::path(DIRECTORY).exists() }
