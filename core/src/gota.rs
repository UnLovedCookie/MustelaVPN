//! GotaTun devices and their Linux policy routes live in the system service.
#[cfg(unix)]
use crate::checked;
use crate::{dns, wireguard::Provider, System};
use crate::proton::paced::Paced;
use crate::wireguard_watch::{Host, Kept, Link, Tunnel, Watched, ROUNDS};
use gotatun::{device::Peer, tun::tun_async_device::TunDevice,
    x25519::{PublicKey, StaticSecret}};
use ipnetwork::IpNetwork;
use std::{fs, net::{IpAddr, SocketAddr}, sync::{atomic::{AtomicBool, Ordering}, Mutex}, time::Duration};

pub(crate) const STATUS: &str = "/run/mustela-wireguard-status";
/// Present while the WireGuard tunnel is the entry layer of another VPN.
const LAYER: &str = "/run/mustela-wireguard-layer";
/// Present while the server carries nothing although the internet works: the app then connects anew.
const SILENT: &str = "/run/mustela-wireguard-silent";
/// Set by `renew` until the service loop has replaced the connections opened from the old address.
static RENEWED: AtomicBool = AtomicBool::new(false);
pub(crate) fn take_renewed() -> bool { RENEWED.swap(false, Ordering::AcqRel) }
/// An entry layer's MTU, the same as the MASQUE layer's, so an exit VPN fits inside it.
const LAYER_MTU: u16 = 1280;
/// Cloudflare addresses the egress probe uses. An entry layer routes them
/// too, so the probe can confirm the layer works.
const PROBE: [std::net::Ipv4Addr; 2] = crate::wireguard_profile::TRACE_ADDRESSES;
#[cfg(unix)] const TABLE: &str = "42427";
#[cfg(unix)] pub(crate) const MARK: &str = "42427";
#[cfg(unix)] const PRIORITY: &str = "11027";
#[cfg(unix)] const PROTOCOL: &str = "187";
// Windows has no policy routing; the tunnel gets half-default routes instead.
#[cfg(windows)] use crate::sys::net::Routes;
static ACTIVE: Mutex<Option<Session>> = Mutex::new(None);

/// The outer transport is plain UDP, or Proton Stealth (WireGuard over TLS).
type Transports = (Watched<crate::proton::stealth::Factory>, Watched<TunDevice>, Paced<TunDevice>);

/// The desktop learns of a dead path from the server's silence. It keeps trying, and the device and
/// routes stay, so nothing leaves outside the VPN until the app, told by `SILENT`, connects anew.
/// `device` is None for an entry layer, whose routes lead only to the next VPN, which has its own watch.
struct Service { server: IpAddr, provider: Provider, device: Option<&'static str> }
impl Host for Service {
    fn reconnecting(&self, now: bool) { if !now { let _ = fs::remove_file(crate::sys::path(SILENT)); } }
    async fn carries(&self, again: bool) -> bool {
        match self.device { Some(device) => crate::wireguard_watch::carries(device, self.provider, again).await, None => true }
    }
    fn give_up(&self, rounds: u32) -> bool {
        if rounds < ROUNDS || silent() { return false; }
        // With the internet itself down no server answers, and this tunnel resumes once it returns.
        if !tokio::task::block_in_place(|| internet_works(self.server)) {
            eprintln!("Mustela VPN WireGuard: nothing else answers either; waiting for the internet to return");
            return false;
        }
        match fs::write(crate::sys::path(SILENT), "") {
            Ok(()) => eprintln!("Mustela VPN WireGuard: the server carries nothing but the internet works; the app should connect anew"),
            Err(error) => eprintln!("Mustela VPN WireGuard: could not report the silent server: {error}"),
        }
        false
    }
}

/// True while the running tunnel's server is silent and another one may answer.
pub(crate) fn silent() -> bool { crate::sys::path(SILENT).exists() }

/// Whether a public address answers outside the tunnel to `server`. The kill switch blocks this
/// check, and also keeps traffic from leaving during a new connect, so then the answer is yes.
fn internet_works(server: IpAddr) -> bool {
    if crate::kill_switch::armed() { return true; }
    let IpAddr::V4(server) = server else { return true };
    let Ok(uplink) = crate::sys::transport::uplink(server) else { return false };
    let answers = |target: [u8; 4]| -> std::io::Result<()> {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        #[cfg(unix)]
        crate::sys::mark_socket(socket2::SockRef::from(&socket), MARK.parse().expect("numeric mark"))?;
        crate::sys::bind_device(socket2::SockRef::from(&socket), &uplink, false)?;
        socket.connect_timeout(&SocketAddr::from((target, 443)).into(), Duration::from_secs(2))
    };
    [[1, 1, 1, 1], [9, 9, 9, 9]].into_iter().any(|target| answers(target)
        .inspect_err(|error| eprintln!("Mustela VPN WireGuard: {} outside the tunnel: {error}", std::net::Ipv4Addr::from(target))).is_ok())
}

struct Session {
    runtime: tokio::runtime::Runtime,
    tunnel: Kept<Transports>,
    routes: Routes,
    addresses: Vec<IpNetwork>,
    /// The service creates and owns the Windows adapter, so dropping this
    /// removes it even if GotaTun keeps its own handle open a while longer.
    #[cfg(windows)]
    adapter: std::sync::Arc<wintun_bindings::Adapter>,
}

pub fn active() -> Option<(Provider, String, String)> { active_status() }

fn active_status() -> Option<(Provider, String, String)> {
    let status = fs::read_to_string(crate::sys::path(STATUS)).ok()?;
    let mut fields = status.split_ascii_whitespace();
    let provider = Provider::from_id(fields.next()?)?;
    let uuid = fields.next()?;
    let mode = fields.next()?;
    if !crate::valid_uuid(uuid) || (mode != "default" && !dns::valid_mode(mode)) || !matches!(fields.next(), None | Some("stealth")) {
        return None;
    }
    Some((provider, uuid.into(), mode.into()))
}

/// The running tunnel's protocol, which its status ends with when it is Proton Stealth.
pub(crate) fn protocol() -> &'static str {
    let stealth = fs::read_to_string(crate::sys::path(STATUS)).is_ok_and(|status| status.ends_with(" stealth"));
    if stealth { "stealth" } else { "wireguard" }
}

/// True while the WireGuard tunnel carries only another VPN's connection.
pub fn layered() -> bool {
    active().is_some() && crate::sys::path(LAYER).is_file()
}

/// True while that entry layer is Proton Stealth.
pub fn layered_stealth() -> bool {
    layered() && fs::read_to_string(crate::sys::path(LAYER)).is_ok_and(|text| text.lines().any(|line| line == "stealth"))
}

/// True while a tunnel runs over Proton Stealth, as the VPN or as its entry
/// layer: every packet then crosses a TCP connection.
pub fn over_stealth() -> bool {
    active().is_some_and(|(provider, _, _)| crate::wireguard::stealth(provider))
}

/// Policy routes for a tunnel: a routing table that sends everything to the
/// tunnel, and the rules that select it. The WireGuard tunnel and the MASQUE
/// entry layer each use their own table and priority, so both can run at once.
#[cfg(unix)]
pub(crate) struct Routes { rules: Vec<Vec<String>>, table: &'static str, priority: &'static str }

#[cfg(unix)]
impl Default for Routes {
    fn default() -> Self { Self::with(TABLE, PRIORITY) }
}

#[cfg(unix)]
impl Routes {
    pub(crate) fn with(table: &'static str, priority: &'static str) -> Self { Self { rules: Vec::new(), table, priority } }

    fn claim(&self, family: &'static str, interface: &str, options: &[&str]) -> Result<(), String> {
        let (table, priority) = (self.table, self.priority);
        let rules = checked(&System, "ip", &[family, "rule", "show"], 4)?;
        if rules.lines().any(|line| line.split(':').next() == Some(priority)) {
            return Err(format!("Tunnel routing priority {priority} is in use ({family})."));
        }
        let existing = checked(&System, "ip", &[family, "route", "show", "table", "all"], 4)?;
        if existing.lines().any(|line| line.split_whitespace().zip(line.split_whitespace().skip(1))
            .any(|pair| pair == ("table", table))) {
            return Err(format!("Tunnel routing table {table} is in use ({family})."));
        }
        let mut args = vec![family, "route", "add", "default", "dev", interface, "table", table];
        args.extend_from_slice(options);
        checked(&System, "ip", &args, 4).map(drop)
    }

    fn rule(&mut self, family: &'static str, selector: &[&str]) -> Result<(), String> {
        let mut args: Vec<String> = [family, "rule", "add", "priority", self.priority].iter().map(|v| v.to_string()).collect();
        args.extend(selector.iter().map(|v| v.to_string()));
        args.extend(["lookup", self.table, "protocol", PROTOCOL].iter().map(|v| v.to_string()));
        checked(&System, "ip", &args.iter().map(String::as_str).collect::<Vec<_>>(), 4)?;
        args[2] = "del".into();
        self.rules.push(args);
        Ok(())
    }

    fn add(&mut self, family: &'static str, interface: &str, options: &[&str]) -> Result<(), String> {
        self.claim(family, interface, options)?;
        // Only unmarked traffic enters the tunnel. GotaTun marks its UDP
        // socket, so its own transport always follows the physical network.
        self.rule(family, &["not", "fwmark", MARK])
    }

    /// An entry layer carries only the listed addresses: the next VPN's
    /// servers and the egress probe. Its rules come before the main table,
    /// so they also win over the host routes the next VPN adds for its servers.
    pub(crate) fn add_layer(&mut self, interface: &str, addresses: &[std::net::Ipv4Addr]) -> Result<(), String> {
        self.claim("-4", interface, &[])?;
        for address in addresses {
            // `not` would invert the whole rule, so these match by address
            // alone. The layer's own server is never in the list.
            self.rule("-4", &["to", &format!("{address}/32")])?;
        }
        Ok(())
    }

    /// Sends `networks` to the interface, except the marked packets of a tunnel, whose server may be in one.
    pub(crate) fn add_networks(&mut self, interface: &str, networks: &[ipnetwork::Ipv4Network]) -> Result<(), String> {
        self.claim("-4", interface, &[])?;
        networks.iter().try_for_each(|network| self.rule("-4", &["fwmark", "0/0xffffffff", "to", &network.to_string()]))
    }

    /// Stops routing `addresses` into the entry layer.
    pub(crate) fn remove_layer(&mut self, addresses: &[std::net::Ipv4Addr]) -> Result<(), String> {
        let targets: Vec<String> = addresses.iter().map(|address| format!("{address}/32")).collect();
        let mut kept = Vec::new();
        for args in std::mem::take(&mut self.rules) {
            if args.windows(2).any(|pair| pair[0] == "to" && targets.contains(&pair[1])) {
                checked(&System, "ip", &args.iter().map(String::as_str).collect::<Vec<_>>(), 4)?;
            } else { kept.push(args); }
        }
        self.rules = kept;
        Ok(())
    }
}

/// Addresses an entry layer carries only until its own check passes: the
/// egress probe's and Proton's connectivity check's. Left in place they would
/// send the exit VPN's encrypted DNS (Quad9, Google) into the entry, where
/// Proton refuses it (rcode 5) and which would see the lookups.
pub(crate) fn probe_only() -> Vec<std::net::Ipv4Addr> {
    PROBE.into_iter().chain(crate::wireguard::PROTON_LAYER_ROUTES)
        .filter(|address| *address != std::net::Ipv4Addr::new(10, 2, 0, 1)).collect()
}

#[cfg(unix)]
impl Drop for Routes {
    fn drop(&mut self) {
        for args in self.rules.drain(..) {
            if let Err(error) = checked(&System, "ip", &args.iter().map(String::as_str).collect::<Vec<_>>(), 4) {
                if !error.contains("No such file") {
                    eprintln!("Mustela VPN WireGuard route cleanup: {error}");
                }
            }
        }
    }
}

/// Removes every rule at a tunnel's priority, as left by a service that stopped.
#[cfg(unix)]
pub(crate) fn remove_rules(family: &str, priority: &str) {
    for _ in 0..256 {
        if checked(&System, "ip", &[family, "rule", "del", "priority", priority], 4).is_err() { break; }
    }
}

pub fn recover() {
    #[cfg(unix)]
    for family in ["-4", "-6"] { remove_rules(family, PRIORITY); }
    // The tunnel's own routes went with its device; only the IPv6
    // unreachable route that `refuse_dead_ipv6` may add has none.
    #[cfg(unix)]
    let _ = checked(&System, "ip", &["-6", "route", "flush", "table", TABLE], 4);
    for file in [STATUS, LAYER, SILENT] { let _ = fs::remove_file(crate::sys::path(file)); }
}

/// `wireguard <provider> <mode>`: a WireGuard tunnel for all traffic.
pub fn start(request: &str) -> Result<(), String> {
    let mut fields = request.split_ascii_whitespace();
    let provider = fields.next().and_then(Provider::from_id).ok_or("Invalid WireGuard provider")?;
    let mode = fields.next().ok_or("Missing WireGuard DNS mode")?;
    if mode != "default" && !dns::valid_mode(mode) { return Err("Invalid WireGuard DNS mode".into()); }
    if fields.next().is_some() { return Err("Invalid WireGuard request.".into()); }
    launch(provider, mode, None)
}

/// `wireguard-layer proton <address,...>`: a Proton Stealth entry layer that
/// carries only the connection to the next VPN's servers at those addresses.
pub fn start_layer(request: &str) -> Result<(), String> {
    let mut fields = request.split_ascii_whitespace();
    let provider = fields.next().and_then(Provider::from_id).filter(|p| *p == Provider::Proton)
        .ok_or("Only Proton Stealth runs as a WireGuard entry layer.")?;
    let (Some(list), None) = (fields.next(), fields.next()) else { return Err("Invalid layer request.".into()); };
    launch(provider, "default", Some(layer_addresses(list)?))
}

/// The exit servers an entry layer carries, from a request's comma-separated
/// list, plus the egress probe's addresses.
pub(crate) fn layer_addresses(list: &str) -> Result<Vec<std::net::Ipv4Addr>, String> {
    let mut addresses = Vec::new();
    for value in list.split(',') {
        let address: std::net::Ipv4Addr = value.parse().map_err(|_| "Invalid layer address.")?;
        if !crate::riseup::public_ipv4(address) { return Err("Invalid layer address.".into()); }
        if !addresses.contains(&address) { addresses.push(address); }
    }
    if addresses.is_empty() || addresses.len() > 96 { return Err("Invalid layer request.".into()); }
    for address in PROBE { if !addresses.contains(&address) { addresses.push(address); } }
    Ok(addresses)
}

/// A profile's server, as GotaTun takes it.
fn server_peer(profile: &crate::wireguard_profile::Tunnel, endpoint: SocketAddr) -> Peer {
    let mut peer = Peer::new(PublicKey::from(profile.public_key)).with_endpoint(endpoint)
        .with_allowed_ips(["0.0.0.0/0".parse::<IpNetwork>().unwrap(), "::/0".parse().unwrap()]);
    if let Some(psk) = profile.preshared_key { peer = peer.with_preshared_key(psk); }
    peer.keepalive = profile.keepalive;
    peer
}

/// Adds the tunnel's addresses.
#[cfg(unix)]
fn add_addresses(iface: &str, addresses: &[IpNetwork]) -> Result<(), String> {
    for address in addresses {
        let text = address.to_string();
        let mut args = vec![if address.is_ipv6() { "-6" } else { "-4" }, "address", "add", &text, "dev", iface];
        if address.is_ipv6() { args.push("nodad"); }
        checked(&System, "ip", &args, 4)?;
    }
    Ok(())
}
#[cfg(unix)]
fn remove_address(iface: &str, address: &IpNetwork) -> Result<(), String> {
    checked(&System, "ip", &[if address.is_ipv6() { "-6" } else { "-4" }, "address", "del", &address.to_string(), "dev", iface], 4)?;
    // Linux keeps connections from a removed address open, and they hang until they time out. Closed, apps
    // open them again at once. (Windows closes them itself.)
    let source = match address.ip() { IpAddr::V4(ip) => ip.to_string(), IpAddr::V6(ip) => format!("[{ip}]") };
    if let Err(error) = checked(&System, "ss", &["-K", "-H", "-n", "-t", "-u", "src", &source], 4) {
        eprintln!("Mustela VPN WireGuard: could not close the connections of the old address: {error}");
    }
    Ok(())
}
#[cfg(windows)]
fn remove_address(iface: &str, address: &IpNetwork) -> Result<(), String> { crate::sys::net::remove_address(iface, address.ip()) }

#[cfg(unix)]
fn ipv6_of(addresses: &[IpNetwork]) -> Vec<std::net::Ipv6Addr> {
    addresses.iter().filter_map(|address| match address.ip() { IpAddr::V6(ip) => Some(ip), IpAddr::V4(_) => None }).collect()
}

/// `wireguard-renew <provider>`: moves the running tunnel to the account in the provider's newly
/// saved profile, for the same server. Adapter, routes, DNS and firewall stay, so nothing leaves outside the VPN.
pub(crate) fn renew(id: &str) -> Result<(), String> {
    let started = std::time::Instant::now();
    let provider = Provider::from_id(id).ok_or("Invalid WireGuard provider")?;
    let iface = provider.interface();
    let (profile, endpoint) = crate::wireguard::pinned_profile(provider, true)?;
    let parsed = crate::wireguard_profile::parse(&profile, endpoint)?;
    let mut active = ACTIVE.lock().map_err(|_| "WireGuard service state unavailable")?;
    let session = active.as_mut().filter(|_| !layered() && active_status().is_some_and(|(running, _, _)| running == provider))
        .ok_or("The tunnel to renew is no longer running.")?;
    let (current, peer) = (session.tunnel.tunnel.peer(), server_peer(&parsed, endpoint));
    // The firewall and routes admit only the server in use.
    if current.endpoint != peer.endpoint || current.public_key != peer.public_key { return Err("The new profile is for another server.".into()); }
    let old: Vec<_> = session.addresses.iter().filter(|address| !parsed.addresses.contains(address)).copied().collect();
    let new: Vec<_> = parsed.addresses.iter().filter(|address| !session.addresses.contains(address)).copied().collect();
    session.addresses.extend(&new);
    #[cfg(unix)]
    {
        crate::route_guard::refuse_when_closed(ipv6_of(&new))?;
        add_addresses(iface, &new)?;
    }
    #[cfg(windows)]
    crate::sys::net::configure(iface, parsed.mtu, &new)?;
    session.runtime.block_on(session.tunnel.tunnel.renew(StaticSecret::from(parsed.private_key), peer))?;
    for address in &old { remove_address(iface, address)?; }
    session.addresses = parsed.addresses;
    let _ = fs::remove_file(crate::sys::path(SILENT));
    // A disconnect need not wait for the check.
    drop(active);
    RENEWED.store(true, Ordering::Release);
    crate::routing_service::notify_change();
    // Only the account is new. The routes are as they were, IPv6 perhaps refused (`refuse_dead_ipv6`).
    crate::wireguard::probe(&System, provider, iface)?;
    eprintln!("Mustela VPN WireGuard tunnel {iface} moved to a new {id} account without disconnecting");
    crate::timing("WireGuard account change", started);
    Ok(())
}

fn launch(provider: Provider, mode: &str, layer: Option<Vec<std::net::Ipv4Addr>>) -> Result<(), String> {
    let started = std::time::Instant::now();
    let (profile, _) = crate::wireguard::pinned_profile(provider, true)?;
    let endpoint: SocketAddr = crate::wireguard_profile::field(&profile, "Endpoint").ok_or("Missing endpoint")?.parse()
        .map_err(|_| "WireGuard requires a numeric endpoint.")?;
    let parsed = crate::wireguard_profile::parse(&profile, endpoint)?;
    let peer = server_peer(&parsed, endpoint);
    let private_key = StaticSecret::from(parsed.private_key);
    let mtu = parsed.mtu;
    let addresses = parsed.addresses;
    // As an entry layer, use the MASQUE layer's 1280. The exit VPN's own
    // packets then stay small: through Proton Stealth, OpenVPN over TCP kept
    // 1420-byte segments that never arrived, while UDP worked.
    // A MASQUE exit (WARP inside Proton Stealth) is the exception: its QUIC
    // packets are up to 1378 bytes (1350 of UDP payload), which a 1280 layer
    // dropped, so the connect timed out at WARP's egress check. Over Stealth
    // the layer's packets cross a TCP stream, so the profile's MTU is safe.
    let masque_exit = layer.as_ref().is_some_and(|addresses| crate::masque::known_endpoint()
        .is_some_and(|endpoint| matches!(endpoint.ip(), IpAddr::V4(ip) if addresses.contains(&ip))));
    let mtu = if layer.is_some() && !masque_exit { mtu.min(LAYER_MTU) } else { mtu };
    let stealth = crate::wireguard::stealth(provider);
    // Proton over UDP starts at 1280 too. Its profile says 1420, which is
    // 1480 bytes on the wire: a phone hotspot that carried at most 1428
    // dropped every large packet, so the local agent's TLS reply never came
    // and every server failed with a silent agent, while Stealth (TCP) worked.
    let proton_udp = provider == Provider::Proton && !stealth;
    let mtu = if proton_udp && layer.is_none() { mtu.min(LAYER_MTU) } else { mtu };
    // A full WARP or Proton UDP tunnel straight over the network tries a
    // larger size: its device starts there while the routes hold traffic at
    // 1280 until a probe shows the path carries it (see `mtu`). Linux only.
    #[cfg(unix)]
    let widen = ((provider == Provider::Warp || proton_udp) && layer.is_none() && !crate::masque::layered()
        && mtu < crate::mtu::MAX).then_some(crate::mtu::MAX);
    if stealth { eprintln!("Mustela VPN WireGuard: using Proton Stealth (TLS) to {endpoint}"); }
    // Proton's local agent and connectivity check must answer through an
    // entry layer too, so route their addresses into it.
    let layer = layer.map(|mut addresses| {
        if provider == Provider::Proton {
            for address in crate::wireguard::PROTON_LAYER_ROUTES {
                if !addresses.contains(&address) { addresses.push(address); }
            }
        }
        addresses
    });
    let iface = if layer.is_some() { crate::LAYER_TUNNEL } else { provider.interface() };
    if layer.as_ref().is_some_and(|addresses| addresses.contains(&match endpoint.ip() {
        IpAddr::V4(ip) => ip, IpAddr::V6(_) => std::net::Ipv4Addr::UNSPECIFIED })) {
        return Err("The entry layer cannot reach its own server through itself.".into());
    }
    let mut active = ACTIVE.lock().map_err(|_| "WireGuard service state unavailable")?;
    let busy = if active.is_some() { Some("a WireGuard tunnel is running") }
        else if crate::openvpn::active().is_some() { Some("an OpenVPN tunnel is running") }
        else if crate::masque::active().is_some() { Some("a MASQUE tunnel is running") }
        else if !crate::tunnel_released(iface) { Some("the tunnel adapter is still present") }
        else { None };
    if let Some(reason) = busy {
        eprintln!("Mustela VPN WireGuard: not starting because {reason}");
        return Err("Disconnect the existing tunnel first.".into());
    }
    crate::ensure_nm_clear(&System)?;
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all()
        .build().map_err(|error| error.to_string())?;
    // GotaTun opens an adapter that already has the name instead of creating
    // one, and an opened adapter outlives the tunnel. Create it here first.
    #[cfg(windows)]
    let adapter = crate::sys::adapter::create_wintun(iface)?;
    let link = Link::new();
    let device = runtime.block_on(async {
        #[cfg(unix)]
        let tun = TunDevice::from_name(iface);
        // Load the signed wintun.dll installed next to the executable, never one from PATH.
        #[cfg(windows)]
        let tun = TunDevice::from_name_with_wintun_path(iface, &std::env::current_exe().map_err(|e| e.to_string())?
            .with_file_name("wintun.dll"));
        let tun = tun.map_err(|error| format!("Could not open {iface}: {error}"))?;
        if tun.name().map_err(|error| error.to_string())? != iface {
            return Err("GotaTun returned an unexpected interface name".into());
        }
        let outer = if stealth { crate::proton::stealth::Factory::Stealth(endpoint, Default::default()) }
            else { crate::proton::stealth::Factory::Udp(crate::proton::stealth::Udp::default()) };
        let paced = Paced::new(tun.clone(), outer.gate());
        let builder = gotatun::device::build().with_udp(Watched(outer, link.clone()));
        let builder = builder.with_ip_pair(Watched(tun, link.clone()), paced).with_private_key(private_key)
            .with_peer(peer.clone());
        #[cfg(unix)]
        let builder = builder.with_fwmark(MARK.parse().unwrap());
        builder.build().await.map_err(|error| format!("Could not start GotaTun: {error}"))
    })?;
    let tunnel = Tunnel { device, link, peer: Mutex::new(peer), endpoints: crate::wireguard::endpoints(provider, endpoint) };
    let mut routes = Routes::default();
    let setup = (|| {
        #[cfg(windows)]
        {
            crate::sys::net::configure(iface, mtu, &addresses)?;
            // An armed kill switch can now admit the adapter.
            crate::kill_switch::refresh_tunnel()?;
            match &layer {
                Some(addresses) => routes.tunnel_only(iface, addresses)?,
                None => routes.tunnel_all(iface, &[endpoint.ip()])?,
            }
            if mode == "default" && layer.is_none() {
                let ips = crate::wireguard_profile::dns(&profile)?;
                if !ips.is_empty() { crate::sys::dns::route_all(&ips)?; }
            }
        }
        #[cfg(unix)]
        {
        let device_mtu = widen.unwrap_or(mtu).to_string();
        checked(&System, "ip", &["link", "set", "dev", iface, "mtu", &device_mtu, "up"], 4)?;
        add_addresses(iface, &addresses)?;
        checked(&System, "ip", &["link", "set", "dev", iface, "alias", "Mustela VPN WireGuard (GotaTun)"], 4)?;
        match &layer {
            Some(addresses) => routes.add_layer(iface, addresses)?,
            None => {
                // Inside a MASQUE entry layer (MTU 1280), a full-size WireGuard
                // packet does not fit, and large replies from the server stall
                // (TLS took 6 s or timed out through Proton). Advertise a TCP
                // segment size that keeps each WireGuard packet within 1280:
                // 1280 - 60 (outer IPv4, UDP, WireGuard) - 40 or 60 (inner headers).
                let limit = mtu.to_string();
                let held = ["mtu", limit.as_str()];
                let (v4, v6): (&[&str], &[&str]) = if crate::masque::layered() {
                    (&["advmss", "1180"], &["advmss", "1160"])
                } else if widen.is_some() { (&held, &held) } else { (&[], &[]) };
                routes.add("-4", iface, v4)?;
                routes.add("-6", iface, v6)?;
                crate::route_guard::refuse_when_closed(ipv6_of(&addresses))?;
            }
        }
        if mode == "default" && layer.is_none() {
            if let Some(servers) = crate::wireguard_profile::field(&profile, "DNS") {
                let ips = servers.split(',').map(|ip| ip.trim().parse::<IpAddr>())
                    .collect::<Result<Vec<_>, _>>().map_err(|_| "WireGuard DNS entries must be IP addresses.")?;
                let ips: Vec<_> = ips.into_iter().map(|ip| ip.to_string()).collect();
                let mut args = vec!["dns", iface];
                args.extend(ips.iter().map(String::as_str));
                checked(&System, "resolvectl", &args, 4)?;
                checked(&System, "resolvectl", &["domain", iface, "~."], 4)?;
            }
        }
        }
        crate::timing("WireGuard device and routes", started);
        runtime.block_on(tunnel.connect())?;
        crate::timing("WireGuard handshake (from start)", started);
        let verifying = std::time::Instant::now();
        let verify = || if layer.is_some() { crate::wireguard::probe(&System, provider, iface) }
            else { crate::wireguard::verify(&System, provider) };
        verify().or_else(|error| {
            if !crate::is_timeout(&error) { return Err(error); }
            eprintln!("Mustela VPN WireGuard {iface}: first egress probe timed out, retrying");
            verify()
        }).inspect_err(|error| {
            eprintln!("Mustela VPN WireGuard {iface}: egress probe failed: {error}");
            #[cfg(windows)]
            {
                eprintln!("Mustela VPN WireGuard {}", crate::sys::net::diagnose(iface, "104.16.123.96".parse().unwrap()));
                for peer in runtime.block_on(tunnel.device.peers()) {
                    eprintln!("Mustela VPN WireGuard peer: sent {} B, received {} B", peer.stats.tx_bytes, peer.stats.rx_bytes);
                }
            }
        })?;
        crate::timing("WireGuard egress verification", verifying);
        if provider == Provider::Proton && mode == "default" && layer.is_none() { crate::proton::check_dns(iface)?; }
        crate::attempt::check()?;
        if layer.is_some() { routes.remove_layer(&probe_only())?; }
        let uuid = crate::sys::random_uuid()?;
        // A Stealth layer says so, for the status line.
        if layer.is_some() {
            let marker = if stealth { format!("{iface}\nstealth") } else { iface.to_owned() };
            fs::write(crate::sys::path(LAYER), marker).map_err(|error| error.to_string())?;
        }
        fs::write(crate::sys::path(STATUS), format!("{} {uuid} {mode}{}", provider.id(), if stealth { " stealth" } else { "" })).map_err(|error| error.to_string())
    })();
    if let Err(error) = setup {
        #[cfg(windows)]
        let _ = crate::sys::dns::clear();
        #[cfg(windows)]
        drop(routes);
        runtime.block_on(tunnel.device.stop());
        // On Linux after the adapter, as in `stop`.
        #[cfg(unix)]
        drop(routes);
        return Err(error);
    }
    let tunnel = Kept::start(&runtime, tunnel, Service { server: endpoint.ip(), provider, device: layer.is_none().then_some(iface) });
    *active = Some(Session {runtime, tunnel, routes, addresses, #[cfg(windows)] adapter});
    #[cfg(unix)]
    if matches!(provider, Provider::Proton | Provider::Windscribe) && layer.is_none() {
        if let Some((_, uuid, _)) = active_status() { refuse_dead_ipv6(uuid, iface); }
    }
    #[cfg(unix)]
    if let (Some(size), Some((_, uuid, _))) = (widen, active_status()) { widen_mtu(uuid, iface, mtu, size); }
    eprintln!("Mustela VPN WireGuard tunnel {iface} verified via GotaTun{}", if layer.is_some() { " as an entry layer" } else { "" });
    crate::timing("WireGuard connect in the service", started);
    Ok(())
}

pub fn stop() -> Result<(), String> {
    let _ = fs::remove_file(crate::sys::path(STATUS));
    let layered = fs::remove_file(crate::sys::path(LAYER)).is_ok();
    #[cfg(unix)]
    let _ = layered;
    if let Some(session) = ACTIVE.lock().map_err(|_| "WireGuard service state unavailable")?.take() {
        #[cfg(windows)]
        drop(session.routes);
        #[cfg(windows)]
        if let Err(error) = crate::sys::dns::clear() { eprintln!("Mustela VPN DNS policy cleanup: {error}"); }
        session.runtime.block_on(async {
            let _ = tokio::time::timeout(Duration::from_secs(5), session.tunnel.stop()).await;
        });
        session.runtime.shutdown_timeout(Duration::from_secs(1));
        // Linux: only now. While the adapter's address exists, connections that used the tunnel
        // would go on outside it; once it is gone, the kernel refuses their packets.
        #[cfg(unix)]
        drop(session.routes);
        let _ = fs::remove_file(crate::sys::path(SILENT));
        #[cfg(windows)]
        drop(session.adapter);
        // Wait for Windows to delete the adapter, so a service that stops
        // next, as during an upgrade, does not leave it behind.
        #[cfg(windows)]
        {
            let iface = if layered { crate::LAYER_TUNNEL } else { crate::TUNNEL };
            if !crate::wait_for_release(iface, Duration::from_secs(3)) {
                eprintln!("Mustela VPN WireGuard: adapter {iface} still present after stop");
            }
        }
    }
    Ok(())
}

/// Proton carries IPv6 only on some servers (its list marks them), and every
/// guest profile gets the same IPv6 address, so on the others IPv6 went into
/// the tunnel and vanished: apps waited for it to time out before trying
/// IPv4. Once the tunnel is up, check IPv6 through it in the background, and
/// where nothing answers make IPv6 unreachable in the tunnel's table, so apps
/// fall back to IPv4 at once. Nothing leaves outside the tunnel either way.
#[cfg(unix)]
fn refuse_dead_ipv6(uuid: String, iface: &'static str) {
    std::thread::spawn(move || {
        // Both at once, so the answer comes within 2.5 s (it took 6 s one
        // after the other); a round trip over the tunnel is well under that.
        let answers = std::thread::scope(|scope| {
            let checks: Vec<_> = ["[2606:4700:4700::1111]:443", "[2620:fe::fe]:443"].iter().map(|target| scope.spawn(move || {
                let target: SocketAddr = target.parse().expect("fixed IPv6 address");
                let Ok(socket) = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
                    else { return false };
                crate::sys::bind_device(socket2::SockRef::from(&socket), iface, true).is_ok()
                    && socket.connect_timeout(&target.into(), Duration::from_millis(2500)).is_ok()
            })).collect();
            checks.into_iter().any(|check| check.join().unwrap_or(false))
        });
        if answers { return; }
        let Ok(mut active) = ACTIVE.lock() else { return };
        // Only the tunnel that was checked, if it still runs.
        let Some(session) = active.as_mut().filter(|_| active_status().is_some_and(|(_, current, _)| current == uuid))
            else { return };
        match checked(&System, "ip", &["-6", "route", "replace", "unreachable", "default", "table", TABLE], 4) {
            Ok(_) => {
                session.routes.rules.push(["-6", "route", "del", "unreachable", "default", "table", TABLE]
                    .iter().map(|word| word.to_string()).collect());
                eprintln!("Mustela VPN WireGuard: this server carries no IPv6, so IPv6 is refused in the tunnel");
            }
            Err(error) => eprintln!("Mustela VPN WireGuard: could not refuse IPv6 on a server without it: {error}"),
        }
    });
}

/// Lets a tunnel whose device is at `size` but whose routes hold `base` use
/// `size` when a probe of that size crosses it, or puts the device back at
/// `base`. Runs beside the tunnel, so the connect does not wait for it.
#[cfg(unix)]
fn widen_mtu(uuid: String, iface: &'static str, base: u16, size: u16) {
    std::thread::spawn(move || {
        let fits = crate::mtu::fits(iface, size);
        let Ok(_active) = ACTIVE.lock() else { return };
        // Only the tunnel that was probed, if it still runs.
        if !active_status().is_some_and(|(_, current, _)| current == uuid) { return; }
        let result = if fits {
            ["-4", "-6"].iter().try_for_each(|family| checked(&System, "ip",
                &[family, "route", "replace", "default", "dev", iface, "table", TABLE], 4).map(drop))
        } else {
            checked(&System, "ip", &["link", "set", "dev", iface, "mtu", &base.to_string()], 4).map(drop)
        };
        match result {
            Ok(()) if fits => eprintln!("Mustela VPN WireGuard: the path carries {size}-byte packets, so {iface} uses them"),
            Ok(()) => eprintln!("Mustela VPN WireGuard: {size}-byte packets did not cross the tunnel, so {iface} stays at {base}"),
            Err(error) => eprintln!("Mustela VPN WireGuard: could not set the tunnel MTU: {error}"),
        }
    });
}
