//! Cloudflare CONNECT-IP sessions run inside the existing routing service.
#[cfg(unix)]
use crate::checked;
use crate::{dns, kill_switch, System};
use std::{fs, net::SocketAddr};

pub const DEVICE: &str = crate::TUNNEL;
pub(crate) const STATUS: &str = "/run/mustela-masque";
/// Present while MASQUE is the entry layer of another VPN, on its own adapter.
const LAYER: &str = "/run/mustela-masque-layer";
/// Asks the service for the MASQUE server's address, enrolling WARP first if needed.
pub(crate) const ENDPOINT_REQUEST: &str = "masque-endpoint";
/// The entry layer's routing table and rule priority. The priority comes
/// before the WireGuard tunnel's, so a WireGuard exit's own packets to its
/// server take the layer too.
#[cfg(unix)] const LAYER_TABLE: &str = "42426";
#[cfg(unix)] const LAYER_PRIORITY: &str = "11026";
pub fn active() -> Option<(String,String)> {
    if !crate::sys::interface_exists(DEVICE) { return None; }
    let data=fs::read_to_string(crate::sys::path(STATUS)).ok()?;
    let (uuid,mode)=data.trim().split_once(' ')?;
    (crate::valid_uuid(uuid) && (mode=="default" || dns::valid_mode(mode))).then(||(uuid.into(),mode.into()))
}

/// True while MASQUE carries only another VPN's connection.
pub fn layered() -> bool {
    crate::sys::interface_exists(crate::LAYER_TUNNEL) && crate::sys::path(LAYER).is_file()
}

/// Routes added for the tunnel. Linux routes for a full tunnel belong to the
/// device; an entry layer adds policy rules, which are removed on stop.
#[cfg(windows)]
type Routes = crate::sys::net::Routes;
#[cfg(unix)]
type Routes = crate::gota::Routes;
static ROUTES: std::sync::Mutex<Option<Routes>> = std::sync::Mutex::new(None);

pub fn stop() -> Result<(),String> {
    let layered = fs::remove_file(crate::sys::path(LAYER)).is_ok();
    #[cfg(windows)]
    if !layered {
        if let Err(error) = crate::sys::dns::clear() { eprintln!("Mustela VPN DNS cleanup: {error}"); }
    }
    #[cfg(unix)]
    if !layered { crate::route_guard::release(); }
    drop(ROUTES.lock().map_err(|_| "MASQUE route state unavailable")?.take());
    native::stop();
    match fs::remove_file(crate::sys::path(STATUS)) {
        Err(e) if e.kind()!=std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(())
    }
}

/// Clears what a service that stopped during a MASQUE entry layer left behind.
pub fn recover() {
    #[cfg(unix)]
    crate::gota::remove_rules("-4", LAYER_PRIORITY);
    let _ = fs::remove_file(crate::sys::path(LAYER));
}

/// The MASQUE server's address when WARP is already enrolled, without enrolling.
pub(crate) fn known_endpoint() -> Option<SocketAddr> { native::endpoint().ok()?.parse().ok() }

pub fn endpoint()->Result<SocketAddr,String>{
    crate::warp::prepare_masque()?;
    native::endpoint()?.parse().map_err(|_|"Invalid endpoint returned by Cloudflare".into())
}

/// Gives the Linux device its MTU and WARP addresses and, for a full tunnel,
/// the half-default routes. An entry layer gets no routes here: the service
/// routes only the next VPN's servers to it.
#[cfg(all(unix, not(test)))]
fn configure(identity: &crate::connect_ip::Identity, name: &str, layer: bool) -> Result<(),String> {
    checked(&System, "ip", &["link", "set", "dev", name, "mtu", &crate::connect_ip::MTU.to_string()], 4)?;
    checked(&System, "ip", &["-4", "address", "add", &format!("{}/32", identity.ipv4), "dev", name], 4)?;
    checked(&System, "ip", &["-6", "address", "add", &format!("{}/128", identity.ipv6), "dev", name, "nodad"], 4)?;
    checked(&System, "ip", &["link", "set", "dev", name, "up"], 4)?;
    if layer { return Ok(()); }
    for family in ["-4", "-6"] { crate::route_guard::prepare(family, &[])?; }
    hold_routes(name, Some(crate::connect_ip::MTU))
}

/// Adds or replaces the full tunnel's half-default routes, held at `limit`
/// bytes or, with none, at the device's MTU.
#[cfg(all(unix, not(test)))]
fn hold_routes(name: &str, limit: Option<u16>) -> Result<(),String> {
    let limit = limit.map(|limit| limit.to_string());
    for family in ["-4", "-6"] { crate::route_guard::carry(family, name, limit.as_deref())?; }
    for (family, network) in [("-4", "0.0.0.0/1"), ("-4", "128.0.0.0/1"), ("-6", "::/1"), ("-6", "8000::/1")] {
        let mut args = vec![family, "route", "replace", network, "dev", name];
        if let Some(limit) = &limit { args.extend(["mtu", limit.as_str()]); }
        checked(&System, "ip", &args, 4)?;
    }
    Ok(())
}

/// Puts the full tunnel back at 1280 bytes, as a new QUIC connection starts
/// small. `widen` raises it again once the connection has measured its path.
#[cfg(all(unix, not(test)))]
fn narrow(name: &str) -> Result<(),String> {
    hold_routes(name, Some(crate::connect_ip::MTU))?;
    checked(&System, "ip", &["link", "set", "dev", name, "mtu", &crate::connect_ip::MTU.to_string()], 4).map(drop)
}

/// Raises the full tunnel above 1280 bytes when the QUIC connection's path
/// carries more (over HTTP/2, the TCP stream carries any size, so up to 1420). quinn's path MTU discovery finds how large a datagram the
/// path takes (up to 1452 bytes of UDP payload, so about 1400-byte packets on
/// a 1500-byte network). The device goes to that size while the routes still
/// hold traffic at 1280, and an echo of the full size has to come back
/// through WARP (`mtu::fits`) before the routes let go. `generation` stops a
/// raise from an older connection once the tunnel has reconnected.
#[cfg(all(unix, not(test)))]
async fn widen(room: crate::connect_ip::Room, name: &'static str,
    generation: std::sync::Arc<std::sync::atomic::AtomicU64>, current: u64) {
    use std::sync::atomic::Ordering;
    let started = std::time::Instant::now();
    let mut last = 0;
    // Discovery sends a few probes after the handshake; wait until it settles.
    loop {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let size = room.current().unwrap_or(0);
        if (size == last && size > 0) || started.elapsed() > std::time::Duration::from_secs(10) { last = size; break; }
        last = size;
    }
    let size = last.min(usize::from(crate::mtu::MAX)) as u16;
    if size < crate::mtu::WORTHWHILE { return; }
    let _ = tokio::task::spawn_blocking(move || {
        let current = || generation.load(Ordering::SeqCst) == current;
        if !current() { return; }
        if let Err(error) = checked(&System, "ip", &["link", "set", "dev", name, "mtu", &size.to_string()], 4) {
            eprintln!("Mustela VPN MASQUE: could not raise the tunnel MTU: {error}");
            return;
        }
        let fits = crate::mtu::fits(name, size);
        if !current() { return; }
        let result = if fits { hold_routes(name, None) } else { narrow(name) };
        match result {
            Ok(()) if fits => eprintln!("Mustela VPN MASQUE: the path carries {size}-byte packets, so the tunnel uses them"),
            Ok(()) => eprintln!("Mustela VPN MASQUE: {size}-byte packets did not cross WARP, so the tunnel stays at 1280"),
            Err(error) => eprintln!("Mustela VPN MASQUE: could not set the tunnel MTU: {error}"),
        }
    }).await;
}

pub fn start(mode:&str,guard:bool) -> Result<(),String> {
    if mode!="default" && !dns::valid_mode(mode) {return Err("Invalid DNS mode.".into());}
    if !guard && kill_switch::armed() {return Err("Firewall protection is active.".into());}
    // Inside a Proton Stealth entry layer, the layer already runs on its own
    // adapter and carries the WARP server's address.
    let inside=crate::gota::layered_stealth();
    if (crate::gota::active().is_some() && !inside) || crate::openvpn::active().is_some() {
        return Err("Disconnect the existing tunnel first.".into());
    }
    crate::ensure_nm_clear(&System)?;
    if !crate::tunnel_released(DEVICE){return Err("MASQUE interface already exists.".into());}
    let addr=endpoint()?;
    // The layer's firewall already admits the entry server and both adapters.
    if guard && !inside { kill_switch::service_arm_masque(DEVICE,addr)?; }
    crate::attempt::check()?;
    native::start(false,inside)?;
    let result=(|| {
        crate::attempt::check()?;
        #[cfg(windows)]
        return windows::setup(mode,addr);
        #[cfg(unix)]
        {
        checked(&System, "ip", &["link", "set", "dev", DEVICE, "alias", "Mustela VPN MASQUE"], 4)?;
        if !crate::tunnel_has_ipv4_route(DEVICE) {return Err("Missing MASQUE IPv4 route.".into());}
        let v6=checked(&System,"ip",&["-6","route","get","2620:fe::fe"],4)?;
        if !v6.split_whitespace().zip(v6.split_whitespace().skip(1)).any(|p|p==("dev",DEVICE)){
            return Err("Missing MASQUE IPv6 route.".into());
        }
        if mode=="default" {
            checked(&System,"resolvectl",&["dns",DEVICE,"1.1.1.1","2606:4700:4700::1111"],5)?;
            checked(&System,"resolvectl",&["domain",DEVICE,"~."],5)?;
        }
        let trace=checked(&System,"curl",&["--disable","--noproxy","*","--silent","--show-error","--fail","--interface",&format!("if!{DEVICE}"),"--resolve","www.cloudflare.com:443:104.16.123.96","--max-time","6","https://www.cloudflare.com/cdn-cgi/trace"],8)?;
        if !trace.lines().any(|l|matches!(l,"warp=on"|"warp=plus")) { return Err("WARP egress verification failed.".into()); }
        write_status(mode)
        }
    })();
    if result.is_err(){stop()?;}
    result
}


/// `masque-layer <address,...>`: a MASQUE entry layer that carries only the
/// connection to the next VPN's servers at those addresses.
pub fn start_layer(list:&str) -> Result<(),String> {
    let addresses=crate::gota::layer_addresses(list)?;
    if crate::gota::active().is_some() || crate::openvpn::active().is_some() || active().is_some() || layered() {
        return Err("Disconnect the existing tunnel first.".into());
    }
    crate::ensure_nm_clear(&System)?;
    if !crate::tunnel_released(crate::LAYER_TUNNEL){return Err("The entry layer's adapter already exists.".into());}
    let addr=endpoint()?;
    if addresses.contains(&match addr.ip() { std::net::IpAddr::V4(ip) => ip, std::net::IpAddr::V6(_) => std::net::Ipv4Addr::UNSPECIFIED }) {
        return Err("The entry layer cannot reach its own server through itself.".into());
    }
    crate::attempt::check()?;
    native::start(true,false)?;
    let result=(|| {
        crate::attempt::check()?;
        #[cfg(windows)]
        let mut routes=Routes::default();
        #[cfg(windows)]
        {
            let (ipv4,ipv6)=crate::warp::masque_addresses()?;
            let networks=[ipnetwork::IpNetwork::new(ipv4.into(),32).map_err(|e|e.to_string())?,
                ipnetwork::IpNetwork::new(ipv6.into(),128).map_err(|e|e.to_string())?];
            crate::sys::net::configure(crate::LAYER_TUNNEL,1280,&networks)?;
            // An armed kill switch can now admit the adapter.
            kill_switch::refresh_tunnel()?;
            routes.tunnel_only(crate::LAYER_TUNNEL,&addresses)?;
        }
        #[cfg(unix)]
        let mut routes=Routes::with(LAYER_TABLE,LAYER_PRIORITY);
        #[cfg(unix)]
        {
            checked(&System, "ip", &["link", "set", "dev", crate::LAYER_TUNNEL, "alias", "Mustela VPN MASQUE entry layer"], 4)?;
            routes.add_layer(crate::LAYER_TUNNEL,&addresses)?;
        }
        *ROUTES.lock().map_err(|_|"MASQUE route state unavailable")?=Some(routes);
        crate::attempt::check()?;
        let probe=||crate::wireguard::probe(&System,crate::wireguard::Provider::Warp,crate::LAYER_TUNNEL);
        probe().or_else(|error| if crate::is_timeout(&error) { probe() } else { Err(error) })
            .map_err(|error| format!("WARP egress verification failed through the MASQUE entry layer: {error}"))?;
        // Left in place, sites on the probe's addresses would leave through WARP, not the exit VPN.
        #[cfg(unix)]
        if let Some(routes)=ROUTES.lock().map_err(|_|"MASQUE route state unavailable")?.as_mut() { routes.remove_layer(&crate::gota::probe_only())?; }
        // The layer has no status file of its own: the exit VPN reports the connection.
        fs::write(crate::sys::path(LAYER),crate::LAYER_TUNNEL).map_err(|e|e.to_string())
    })();
    if result.is_err(){stop()?;}
    else { eprintln!("Mustela VPN MASQUE entry layer verified on {}",crate::LAYER_TUNNEL); }
    result
}

fn write_status(mode:&str)->Result<(),String>{
    let uuid=crate::sys::random_uuid()?;
    fs::write(crate::sys::path(STATUS),format!("{} {mode}",uuid.trim())).map_err(|e|e.to_string())
}

/// The CONNECT-IP transport (see `connect_ip`) and the tun device it feeds.
#[cfg(not(test))]
mod native {
    use crate::connect_ip::{self, Identity};
    use crate::connect_ip::session::{connect, Host, Session};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    static SESSION: Mutex<Option<Session>> = Mutex::new(None);

    pub fn endpoint() -> Result<String,String> { Ok(Identity::load()?.peer().to_string()) }

    /// Connects and creates the tunnel device: the full tunnel, or with
    /// `layer` set, an entry layer on its own adapter that carries another VPN.
    /// With `inside` set the full tunnel runs inside an entry layer (Proton
    /// Stealth), so its QUIC socket follows the layer's routes instead of
    /// being bound to the physical uplink.
    pub fn start(layer: bool, inside: bool) -> Result<(),String> {
        let mut current = SESSION.lock().map_err(|_| "MASQUE state unavailable")?;
        if current.is_some() { return Err("MASQUE is already active".into()); }
        let identity = Identity::load()?;
        let (runtime, tunnel) = connect(open(&identity, inside))?;
        let name = if layer { crate::LAYER_TUNNEL } else { crate::TUNNEL };
        let tun = { let _context = runtime.enter(); crate::sys::transport::open_tun(name)? };
        #[cfg(unix)]
        super::configure(&identity, name, layer)?;
        // Only a full tunnel straight over the network grows past 1280:
        // inside Proton Stealth or as an entry layer, it carries another
        // tunnel whose size is set to fit 1280.
        let widens = cfg!(unix) && !layer && !inside;
        let service = Service { tun, identity, inside, name, widens, generation: Arc::default() };
        *current = Some(Session::start(runtime, tunnel, service));
        Ok(())
    }

    /// The service's side of the tunnel. Only Linux widens the device.
    #[cfg_attr(windows, allow(dead_code))]
    struct Service {
        tun: crate::sys::transport::Tun,
        identity: Identity,
        inside: bool,
        name: &'static str,
        /// Whether the device may grow past 1280 bytes.
        widens: bool,
        /// Counts connections and moves, so a raise for an older one is dropped.
        generation: Arc<AtomicU64>,
    }

    impl Host for Service {
        async fn open(&self) -> Result<connect_ip::Tunnel, String> { open(&Identity::load()?, self.inside).await }
        async fn read(&self, packet: &mut [u8]) -> std::io::Result<usize> { self.tun.device.recv(packet).await }
        async fn write(&self, packet: &[u8]) -> std::io::Result<()> { self.tun.device.send(packet).await.map(drop) }
        async fn roam(&self, tunnel: &connect_ip::Tunnel) -> String { roam(tunnel, self).await }
        /// Raises the device to what this connection's path carries.
        fn connected(&self, _tunnel: &connect_ip::Tunnel) {
            #[cfg(unix)]
            if self.widens {
                tokio::spawn(super::widen(_tunnel.room(), self.name, self.generation.clone(), self.generation.load(Ordering::SeqCst)));
            }
        }
        /// Puts the device back at 1280 bytes, where the next path starts.
        async fn lost(&self) {
            self.generation.fetch_add(1, Ordering::SeqCst);
            #[cfg(unix)]
            if self.widens {
                let name = self.name;
                if let Err(error) = tokio::task::spawn_blocking(move || super::narrow(name)).await.unwrap_or(Ok(())) {
                    eprintln!("Mustela VPN MASQUE: could not reset the tunnel MTU: {error}");
                }
            }
        }
    }

    /// Opens the CONNECT-IP tunnel (connect_ip/open.rs: HTTP/3 first, HTTP/2 on
    /// TCP 443 after a head start). Outside an entry layer the sockets are
    /// bound to the physical uplink, found again on each connect since a
    /// network change can move it. Inside Proton Stealth the layer carries
    /// only the HTTP/3 endpoint, so HTTP/2 is not tried.
    async fn open(identity: &Identity, inside: bool) -> Result<connect_ip::Tunnel, String> {
        let uplink = if inside { None } else { Some(crate::sys::transport::uplink(identity.endpoint)?) };
        crate::connect_ip::open::open(identity, !inside, &exempt(uplink)).await
    }

    /// Binds MASQUE's sockets to `uplink`, when there is one, so they reach
    /// WARP outside the tunnel.
    fn exempt(uplink: Option<String>) -> impl Fn(socket2::SockRef<'_>, crate::connect_ip::open::Transport) -> Result<(), String> + Sync {
        move |socket, transport| {
            let Some(uplink) = uplink.as_deref() else { return Ok(()) };
            match transport {
                crate::connect_ip::open::Transport::Quic =>
                    crate::sys::transport::bind_uplink(socket, uplink).map_err(|error| error.to_string()),
                crate::connect_ip::open::Transport::Tcp => {
                    #[cfg(unix)]
                    crate::sys::mark_socket(socket2::SockRef::from(&*socket), crate::gota::MARK.parse().expect("numeric mark"))
                        .map_err(|error| error.to_string())?;
                    crate::sys::bind_device(socket, uplink, false).map_err(|error| error.to_string())
                }
            }
        }
    }

    /// Follows the computer onto another network without reconnecting. When
    /// the uplink or its address changes (another Wi-Fi network, Ethernet
    /// plugged in), an HTTP/3 tunnel moves its QUIC connection to a new socket
    /// on the new uplink: the CONNECT-IP session, the device and every
    /// connection inside stay, and QUIC validates the new path. An HTTP/2
    /// tunnel's TCP connection cannot move, so it ends at once and reconnects
    /// instead of waiting for PING to time out. Returns only to end the tunnel.
    async fn roam(tunnel: &connect_ip::Tunnel, service: &Service) -> String {
        if service.inside { return std::future::pending().await; }
        let peer = service.identity.endpoint;
        let path = || async move { tokio::task::spawn_blocking(move || crate::sys::transport::path(peer)).await.ok().flatten() };
        let changes = crate::sys::transport::Changes::watch();
        let mut current = path().await;
        loop {
            changes.next().await;
            let Some(next) = path().await else { continue };
            if current.as_ref() == Some(&next) { continue; }
            let (device, source) = &next;
            if current.is_none() { current = Some(next); continue; }
            current = Some(next.clone());
            if matches!(tunnel, connect_ip::Tunnel::Http2(_)) {
                return format!("the network changed to {device} ({source})");
            }
            let exempt = exempt(Some(device.clone()));
            match tunnel.migrate(|| crate::connect_ip::open::quic_socket(&exempt)).await {
                Ok(attempt) => {
                    eprintln!("Mustela VPN MASQUE: moved the tunnel to {device} ({source}) without reconnecting (attempt {attempt})");
                    // The new path may carry less; measure it again.
                    service.lost().await;
                    service.connected(tunnel);
                }
                Err(error) => return format!("could not move to {device}: {error}"),
            }
        }
    }

    pub fn stop() {
        let session = SESSION.lock().ok().and_then(|mut current| current.take());
        if let Some(session) = session { session.end(); }
    }
}
#[cfg(test)]
mod native {
    const UNAVAILABLE: &str = "No live MASQUE transport in unit tests";
    pub fn endpoint() -> Result<String,String> { Err(UNAVAILABLE.into()) }
    pub fn start(_: bool, _: bool) -> Result<(),String> { Err(UNAVAILABLE.into()) }
    pub fn stop() {}
}

/// The adapter exists once the transport has connected. The service then
/// gives it the WARP addresses, the full-tunnel routes and the resolvers,
/// as it does for WireGuard.
#[cfg(windows)]
mod windows {
    use super::{DEVICE, ROUTES};
    use std::net::{IpAddr, SocketAddr};

    pub(super) fn setup(mode:&str,endpoint:SocketAddr)->Result<(),String>{
        let (ipv4,ipv6)=crate::warp::masque_addresses()?;
        let addresses=[ipnetwork::IpNetwork::new(ipv4.into(),32).map_err(|e|e.to_string())?,
            ipnetwork::IpNetwork::new(ipv6.into(),128).map_err(|e|e.to_string())?];
        crate::sys::net::configure(DEVICE,1280,&addresses)?;
        // An armed kill switch can now admit the adapter.
        crate::kill_switch::refresh_tunnel()?;
        let mut routes=crate::sys::net::Routes::default();
        // The HTTP/2 endpoint stays outside the tunnel too, for the fallback.
        let tcp=match endpoint { SocketAddr::V4(v4)=>crate::connect_ip::tcp_peer(*v4.ip()).ip(), other=>other.ip() };
        routes.tunnel_all(DEVICE,&[endpoint.ip(),tcp])?;
        *ROUTES.lock().map_err(|_|"MASQUE route state unavailable")?=Some(routes);
        if mode=="default" {
            let servers:[IpAddr;2]=["1.1.1.1".parse().unwrap(),"2606:4700:4700::1111".parse().unwrap()];
            crate::sys::dns::route_all(&servers)?;
        }
        crate::attempt::check()?;
        crate::wireguard::verify_on(&crate::System,crate::wireguard::Provider::Warp,DEVICE).inspect_err(|error|{
            eprintln!("Mustela VPN MASQUE: egress probe failed: {error}");
            eprintln!("Mustela VPN MASQUE {}",crate::sys::net::diagnose(DEVICE,"104.16.123.96".parse().unwrap()));
        }).map_err(|_|"WARP egress verification failed.".to_string())?;
        super::write_status(mode)
    }
}

