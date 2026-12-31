//! WireGuard tunnels (Cloudflare WARP and Proton VPN) through GotaTun, the
//! same userspace WireGuard the desktop service runs.
use crate::tunnel_dns::Resolver;
use crate::tun::{Config, FdSink, Interface, Tun};
use crate::proton::paced::Paced;
use crate::wireguard_watch::{Host, Kept, Link, Tunnel, Watched};
use gotatun::device::Peer;
use gotatun::udp::socket::{UdpSocket, UdpSocketFactory};
use gotatun::udp::{UdpTransportFactory, UdpTransportFactoryParams};
use gotatun::x25519::{PublicKey, StaticSecret};
use ipnetwork::IpNetwork;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

type Transports = (Watched<crate::proton::stealth::Factory>, Watched<Tun>, Paced<Tun>);

/// GotaTun's UDP sockets, excluded from the tunnel they carry. Larger socket
/// buffers keep bursts at high throughput from being dropped.
pub(crate) struct ProtectedUdp(UdpSocketFactory);
impl Default for ProtectedUdp {
    fn default() -> Self {
        Self(UdpSocketFactory { recv_buffer_size: Some(4 << 20), send_buffer_size: Some(4 << 20) })
    }
}
impl UdpTransportFactory for ProtectedUdp {
    type Send = UdpSocket;
    type Recv = UdpSocket;
    async fn bind(&mut self, params: &UdpTransportFactoryParams) -> io::Result<(UdpSocket, UdpSocket)> {
        let (send, receive) = self.0.bind(params).await?;
        // Send and receive share one socket; a refusal fails the tunnel
        // rather than letting WireGuard loop its packets into itself.
        crate::sys::protect(send.socket().as_raw_fd())?;
        Ok((send, receive))
    }
}

pub(crate) use crate::wireguard_profile::{validate, Provider};

/// Whether a saved key is under a day old (as the desktop's wireguard.rs).
pub(crate) fn key_current(path: &std::path::Path) -> bool {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
        .and_then(|created| created.elapsed().ok())
        .is_some_and(|age| age < Duration::from_secs(86_400))
}

/// The saved profile and its endpoint, for Automatic's handshake test (core/src/auto/handshake_probe.rs).
/// None until the provider has connected once and saved a profile.
pub(crate) fn pinned_profile(provider: Provider, _: bool) -> Result<(String, SocketAddr), String> {
    crate::controller::pinned(provider.id())
}

/// Recovering a revoked WARP registration is the desktop service's job.
pub(crate) fn recover_warp() -> Result<bool, String> { Ok(false) }

/// What the app tells a running tunnel, and learns from it.
struct Phone { provider: Provider, network: Notify, reconnecting: AtomicBool }

impl Host for Arc<Phone> {
    fn online(&self) -> bool { !crate::controller::no_network() }
    async fn network_changed(&self) { self.network.notified().await; }
    fn reconnecting(&self, now: bool) {
        self.reconnecting.store(now, Ordering::Release);
        crate::bridge::status_changed();
    }
    async fn carries(&self, again: bool) -> bool {
        crate::wireguard_watch::carries(crate::sys::TUNNEL_DEVICE, self.provider, again).await
    }
    fn give_up(&self, rounds: u32) -> bool {
        if rounds < crate::wireguard_watch::ROUNDS { return false; }
        crate::controller::tunnel_failed("The WireGuard server stopped carrying traffic.");
        true
    }
}

pub(crate) struct Session {
    runtime: tokio::runtime::Runtime,
    tunnel: Kept<Transports>,
    phone: Arc<Phone>,
    pub(crate) resolver: Option<Arc<Resolver>>,
    pub(crate) exit: (String, String),
}

impl Session {
    /// The device moved to another network: the tunnel handshakes again there.
    pub(crate) fn network_changed(&self) { self.phone.network.notify_one(); }
    pub(crate) fn reconnecting(&self) -> bool { self.phone.reconnecting.load(Ordering::Acquire) }

    /// How many bytes the tunnel has carried.
    pub(crate) fn traffic(&self) -> usize {
        self.runtime.block_on(self.tunnel.tunnel.device.peers()).iter().map(|peer| peer.stats.tx_bytes + peer.stats.rx_bytes).sum()
    }

    pub(crate) fn stop(self) {
        if let Some(resolver) = self.resolver { resolver.stop(); }
        self.runtime.block_on(async { let _ = tokio::time::timeout(Duration::from_secs(5), self.tunnel.stop()).await; });
        self.runtime.shutdown_timeout(Duration::from_secs(1));
    }
}

/// The parts of a validated profile that start a tunnel.
pub(crate) struct Profile {
    private_key: StaticSecret,
    public_key: PublicKey,
    preshared_key: Option<[u8; 32]>,
    keepalive: Option<u16>,
    pub(crate) endpoint: SocketAddr,
    addresses: Vec<IpNetwork>,
    dns: Vec<IpAddr>,
    mtu: u16,
}

/// Reads a profile that wireguard_profile::validate accepted. `endpoint` is
/// its Endpoint, already resolved to an address.
pub(crate) fn parse(profile: &str, endpoint: SocketAddr) -> Result<Profile, String> {
    let tunnel = crate::wireguard_profile::parse(profile, endpoint)?;
    Ok(Profile {
        private_key: StaticSecret::from(tunnel.private_key),
        public_key: PublicKey::from(tunnel.public_key),
        preshared_key: tunnel.preshared_key,
        keepalive: tunnel.keepalive,
        endpoint, addresses: tunnel.addresses,
        dns: crate::wireguard_profile::dns(profile)?,
        // Mobile networks rarely carry more, and GotaTun's packet buffers
        // hold 4 KiB: a larger interface MTU could truncate reads.
        mtu: tunnel.mtu.min(1500),
    })
}

impl Profile {
    /// The interface this profile needs. `encrypted` points Android at the
    /// tunnel's own resolver instead of the profile's. Without `NO_IPV6`, Android refuses IPv6.
    pub(crate) fn interface(&self, session: &str, encrypted: bool) -> Result<Config, String> {
        if !encrypted && self.dns.is_empty() {
            return Err("This WireGuard profile names no DNS server. Choose encrypted DNS instead.".into());
        }
        let carried = |network: &&IpNetwork| network.ip() != IpAddr::from(crate::wireguard_profile::NO_IPV6);
        Ok(Config::full(session, self.mtu, self.addresses.iter().filter(carried).copied().collect(), crate::tun::resolvers(encrypted, &self.dns)))
    }
}

/// Starts the tunnel, waits for a handshake and checks its egress. With
/// `stealth` the WireGuard packets travel over TLS (core/src/proton/stealth.rs).
/// `mode` is "default" for the provider's resolvers, or an encrypted mode.
pub(crate) fn start(provider: Provider, profile: Profile, mode: &str, interface: &Interface, stealth: bool) -> Result<Session, String> {
    let encrypted = mode != "default";
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4));
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(workers).thread_name("mustela-wireguard")
        .enable_all().build().map_err(|error| error.to_string())?;
    let mut peer = Peer::new(profile.public_key).with_endpoint(profile.endpoint)
        .with_allowed_ips(["0.0.0.0/0".parse::<IpNetwork>().expect("fixed network"), "::/0".parse().expect("fixed network")]);
    if let Some(psk) = profile.preshared_key { peer = peer.with_preshared_key(psk); }
    peer.keepalive = profile.keepalive;

    let fd = interface.duplicate().map_err(|error| error.to_string())?;
    let resolver = if encrypted {
        let sink = Arc::new(FdSink::new(interface.duplicate().map_err(|e| e.to_string())?));
        Some(Resolver::start(mode, sink, usize::from(profile.mtu))?)
    } else { None };
    let outer = if stealth { crate::proton::stealth::Factory::Stealth(profile.endpoint, Default::default()) }
        else { crate::proton::stealth::Factory::Udp(ProtectedUdp::default()) };
    let link = Link::new();
    let device = {
        let _context = runtime.enter();
        Tun::new(fd, profile.mtu, resolver.clone()).map_err(|error| format!("Could not open the VPN interface: {error}"))
    }.and_then(|tun| runtime.block_on(async {
        let paced = Paced::new(tun.clone(), outer.gate());
        gotatun::device::build().with_udp(Watched(outer, link.clone())).with_ip_pair(Watched(tun, link.clone()), paced)
        .with_private_key(profile.private_key).with_peer(peer.clone()).build().await
    })
        .map_err(|error| format!("Could not start GotaTun: {error}")));
    let device = match device {
        Ok(device) => device,
        Err(error) => {
            if let Some(resolver) = &resolver { resolver.stop(); }
            return Err(error);
        }
    };
    let tunnel = Tunnel { device, link, peer: std::sync::Mutex::new(peer), endpoints: crate::wireguard_profile::endpoints(provider, profile.endpoint) };
    let started = Instant::now();
    let connected = runtime.block_on(tunnel.connect());
    crate::timing("WireGuard handshake", started);
    let phone = Arc::new(Phone { provider, network: Notify::new(), reconnecting: AtomicBool::new(false) });
    let tunnel = Kept::start(&runtime, tunnel, phone.clone());
    let mut session = Session { runtime, tunnel, phone, resolver, exit: Default::default() };
    match connected.and_then(|_| {
        if provider == Provider::Proton {
            // Proton jails a new guest until its local agent accepts the
            // enrollment certificate (core/src/proton/agent.rs); the desktop
            // does this before its egress check too.
            let started = Instant::now();
            crate::proton::agent_signin(crate::sys::TUNNEL_DEVICE, crate::proton::AGENT_CONNECT)?;
            crate::timing("Proton local-agent sign-in", started);
            crate::proton::start_refresh(crate::sys::TUNNEL_DEVICE);
        }
        let trace = crate::controller::verify(session.resolver.as_ref(), || {
            let trace = crate::egress::trace_with_retry()?;
            if crate::wireguard_profile::confirms_egress(provider, &trace) { Ok(trace) }
            else { Err("Could not verify egress through the WireGuard tunnel.".into()) }
        })?;
        if provider == Provider::Proton && !encrypted { crate::proton::check_dns(crate::sys::TUNNEL_DEVICE)?; }
        Ok(trace)
    }) {
        Ok(trace) => {
            session.exit = crate::egress::location(&trace);
            crate::log::info("WireGuard tunnel verified via GotaTun.");
            Ok(session)
        }
        Err(error) => { session.stop(); Err(error) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PROFILE: &str = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 172.16.0.2/32, 2606:4700:110:8a36::2/128\nDNS = 1.1.1.1, 2606:4700:4700::1111\nMTU = 1280\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 162.159.192.1:2408\n";

    #[test]
    fn reads_a_validated_profile() {
        let profile = crate::wireguard_profile::validate(PROFILE).unwrap();
        let parsed = parse(&profile, "162.159.192.1:2408".parse().unwrap()).unwrap();
        assert_eq!(parsed.addresses.len(), 2);
        assert_eq!(parsed.dns.len(), 2);
        assert_eq!(parsed.mtu, 1280);
        assert_eq!(parsed.interface("", true).unwrap().routes.len(), 2);
        let ipv4_only = profile.replace("2606:4700:110:8a36::2", &crate::wireguard_profile::NO_IPV6.to_string());
        let ipv4_only = parse(&ipv4_only, "162.159.192.1:2408".parse().unwrap()).unwrap().interface("", true).unwrap();
        assert_eq!(ipv4_only.routes, ["0.0.0.0/0".parse().unwrap()]);
        assert!(parse(&profile, "0.0.0.0:2408".parse().unwrap()).is_err());
        assert!(parse(&profile.replace("MTU = 1280", "MTU = 9000"), "162.159.192.1:2408".parse().unwrap())
            .is_ok_and(|profile| profile.mtu == 1500));
    }
}
