//! WireGuard tunnels (Cloudflare WARP and Proton VPN) through GotaTun, the
//! same userspace WireGuard the desktop service runs.
use crate::tunnel_dns::Resolver;
use crate::tun::{Config, FdSink, Interface, Tun};
use base64::Engine as _;
use gotatun::device::{Device, Peer};
use gotatun::udp::socket::{UdpSocket, UdpSocketFactory};
use gotatun::udp::{UdpTransportFactory, UdpTransportFactoryParams};
use gotatun::x25519::{PublicKey, StaticSecret};
use ipnetwork::IpNetwork;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;

use std::sync::Arc;
use std::time::Duration;

type Transports = (ProtectedUdp, Tun, Tun);

/// GotaTun's UDP sockets, excluded from the tunnel they carry. Larger socket
/// buffers keep bursts at high throughput from being dropped.
struct ProtectedUdp(UdpSocketFactory);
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

pub(crate) struct Session {
    runtime: tokio::runtime::Runtime,
    device: Option<Device<Transports>>,
    pub(crate) resolver: Option<Arc<Resolver>>,
    pub(crate) exit: (String, String),
}

impl Session {
    pub(crate) fn stop(mut self) {
        if let Some(resolver) = self.resolver.take() { resolver.stop(); }
        if let Some(device) = self.device.take() {
            self.runtime.block_on(async { let _ = tokio::time::timeout(Duration::from_secs(5), device.stop()).await; });
        }
        self.runtime.shutdown_timeout(Duration::from_secs(1));
    }
}

fn key(encoded: &str) -> Result<[u8; 32], String> {
    base64::engine::general_purpose::STANDARD.decode(encoded).ok()
        .and_then(|bytes| bytes.try_into().ok()).ok_or("Invalid WireGuard key".into())
}

fn field<'a>(profile: &'a str, name: &str) -> Option<&'a str> {
    profile.lines().filter_map(|line| line.split_once('='))
        .find_map(|(key, value)| (key.trim() == name).then(|| value.trim()))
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
    let get = |name| field(profile, name);
    if endpoint.port() == 0 || endpoint.ip().is_unspecified() || endpoint.ip().is_loopback() || endpoint.ip().is_multicast() {
        return Err("Invalid WireGuard endpoint.".into());
    }
    let addresses: Vec<IpNetwork> = get("Address").ok_or("Missing tunnel addresses")?.split(',')
        .map(|value| value.trim().parse().map_err(|_| "Invalid WireGuard interface address"))
        .collect::<Result<_, _>>()?;
    if !addresses.iter().any(IpNetwork::is_ipv4) || !addresses.iter().any(IpNetwork::is_ipv6) {
        return Err("WireGuard requires IPv4 and IPv6 tunnel addresses.".into());
    }
    let dns = match get("DNS") {
        Some(servers) => servers.split(',').map(|ip| ip.trim().parse::<IpAddr>())
            .collect::<Result<Vec<_>, _>>().map_err(|_| "WireGuard DNS entries must be IP addresses.")?,
        None => Vec::new(),
    };
    let mtu = get("MTU").unwrap_or("1280").parse::<u16>().map_err(|_| "Invalid WireGuard MTU")?;
    if !(1280..=9000).contains(&mtu) { return Err("Invalid WireGuard MTU".into()); }
    Ok(Profile {
        private_key: StaticSecret::from(key(get("PrivateKey").ok_or("Missing private key")?)?),
        public_key: PublicKey::from(key(get("PublicKey").ok_or("Missing peer key")?)?),
        preshared_key: get("PresharedKey").map(key).transpose()?,
        keepalive: get("PersistentKeepalive").map(|value| value.parse().map_err(|_| "Invalid keepalive interval")).transpose()?,
        endpoint, addresses, dns,
        // Mobile networks rarely carry more, and GotaTun's packet buffers
        // hold 4 KiB: a larger interface MTU could truncate reads.
        mtu: mtu.min(1500),
    })
}

impl Profile {
    /// The interface this profile needs. `encrypted` points Android at the
    /// tunnel's own resolver instead of the profile's.
    pub(crate) fn interface(&self, session: &str, encrypted: bool) -> Result<Config, String> {
        if !encrypted && self.dns.is_empty() {
            return Err("This WireGuard profile names no DNS server. Choose encrypted DNS instead.".into());
        }
        Ok(Config::full(session, self.mtu, self.addresses.clone(), crate::tun::resolvers(encrypted, &self.dns)))
    }
}

/// Starts the tunnel, waits for a handshake and checks its egress.
/// `mode` is "default" for the provider's resolvers, or an encrypted mode.
fn provider(warp: bool) -> crate::wireguard_profile::Provider {
    if warp { crate::wireguard_profile::Provider::Warp } else { crate::wireguard_profile::Provider::Proton }
}

pub(crate) fn start(warp: bool, profile: Profile, mode: &str, interface: &Interface) -> Result<Session, String> {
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
    let device = {
        let _context = runtime.enter();
        Tun::new(fd, profile.mtu, resolver.clone()).map_err(|error| format!("Could not open the VPN interface: {error}"))
    }.and_then(|tun| runtime.block_on(gotatun::device::build().with_udp(ProtectedUdp::default()).with_ip(tun)
        .with_private_key(profile.private_key).with_peer(peer.clone()).build())
        .map_err(|error| format!("Could not start GotaTun: {error}")));
    let device = match device {
        Ok(device) => device,
        Err(error) => {
            if let Some(resolver) = &resolver { resolver.stop(); }
            return Err(error);
        }
    };
    let mut session = Session { runtime, device: Some(device), resolver, exit: Default::default() };
    match handshake(&session, warp, &profile.public_key, &peer, profile.endpoint).and_then(|()| {
        let trace = crate::egress::trace_with_retry()?;
        if !crate::wireguard_profile::confirms_egress(provider(warp), &trace) {
            return Err("Could not verify egress through the WireGuard tunnel.".into());
        }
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

/// Tries the endpoint and, for WARP, the same address on Cloudflare's other
/// ports, until one completes a handshake.
fn handshake(session: &Session, warp: bool, key: &PublicKey, peer: &Peer, endpoint: SocketAddr) -> Result<(), String> {
    let device = session.device.as_ref().ok_or("WireGuard stopped.")?;
    let endpoints = crate::wireguard_profile::endpoints(provider(warp), endpoint);
    let count = endpoints.len();
    let timeout = Duration::from_millis(if count == 1 { 9000 } else { 2500 });
    for (index, candidate) in endpoints.into_iter().enumerate() {
        let result = session.runtime.block_on(async {
            if index != 0 {
                // A fresh peer sends the next handshake to the new port at once.
                device.remove_peer(key).await.map_err(|error| error.to_string())?;
                device.add_peer(peer.clone().with_endpoint(candidate)).await.map_err(|error| error.to_string())?;
            }
            tokio::select! {
                handshake = tokio::time::timeout(timeout, device.force_handshake(key)) => {
                    handshake.map_err(|_| format!("WireGuard handshake with {candidate} timed out."))?
                        .map_err(|error| format!("WireGuard handshake with {candidate} failed: {error}"))
                }
                cancelled = async {
                    loop {
                        if crate::attempt::cancelled() { break Err(crate::attempt::CANCELLED.to_owned()); }
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    }
                } => cancelled,
            }
        });
        match result {
            Ok(()) => { crate::log::info(&format!("WireGuard handshake complete with {candidate}.")); return Ok(()); }
            Err(error) if crate::attempt::cancelled() || count == 1 => return Err(error),
            Err(error) => crate::log::warn(&format!("{error} (endpoint {}/{count})", index + 1)),
        }
    }
    Err(format!("WireGuard could not handshake with {} on any of {count} UDP ports.", endpoint.ip()))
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
        assert!(parse(&profile, "0.0.0.0:2408".parse().unwrap()).is_err());
        assert!(parse(&profile.replace("MTU = 1280", "MTU = 9000"), "162.159.192.1:2408".parse().unwrap())
            .is_ok_and(|profile| profile.mtu == 1500));
    }
}
