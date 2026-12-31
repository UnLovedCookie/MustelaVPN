//! Keeps a WireGuard tunnel alive, for the desktop service (gota.rs) and the
//! Android app (android/native/src/wireguard.rs).
//!
//! GotaTun resends handshakes to the address it was given, from the socket it
//! opened, for as long as the tunnel runs. When the network changes to one that
//! blocks WARP's port, or the socket stops receiving, that never succeeds and the
//! tunnel looks connected while nothing passes. `Tunnel::keep` notices, and
//! handshakes again from a new socket on each of the provider's ports. The VPN
//! device stays, so traffic waits inside the VPN meanwhile.
//!
//! A server can also go on answering WireGuard while it drops what the tunnel
//! carries: Proton does that to a key it holds back ("jailed"), and answers from
//! the server alone then look like a working tunnel. Or it keeps old connections and
//! lets no new ones through. So `Link` also watches for data that came out of the
//! tunnel, DNS reports when no lookup is answered (`doubt`), and `carries` then asks
//! the internet through the tunnel.
use gotatun::device::{Device, DeviceTransports, Peer};
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::IpSend;
use gotatun::x25519::StaticSecret;
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;
use crate::wireguard_profile::Provider;

/// How long a packet may go unanswered. WireGuard answers data within 10 s, and
/// after 15 s asks for a new handshake itself, which gets the rest of the time.
const SILENCE: Duration = Duration::from_secs(25);
/// After this long without a packet from the server, a router on the way or the server may have
/// forgotten the connection, so the next packet gets `WAKE` to be answered: waiting for WireGuard's
/// own 15 s left the phone without traffic each time. Keepalives would cost battery instead.
const QUIET: Duration = Duration::from_secs(30);
/// Long enough for a phone's radio to wake up and a slow server to answer.
const WAKE: Duration = Duration::from_secs(3);
/// How long the tunnel's packets may bring nothing back from the internet, though the server
/// answers, before `carries` asks. Long enough for a slow site, and asking costs three small connections.
const BARREN: Duration = Duration::from_secs(10);
/// The least time between two such questions: some programs send without ever getting an answer.
const REST: Duration = Duration::from_secs(60);
/// How long the internet gets to answer one.
const ANSWER: Duration = Duration::from_secs(3);
/// Who is asked: Cloudflare, Quad9 and Google, as a Proton server may block one of them.
const INTERNET: [(&str, Ipv4Addr); 3] = [("one.one.one.one", Ipv4Addr::new(1, 1, 1, 1)),
    ("dns.quad9.net", Ipv4Addr::new(9, 9, 9, 9)), ("dns.google", Ipv4Addr::new(8, 8, 8, 8))];
/// Failed rounds of handshakes, over about 20 s, after which the app connects anew: another server
/// or protocol may work where this one does not.
pub(crate) const ROUNDS: u32 = 3;
/// The longest wait between rounds of handshakes.
const MAX_DELAY: Duration = Duration::from_secs(30);
/// A WireGuard packet without data, which nobody answers.
const KEEPALIVE: usize = 32;
/// The first byte of a WireGuard packet that carries traffic, rather than a handshake.
const TRAFFIC: u8 = 4;

/// The running tunnel's link, for `doubt`.
static CURRENT: Mutex<Weak<Link>> = Mutex::new(Weak::new());

/// DNS gets no answers through the tunnel. Asks the internet at once, though other traffic may still
/// arrive: a server can keep old connections going and let no new one through.
pub(crate) fn doubt() {
    if let Some(link) = CURRENT.lock().ok().and_then(|link| link.upgrade()) { link.doubt(); }
}

/// Whether the server answers, seen from the packets on the wire, and whether the internet does,
/// seen from the packets that leave the tunnel.
pub(crate) struct Link {
    opened: Instant,
    /// When the oldest unanswered packet is overdue, in ms after `opened`. 0 when none waits.
    due: AtomicU64,
    /// When the server was last heard, in ms after `opened`.
    heard: AtomicU64,
    /// When traffic that brought nothing back is overdue, as `due`.
    barren: AtomicU64,
    /// Until when `barren` waits at least, as the internet answered a moment ago.
    rest: AtomicU64,
    sent: Notify,
    limits: Limits,
}

/// See `SILENCE`, `QUIET`, `WAKE`, `BARREN` and `REST`.
#[derive(Clone, Copy)]
struct Limits { silence: Duration, quiet: Duration, wake: Duration, barren: Duration, rest: Duration }

#[derive(Debug, PartialEq)]
enum Trouble { Silent, Barren }

impl Link {
    pub(crate) fn new() -> Arc<Self> { Self::with(Limits { silence: SILENCE, quiet: QUIET, wake: WAKE, barren: BARREN, rest: REST }) }
    fn with(limits: Limits) -> Arc<Self> {
        Arc::new(Self { opened: Instant::now(), due: AtomicU64::new(0), heard: AtomicU64::new(0),
            barren: AtomicU64::new(0), rest: AtomicU64::new(0), sent: Notify::new(), limits })
    }

    fn now(&self) -> u64 { self.opened.elapsed().as_millis() as u64 }

    fn sending<'a>(&self, packets: impl Iterator<Item = &'a [u8]>) {
        // Mostly two relaxed loads: a packet is usually waiting already while data flows.
        if self.due.load(Relaxed) != 0 && self.barren.load(Relaxed) != 0 { return; }
        let (mut asks, mut traffic) = (false, false);
        for packet in packets.filter(|packet| packet.len() > KEEPALIVE) {
            asks = true;
            traffic |= packet[0] == TRAFFIC;
        }
        if !asks { return; }
        let now = self.now();
        if traffic && self.barren.load(Relaxed) == 0 {
            self.barren.store((now + self.limits.barren.as_millis() as u64).max(self.rest.load(Relaxed)), Relaxed);
        }
        if self.due.load(Relaxed) == 0 {
            let quiet = u128::from(now.saturating_sub(self.heard.load(Relaxed))) >= self.limits.quiet.as_millis();
            let limit = if quiet { self.limits.wake } else { self.limits.silence };
            self.due.store(now + limit.as_millis() as u64, Relaxed);
        }
        self.sent.notify_one();
    }

    fn answered(&self) {
        self.heard.store(self.now(), Relaxed);
        if self.due.load(Relaxed) != 0 { self.due.store(0, Relaxed); }
    }

    /// An IP packet came out of the tunnel. Only data from a public address counts: the VPN server
    /// itself, such as Proton's resolver, answers a key that is held back too, and a server that
    /// speeds up TCP can accept a connection on its own, before the website has answered.
    fn delivered(&self, packet: &[u8]) {
        if self.barren.load(Relaxed) == 0 { return; }
        let own = packet[0] >> 4 == 4 && packet.get(12..16).is_some_and(|from| Ipv4Addr::new(from[0], from[1], from[2], from[3]).is_private());
        if !own && has_data(packet) { self.barren.store(0, Relaxed); }
    }

    fn doubt(&self) {
        self.barren.store(self.now().max(1), Relaxed);
        self.sent.notify_one();
    }

    /// The internet answered: nothing is overdue, and it is not asked again for a while.
    fn fruitful(&self) {
        self.rest.store(self.now() + self.limits.rest.as_millis() as u64, Relaxed);
        self.barren.store(0, Relaxed);
    }

    /// Resolves once a packet has gone unanswered for too long, by the server or by the internet.
    /// Sleeps while none waits.
    async fn trouble(&self) -> Trouble {
        loop {
            let (due, barren) = (self.due.load(Relaxed), self.barren.load(Relaxed));
            let (next, trouble) = match (due, barren) {
                (0, 0) => { self.sent.notified().await; continue; }
                (due, barren) if due == 0 || (barren != 0 && barren < due) => (barren, Trouble::Barren),
                (due, _) => (due, Trouble::Silent),
            };
            let next = self.opened + Duration::from_millis(next);
            if Instant::now() >= next { return trouble; }
            // The other deadline can still begin, and end sooner than this one.
            let _ = tokio::time::timeout_at(next, self.sent.notified()).await;
        }
    }
}

/// Whether an IP packet holds more than TCP's own signals, such as an accepted connection.
fn has_data(packet: &[u8]) -> bool {
    let (protocol, start) = match packet[0] >> 4 {
        4 => (packet.get(9), usize::from(packet[0] & 15) * 4),
        _ => (packet.get(6), 40),
    };
    match protocol {
        Some(6) => packet.get(start + 12).is_some_and(|offset| packet.len() > start + usize::from(offset >> 4) * 4),
        Some(17) => true,
        _ => false,
    }
}

/// Connects to `target` through `device` and checks its certificate, which only the real one can send.
async fn reaches(device: &str, name: &'static str, target: Ipv4Addr) -> io::Result<()> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    crate::sys::bind_device(socket2::SockRef::from(&socket), device, false)?;
    let stream = socket.connect((target, 443).into()).await?;
    let name = rustls::pki_types::ServerName::try_from(name).map_err(io::Error::other)?;
    tokio_rustls::TlsConnector::from(crate::control_http::tls()).connect(name, stream).await.map(drop)
}

/// Whether the internet answers through the tunnel on `device`: one TLS connection is enough.
/// `again` asks after a reconnect. Proton then also gets a new sign-in to its local agent, which
/// lifts its hold on the key or logs the reason, and the server is skipped if that did not help.
pub(crate) async fn carries(device: &'static str, provider: Provider, again: bool) -> bool {
    if again && provider == Provider::Proton {
        let signin = tokio::task::spawn_blocking(move || crate::proton::agent_signin(device, crate::proton::AGENT_CONNECT)).await;
        if let Ok(Err(error)) = signin { crate::diagnostic("WARN", &format!("WireGuard: {error}")); }
    }
    for _ in 0..if again { 2 } else { 1 } {
        let mut answers = tokio::task::JoinSet::new();
        let started = Instant::now();
        for (name, target) in INTERNET {
            answers.spawn(async move { (name, tokio::time::timeout(ANSWER, reaches(device, name, target)).await) });
        }
        while let Some(answer) = answers.join_next().await {
            match answer {
                Ok((name, Ok(Ok(())))) => {
                    crate::diagnostic("INFO", &format!("WireGuard: asked the internet through the tunnel; {name} answered in {} ms.", started.elapsed().as_millis()));
                    return true;
                }
                Ok((name, Ok(Err(error)))) => crate::diagnostic("WARN", &format!("WireGuard: {name} through the tunnel: {error}")),
                Ok((name, Err(_))) => crate::diagnostic("WARN", &format!("WireGuard: {name} did not answer through the tunnel within {} s.", ANSWER.as_secs())),
                Err(_) => {}
            }
        }
    }
    if again && provider == Provider::Proton { crate::proton::skip_last_pick(); }
    false
}

/// A UDP transport, one end of it, or the device decrypted packets go to, that tells `Link` what it carries.
#[derive(Clone)]
pub(crate) struct Watched<T>(pub(crate) T, pub(crate) Arc<Link>);

impl<T: UdpTransportFactory> UdpTransportFactory for Watched<T> {
    type Send = Watched<T::Send>;
    type Recv = Watched<T::Recv>;
    async fn bind(&mut self, params: &UdpTransportFactoryParams) -> io::Result<(Self::Send, Self::Recv)> {
        let (send, receive) = self.0.bind(params).await?;
        Ok((Watched(send, self.1.clone()), Watched(receive, self.1.clone())))
    }
}

impl<T: UdpSend> UdpSend for Watched<T> {
    type SendManyBuf = T::SendManyBuf;
    async fn send_to(&self, packet: Packet, destination: SocketAddr) -> io::Result<()> {
        self.1.sending(std::iter::once(&packet[..]));
        self.0.send_to(packet, destination).await
    }
    fn max_number_of_packets_to_send(&self) -> usize { self.0.max_number_of_packets_to_send() }
    async fn send_many_to(&self, buffer: &mut Self::SendManyBuf, packets: &mut Vec<(Packet, SocketAddr)>) -> io::Result<()> {
        self.1.sending(packets.iter().map(|(packet, _)| &packet[..]));
        self.0.send_many_to(buffer, packets).await
    }
    fn local_addr(&self) -> io::Result<Option<SocketAddr>> { self.0.local_addr() }
    #[cfg(target_os = "linux")]
    fn set_fwmark(&self, mark: u32) -> io::Result<()> { self.0.set_fwmark(mark) }
}

impl<T: UdpRecv> UdpRecv for Watched<T> {
    type RecvManyBuf = T::RecvManyBuf;
    async fn recv_from(&mut self, pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        let received = self.0.recv_from(pool).await?;
        self.1.answered();
        Ok(received)
    }
    async fn recv_many_from(&mut self, buffer: &mut Self::RecvManyBuf, pool: &mut PacketBufPool,
        packets: &mut Vec<(Packet, SocketAddr)>) -> io::Result<()> {
        self.0.recv_many_from(buffer, pool, packets).await?;
        self.1.answered();
        Ok(())
    }
    fn enable_udp_gro(&self) -> io::Result<()> { self.0.enable_udp_gro() }
}

impl<T: IpSend> IpSend for Watched<T> {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        let packet = packet.into_bytes();
        self.1.delivered(&packet);
        match packet.try_into_ip() {
            Ok(packet) => self.0.send(packet).await,
            Err(error) => Err(io::Error::new(io::ErrorKind::InvalidData, error.to_string())),
        }
    }
}

/// What differs between the systems.
pub(crate) trait Host: Send + Sync + 'static {
    /// Whether there is any network to reconnect over.
    fn online(&self) -> bool { true }
    /// Resolves when the device moved to another network.
    fn network_changed(&self) -> impl Future<Output = ()> + Send { std::future::pending() }
    /// The tunnel stopped carrying traffic (true), or carries it again.
    fn reconnecting(&self, _: bool) {}
    /// Whether the internet answers through the tunnel (see `carries`). `again` after a reconnect.
    fn carries(&self, _again: bool) -> impl Future<Output = bool> + Send { std::future::ready(true) }
    /// Every port failed `rounds` times in a row, or the server carries nothing (`ROUNDS` at once). True ends the watch, as the host connects anew.
    fn give_up(&self, _rounds: u32) -> bool { false }
}

/// A running GotaTun device and the addresses its server answers on.
pub(crate) struct Tunnel<T: DeviceTransports> {
    pub(crate) device: Device<T>,
    pub(crate) link: Arc<Link>,
    /// Changes when the tunnel moves to another key (`renew`).
    pub(crate) peer: Mutex<Peer>,
    pub(crate) endpoints: Vec<SocketAddr>,
}

impl<T: DeviceTransports> Tunnel<T> {
    pub(crate) fn peer(&self) -> Peer { self.peer.lock().unwrap_or_else(PoisonError::into_inner).clone() }

    /// Moves the running tunnel to another key that the same server knows, from a new socket. The
    /// device stays, so traffic waits inside the VPN for the one handshake this takes.
    #[allow(dead_code)] // Android starts a second tunnel instead: its interface cannot change address.
    pub(crate) async fn renew(&self, key: StaticSecret, peer: Peer) -> Result<SocketAddr, String> {
        *self.peer.lock().unwrap_or_else(PoisonError::into_inner) = peer;
        // GotaTun opens its socket again for a new key, and may find the old port still taken.
        self.device.write(async |device| { device.set_private_key(key).await; device.set_listen_port(0) }).await.map_err(|error| error.to_string())?;
        self.handshake(true).await
    }

    /// The first handshake. Whoever asked for the connection can abandon it.
    pub(crate) async fn connect(&self) -> Result<SocketAddr, String> {
        let cancelled = async {
            while !crate::attempt::cancelled() { tokio::time::sleep(Duration::from_millis(80)).await; }
        };
        tokio::select! {
            result = self.handshake(false) => result,
            () = cancelled => Err(crate::attempt::CANCELLED.to_owned()),
        }
    }

    /// Tries each endpoint until one completes a handshake (see
    /// `wireguard_profile::handshake_attempts`). `again` first drops the session
    /// and moves to a new socket and source port.
    async fn handshake(&self, again: bool) -> Result<SocketAddr, String> {
        let peer = self.peer();
        let key = &peer.public_key;
        if again { self.device.set_listen_port(0).await.map_err(|error| error.to_string())?; }
        let attempts = crate::wireguard_profile::handshake_attempts(&self.endpoints);
        let (tries, mut last) = (attempts.len(), String::new());
        for (index, (endpoint, limit)) in attempts.into_iter().enumerate() {
            if again || index != 0 {
                // A fresh peer sends the next handshake at once, to the next port or again.
                let peer = peer.clone().with_endpoint(endpoint);
                self.device.write(async |device| { device.remove_peer(key).await; device.add_peer(peer) }).await
                    .map_err(|error| error.to_string())?;
            }
            last = match tokio::time::timeout(limit, self.device.force_handshake(key)).await {
                Ok(Ok(())) => {
                    crate::diagnostic("INFO", &format!("WireGuard handshake complete with {endpoint}."));
                    return Ok(endpoint);
                }
                Ok(Err(error)) => format!("WireGuard handshake with {endpoint} failed: {error}"),
                Err(_) => format!("WireGuard handshake with {endpoint} timed out."),
            };
            crate::diagnostic("WARN", &format!("{last} (attempt {}/{tries})", index + 1));
        }
        match &self.endpoints[..] {
            [first, _, ..] => Err(format!("WireGuard could not handshake with {} on any of {} UDP ports.", first.ip(), self.endpoints.len())),
            _ => Err(last),
        }
    }

    /// Reconnects whenever the server falls silent, carries nothing or the network changes.
    /// Returns only when the host gives up on this tunnel.
    pub(crate) async fn keep(&self, host: &impl Host) {
        loop {
            let (reason, barren) = tokio::select! {
                trouble = self.link.trouble() => match trouble {
                    Trouble::Silent => ("the server stopped answering", false),
                    Trouble::Barren if host.carries(false).await => { self.link.fruitful(); continue; }
                    Trouble::Barren => ("the internet does not answer through the tunnel", true),
                },
                () = host.network_changed() => ("the network changed", false),
            };
            crate::diagnostic("WARN", &format!("WireGuard: {reason}; reconnecting."));
            host.reconnecting(true);
            let started = Instant::now();
            let (mut rounds, mut delay) = (0, Duration::from_secs(2));
            loop {
                // Without a network an attempt only drains the battery.
                if !host.online() { host.network_changed().await; continue; }
                match self.handshake(true).await {
                    Ok(endpoint) if barren && !host.carries(true).await => {
                        crate::diagnostic("WARN", &format!("WireGuard: {endpoint} answers, but nothing crosses the tunnel after a new handshake either."));
                        if host.give_up(ROUNDS) { return; }
                        delay = MAX_DELAY;
                    }
                    Ok(endpoint) => {
                        crate::diagnostic("INFO", &format!("WireGuard reconnected to {endpoint} in {} ms.", started.elapsed().as_millis()));
                        break;
                    }
                    Err(_) if !host.online() => continue,
                    Err(error) => {
                        rounds += 1;
                        crate::diagnostic("WARN", &format!("WireGuard reconnect {rounds} failed: {error}"));
                        if host.give_up(rounds) { return; }
                    }
                }
                tokio::select! {
                    () = tokio::time::sleep(delay) => {}
                    () = host.network_changed() => {}
                }
                delay = (delay * 2).min(MAX_DELAY);
            }
            if barren { self.link.fruitful(); }
            host.reconnecting(false);
        }
    }
}

/// A tunnel with its watch running.
pub(crate) struct Kept<T: DeviceTransports> { pub(crate) tunnel: Arc<Tunnel<T>>, watch: tokio::task::JoinHandle<()> }

impl<T: DeviceTransports> Kept<T> {
    pub(crate) fn start(runtime: &tokio::runtime::Runtime, tunnel: Tunnel<T>, host: impl Host) -> Self {
        let tunnel = Arc::new(tunnel);
        if let Ok(mut current) = CURRENT.lock() { *current = Arc::downgrade(&tunnel.link); }
        let kept = tunnel.clone();
        Self { tunnel, watch: runtime.spawn(async move { kept.keep(&host).await }) }
    }

    pub(crate) async fn stop(self) {
        self.watch.abort();
        let _ = self.watch.await;
        if let Some(tunnel) = Arc::into_inner(self.tunnel) { tunnel.device.stop().await; }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto::tunnel_speed::wire;
    use gotatun::x25519::PublicKey;
    use std::sync::atomic::{AtomicBool, AtomicU32};
    use tokio::net::UdpSocket;

    const PATIENCE: Duration = Duration::from_millis(300);
    const LIMITS: Limits = Limits { silence: PATIENCE, quiet: Duration::from_secs(60), wake: Duration::from_secs(60),
        barren: Duration::from_secs(60), rest: Duration::from_secs(60) };

    fn key(byte: u8) -> (StaticSecret, PublicKey) {
        let private = StaticSecret::from([byte; 32]);
        let public = PublicKey::from(&private);
        (private, public)
    }
    fn udp() -> crate::proton::stealth::Factory { crate::proton::stealth::Factory::Udp(Default::default()) }
    fn peer(key: PublicKey) -> Peer { Peer::new(key).with_allowed_ips(["0.0.0.0/0".parse().unwrap()]) }

    /// One of the server's ports: passes packets on to it until `open` is false.
    async fn port(server: SocketAddr, open: Arc<AtomicBool>) -> SocketAddr {
        let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = front.local_addr().unwrap();
        tokio::spawn(async move {
            let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (mut out, mut into, mut client) = ([0u8; 2048], [0u8; 2048], None);
            loop {
                tokio::select! {
                    Ok((size, from)) = front.recv_from(&mut out) => {
                        client = Some(from);
                        if open.load(Relaxed) { back.send_to(&out[..size], server).await.unwrap(); }
                    }
                    Ok((size, _)) = back.recv_from(&mut into) => if let (true, Some(client)) = (open.load(Relaxed), client) {
                        front.send_to(&into[..size], client).await.unwrap();
                    }
                }
            }
        });
        address
    }

    #[derive(Default)]
    struct Phone { network: Notify, states: std::sync::Mutex<Vec<bool>>, rounds: AtomicU32 }
    impl Host for Arc<Phone> {
        fn network_changed(&self) -> impl Future<Output = ()> + Send { self.network.notified() }
        fn reconnecting(&self, now: bool) { self.states.lock().unwrap().push(now); }
        fn give_up(&self, rounds: u32) -> bool { self.rounds.store(rounds, Relaxed); true }
    }

    async fn within(limit: Duration, done: impl Fn() -> bool) -> bool {
        tokio::time::timeout(limit, async { while !done() { tokio::time::sleep(Duration::from_millis(10)).await; } }).await.is_ok()
    }

    /// An IPv4 packet (protocol 253, for experiments) that ends in `mark`.
    fn packet(mark: u8) -> Vec<u8> {
        let mut packet = vec![0x45, 0, 0, 21, 0, 0, 0, 0, 64, 253, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1, mark];
        let sum = packet[..20].chunks(2).map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]]))).sum::<u32>();
        packet[10..12].copy_from_slice(&(!((sum & 0xffff) + (sum >> 16)) as u16).to_be_bytes());
        packet
    }

    /// The reported bug: the port in use goes dead and the tunnel never recovers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dead_port_or_a_network_change_moves_the_tunnel_to_a_port_that_answers() {
        let ((client, client_key), (server, server_key)) = (key(1), key(2));
        let (server_wire, deliver, collect) = wire();
        let server = gotatun::device::build().with_udp(udp()).with_ip_pair(deliver, collect).with_private_key(server)
            .with_peer(peer(client_key)).build().await.unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], server.read(async |device| device.listen_port()).await));
        let open = [Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(true))];
        let endpoints = vec![port(address, open[0].clone()).await, port(address, open[1].clone()).await];

        let link = Link::with(LIMITS);
        let (client_wire, deliver, collect) = wire();
        let peer = peer(server_key).with_endpoint(endpoints[0]);
        let device = gotatun::device::build().with_udp(Watched(udp(), link.clone())).with_ip_pair(deliver, collect)
            .with_private_key(client).with_peer(peer.clone()).build().await.unwrap();
        let tunnel = Tunnel { device, link, peer: peer.into(), endpoints: endpoints.clone() };
        assert_eq!(tunnel.connect().await, Ok(endpoints[0]));

        let arrives = |mark: u8| {
            client_wire.to_tunnel.send(packet(mark)).unwrap();
            let wire = &server_wire;
            move || std::iter::from_fn(|| wire.from_tunnel.try_recv().ok()).any(|packet| packet.last() == Some(&mark))
        };
        assert!(within(Duration::from_secs(2), arrives(1)).await);
        // Unwatched, the tunnel stays dead once its port is.
        open[0].store(false, Relaxed);
        assert!(!within(PATIENCE * 2, arrives(2)).await);

        let phone = Arc::new(Phone::default());
        let watching = async {
            assert!(within(Duration::from_secs(3), || phone.states.lock().unwrap()[..] == [true, false]).await);
            assert!(within(Duration::from_secs(2), arrives(3)).await);
            // Another network, where only the first port works: reconnects without waiting for silence.
            tunnel.link.answered();
            open[0].store(true, Relaxed);
            open[1].store(false, Relaxed);
            phone.network.notify_one();
            assert!(within(Duration::from_secs(3), || phone.states.lock().unwrap().len() == 4).await);
            assert!(within(Duration::from_secs(2), arrives(4)).await);
        };
        tokio::select! { () = tunnel.keep(&phone) => panic!("gave up"), () = watching => {} }
        assert_eq!(phone.rounds.load(Relaxed), 0);

        // Another account on the same server: the server knows its key, and the device goes on.
        let (renewed, renewed_key) = key(3);
        server.write(async |device| { device.remove_peer(&client_key).await; device.add_peer(self::peer(renewed_key)) }).await.unwrap();
        assert_eq!(tunnel.renew(renewed, tunnel.peer()).await, Ok(endpoints[0]));
        assert!(within(Duration::from_secs(2), arrives(5)).await);
        tunnel.device.stop().await;
        server.stop().await;
    }

    /// A server that answers WireGuard and drops all traffic, as Proton does to a key it holds back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_server_that_answers_but_carries_nothing_is_left() {
        #[derive(Default)]
        struct Desktop { works: AtomicBool, asked: std::sync::Mutex<Vec<bool>>, left: AtomicU32 }
        impl Host for Arc<Desktop> {
            async fn carries(&self, again: bool) -> bool { self.asked.lock().unwrap().push(again); self.works.load(Relaxed) }
            fn give_up(&self, rounds: u32) -> bool { self.left.store(rounds, Relaxed); true }
        }
        let ((client, client_key), (server, server_key)) = (key(3), key(4));
        // Its `_wire` is never read, so it takes every packet and passes none on.
        let (_wire, deliver, collect) = wire();
        let mut keeps_alive = peer(client_key);
        keeps_alive.keepalive = Some(1);
        let server = gotatun::device::build().with_udp(udp()).with_ip_pair(deliver, collect).with_private_key(server)
            .with_peer(keeps_alive).build().await.unwrap();
        let endpoint = SocketAddr::from(([127, 0, 0, 1], server.read(async |device| device.listen_port()).await));
        // The server is never silent for long enough to count.
        let link = Link::with(Limits { silence: PATIENCE * 6, barren: PATIENCE, rest: PATIENCE * 2, ..LIMITS });
        let (client_wire, deliver, collect) = wire();
        let peer = peer(server_key).with_endpoint(endpoint);
        let device = gotatun::device::build().with_udp(Watched(udp(), link.clone())).with_ip_pair(Watched(deliver, link.clone()), collect)
            .with_private_key(client).with_peer(peer.clone()).build().await.unwrap();
        let tunnel = Tunnel { device, link, peer: Mutex::new(peer), endpoints: vec![endpoint] };
        assert_eq!(tunnel.connect().await, Ok(endpoint));

        let desktop = Arc::new(Desktop::default());
        desktop.works.store(true, Relaxed);
        let traffic = async { loop { client_wire.to_tunnel.send(packet(1)).unwrap(); tokio::time::sleep(PATIENCE / 6).await; } };
        let watching = async {
            // The internet answers, so an app's own silence changes nothing.
            assert!(within(PATIENCE * 4, || !desktop.asked.lock().unwrap().is_empty()).await);
            desktop.works.store(false, Relaxed);
            std::future::pending::<()>().await;
        };
        let left = tokio::select! {
            () = tunnel.keep(&desktop) => true,
            () = traffic => false,
            () = watching => false,
            () = tokio::time::sleep(PATIENCE * 20) => false,
        };
        assert!(left, "the tunnel still looks fine");
        assert_eq!((&desktop.asked.lock().unwrap()[..], desktop.left.load(Relaxed)), (&[false, false, true][..], ROUNDS));
        tunnel.device.stop().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn only_traffic_from_the_internet_shows_that_the_tunnel_carries() {
        let link = Link::with(Limits { barren: PATIENCE, ..LIMITS });
        let barren = || { let link = link.clone(); async move { tokio::time::timeout(PATIENCE * 2, link.trouble()).await == Ok(Trouble::Barren) } };
        let from = |address: [u8; 4]| { let mut packet = packet(1); packet[12..16].copy_from_slice(&address); packet };
        // A handshake is not traffic.
        link.sending([&[1; 148][..]].into_iter());
        link.answered();
        assert!(!barren().await);
        link.sending([&[4; 80][..]].into_iter());
        link.answered();
        link.delivered(&from([10, 2, 0, 1]));
        assert!(barren().await, "the VPN server's own answers show nothing");
        // Accepted connections alone may come from the VPN server too; protocol 6 is TCP, 17 UDP.
        let from_web = |protocol: u8, data: usize| {
            let mut packet = from([1, 1, 1, 1]);
            packet[9] = protocol;
            packet.truncate(20);
            packet.extend([0, 80, 0, 80, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x12, 0, 0, 0, 0, 0, 0]);
            packet.extend(vec![1; data]);
            packet
        };
        link.delivered(&from_web(6, 0));
        assert!(barren().await, "an accepted connection is no data");
        link.delivered(&from_web(6, 1));
        assert!(!barren().await);
        link.sending([&[4; 80][..]].into_iter());
        link.delivered(&from_web(17, 0));
        assert!(!barren().await);
        link.fruitful();
        link.sending([&[4; 80][..]].into_iter());
        link.answered();
        assert!(!barren().await, "not asked again so soon");
        link.doubt();
        assert!(barren().await, "DNS without answers does not wait");
    }

    #[tokio::test]
    async fn only_unanswered_data_counts_as_silence() {
        let link = Link::with(LIMITS);
        let silent = |limit| { let link = link.clone(); async move { tokio::time::timeout(limit, link.trouble()).await.is_ok() } };
        link.sending([&[4; KEEPALIVE][..]].into_iter());
        assert!(!silent(PATIENCE * 2).await, "an idle tunnel's keepalives need no answer");
        link.sending([&[4; KEEPALIVE][..], &[1; 148]].into_iter());
        assert!(!silent(PATIENCE / 3).await);
        link.answered();
        assert!(!silent(PATIENCE * 2).await);
        link.sending([&[4; 80][..]].into_iter());
        assert!(silent(PATIENCE * 2).await);
    }

    #[tokio::test]
    async fn the_first_packet_after_a_quiet_spell_has_less_time() {
        let link = Link::with(Limits { silence: Duration::from_secs(60), quiet: PATIENCE, wake: PATIENCE / 3, ..LIMITS });
        let silent = || { let link = link.clone(); async move { tokio::time::timeout(PATIENCE, link.trouble()).await.is_ok() } };
        link.answered();
        link.sending([&[4; 80][..]].into_iter());
        assert!(!silent().await, "a busy tunnel keeps the full time");
        link.answered();
        tokio::time::sleep(PATIENCE).await;
        link.sending([&[4; 80][..]].into_iter());
        assert!(silent().await);
    }
}
