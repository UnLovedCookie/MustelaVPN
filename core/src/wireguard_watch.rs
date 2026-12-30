//! Keeps a WireGuard tunnel alive, for the desktop service (gota.rs) and the
//! Android app (android/native/src/wireguard.rs).
//!
//! GotaTun resends handshakes to the address it was given, from the socket it
//! opened, for as long as the tunnel runs. When the network changes to one that
//! blocks WARP's port, or the socket stops receiving, that never succeeds and the
//! tunnel looks connected while nothing passes. `Tunnel::keep` notices, and
//! handshakes again from a new socket on each of the provider's ports. The VPN
//! device stays, so traffic waits inside the VPN meanwhile.
use gotatun::device::{Device, DeviceTransports, Peer};
use gotatun::packet::{Packet, PacketBufPool};
use gotatun::x25519::StaticSecret;
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

/// How long a packet may go unanswered. WireGuard answers data within 10 s, and
/// after 15 s asks for a new handshake itself, which gets the rest of the time.
const SILENCE: Duration = Duration::from_secs(25);
/// After this long without a packet from the server, a router on the way or the server may have
/// forgotten the connection, so the next packet gets `WAKE` to be answered: waiting for WireGuard's
/// own 15 s left the phone without traffic each time. Keepalives would cost battery instead.
const QUIET: Duration = Duration::from_secs(30);
/// Long enough for a phone's radio to wake up and a slow server to answer.
const WAKE: Duration = Duration::from_secs(3);
/// Failed rounds of handshakes, over about 20 s, after which the app connects anew: another server
/// or protocol may work where this one does not.
pub(crate) const ROUNDS: u32 = 3;
/// The longest wait between rounds of handshakes.
const MAX_DELAY: Duration = Duration::from_secs(30);
/// A WireGuard packet without data, which nobody answers.
const KEEPALIVE: usize = 32;

/// Whether the server answers, seen from the packets on the wire.
pub(crate) struct Link {
    opened: Instant,
    /// When the oldest unanswered packet is overdue, in ms after `opened`. 0 when none waits.
    due: AtomicU64,
    /// When the server was last heard, in ms after `opened`.
    heard: AtomicU64,
    sent: Notify,
    limits: Limits,
}

/// See `SILENCE`, `QUIET` and `WAKE`.
#[derive(Clone, Copy)]
struct Limits { silence: Duration, quiet: Duration, wake: Duration }

impl Link {
    pub(crate) fn new() -> Arc<Self> { Self::with(Limits { silence: SILENCE, quiet: QUIET, wake: WAKE }) }
    fn with(limits: Limits) -> Arc<Self> {
        Arc::new(Self { opened: Instant::now(), due: AtomicU64::new(0), heard: AtomicU64::new(0), sent: Notify::new(), limits })
    }

    fn now(&self) -> u64 { self.opened.elapsed().as_millis() as u64 }

    fn sending(&self, mut sizes: impl Iterator<Item = usize>) {
        // Mostly one relaxed load: a packet is usually waiting already while data flows.
        if self.due.load(Relaxed) != 0 || !sizes.any(|size| size > KEEPALIVE) { return; }
        let now = self.now();
        let quiet = u128::from(now.saturating_sub(self.heard.load(Relaxed))) >= self.limits.quiet.as_millis();
        let limit = if quiet { self.limits.wake } else { self.limits.silence };
        self.due.store(now + limit.as_millis() as u64, Relaxed);
        self.sent.notify_one();
    }

    fn answered(&self) {
        self.heard.store(self.now(), Relaxed);
        if self.due.load(Relaxed) != 0 { self.due.store(0, Relaxed); }
    }

    /// Resolves once a packet has gone unanswered for too long. Sleeps while none waits.
    async fn silent(&self) {
        loop {
            match self.due.load(Relaxed) {
                0 => self.sent.notified().await,
                due => {
                    let due = self.opened + Duration::from_millis(due);
                    if Instant::now() >= due { return; }
                    tokio::time::sleep_until(due).await;
                }
            }
        }
    }
}

/// A UDP transport, or one end of it, that tells `Link` what it carries.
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
        self.1.sending(std::iter::once(packet.len()));
        self.0.send_to(packet, destination).await
    }
    fn max_number_of_packets_to_send(&self) -> usize { self.0.max_number_of_packets_to_send() }
    async fn send_many_to(&self, buffer: &mut Self::SendManyBuf, packets: &mut Vec<(Packet, SocketAddr)>) -> io::Result<()> {
        self.1.sending(packets.iter().map(|(packet, _)| packet.len()));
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

/// What differs between the systems.
pub(crate) trait Host: Send + Sync + 'static {
    /// Whether there is any network to reconnect over.
    fn online(&self) -> bool { true }
    /// Resolves when the device moved to another network.
    fn network_changed(&self) -> impl Future<Output = ()> + Send { std::future::pending() }
    /// The tunnel stopped carrying traffic (true), or carries it again.
    fn reconnecting(&self, _: bool) {}
    /// Every port failed `rounds` times in a row. True ends the watch, as the host connects anew.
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

    /// Reconnects whenever the server falls silent or the network changes.
    /// Returns only when the host gives up on this tunnel.
    pub(crate) async fn keep(&self, host: &impl Host) {
        loop {
            let reason = tokio::select! {
                () = self.link.silent() => "the server stopped answering",
                () = host.network_changed() => "the network changed",
            };
            crate::diagnostic("WARN", &format!("WireGuard: {reason}; reconnecting."));
            host.reconnecting(true);
            let started = Instant::now();
            let (mut rounds, mut delay) = (0, Duration::from_secs(2));
            loop {
                // Without a network an attempt only drains the battery.
                if !host.online() { host.network_changed().await; continue; }
                match self.handshake(true).await {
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
            host.reconnecting(false);
        }
    }
}

/// A tunnel with its watch running.
pub(crate) struct Kept<T: DeviceTransports> { pub(crate) tunnel: Arc<Tunnel<T>>, watch: tokio::task::JoinHandle<()> }

impl<T: DeviceTransports> Kept<T> {
    pub(crate) fn start(runtime: &tokio::runtime::Runtime, tunnel: Tunnel<T>, host: impl Host) -> Self {
        let tunnel = Arc::new(tunnel);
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
    const LIMITS: Limits = Limits { silence: PATIENCE, quiet: Duration::from_secs(60), wake: Duration::from_secs(60) };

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

    #[tokio::test]
    async fn only_unanswered_data_counts_as_silence() {
        let link = Link::with(LIMITS);
        let silent = |limit| { let link = link.clone(); async move { tokio::time::timeout(limit, link.silent()).await.is_ok() } };
        link.sending([KEEPALIVE].into_iter());
        assert!(!silent(PATIENCE * 2).await, "an idle tunnel's keepalives need no answer");
        link.sending([KEEPALIVE, 148].into_iter());
        assert!(!silent(PATIENCE / 3).await);
        link.answered();
        assert!(!silent(PATIENCE * 2).await);
        link.sending([80].into_iter());
        assert!(silent(PATIENCE * 2).await);
    }

    #[tokio::test]
    async fn the_first_packet_after_a_quiet_spell_has_less_time() {
        let link = Link::with(Limits { silence: Duration::from_secs(60), quiet: PATIENCE, wake: PATIENCE / 3 });
        let silent = || { let link = link.clone(); async move { tokio::time::timeout(PATIENCE, link.silent()).await.is_ok() } };
        link.answered();
        link.sending([80].into_iter());
        assert!(!silent().await, "a busy tunnel keeps the full time");
        link.answered();
        tokio::time::sleep(PATIENCE).await;
        link.sending([80].into_iter());
        assert!(silent().await);
    }
}
