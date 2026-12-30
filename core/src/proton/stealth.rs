//! Proton Stealth: WireGuard carried over TLS on TCP, the way Proton's own
//! apps do it (ProtonVPN/wireguard-go, `conn/bind_std_tcp.go` and
//! `conn/tcp_tls_utils.go`).
//!
//! The WireGuard packets themselves are unchanged. They travel inside one TLS
//! connection to the server's "WireGuardTLS" entry (TCP 443 by default),
//! framed the way TunSafe frames WireGuard over TCP: a 2-byte header carrying
//! a type and a length, where a data packet that continues the previous one
//! drops its 16-byte WireGuard header and the receiver rebuilds it. To a
//! network filter the connection looks like Chrome opening HTTPS to a
//! well-known site: the SNI is a decoy name, the handshake is Chrome's (see
//! `chrome_tls`), and the certificate is not checked because WireGuard
//! authenticates the server and encrypts the traffic on its own.
//!
//! Here it is a transport for GotaTun, the WireGuard engine, chosen in place
//! of the UDP socket. A broken TLS connection is reopened in the background,
//! and WireGuard's own handshake retries carry the tunnel across.
use super::paced::Gate;
use gotatun::packet::{Packet, PacketBufPool};
use gotatun::udp::socket::UdpSocket;
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use std::{io, net::SocketAddr, sync::{atomic::Ordering, Arc}, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// The TunSafe frame header: 2 bits of type, 14 bits of length.
const HEADER: usize = 2;
/// A WireGuard data packet's header: type and receiver index (the prefix), then a counter.
const WG_HEADER: usize = 16;
const WG_PREFIX: usize = 8;
/// A WireGuard transport-data packet starts with type 4 and three reserved zero bytes.
const WG_DATA: [u8; 4] = [4, 0, 0, 0];
const NORMAL: u8 = 0b00;
const DATA: u8 = 0b10;
const MAX_PAYLOAD: usize = 0x3fff;
/// Packets waiting for the TLS connection, each way.
const QUEUE: usize = 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the connection may go without a byte from the server while
/// packets wait for an answer. A TCP connection whose path died (a sleep, a
/// network change, a NAT that forgot it) does not fail on its own until the
/// kernel gives up retransmitting, 15 minutes or more, and the tunnel stays
/// silent all that time. WireGuard answers within about 10 s of any packet
/// (a reply, a keepalive, or a handshake response), and resends its handshake
/// every 5 s while it waits, so 20 s with no answer means the path is gone.
const SILENCE: Duration = Duration::from_secs(20);

/// Stealth's default port when the server list names none.
pub(crate) const DEFAULT_PORT: u16 = 443;
/// Whether this platform can connect over Stealth (the Android app cannot yet).
pub(crate) const AVAILABLE: bool = true;

/// Encodes outgoing WireGuard packets as TunSafe frames.
#[derive(Default)]
pub(crate) struct Encoder { prefix: [u8; WG_PREFIX], count: u64 }

impl Encoder {
    /// Append the frame for `packet` to `out`.
    pub(crate) fn encode(&mut self, packet: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        if packet.len() >= WG_HEADER {
            let prefix: [u8; WG_PREFIX] = packet[..WG_PREFIX].try_into().expect("8-byte prefix");
            let count = u64::from_le_bytes(packet[WG_PREFIX..WG_HEADER].try_into().expect("8-byte counter"));
            if prefix == self.prefix && count == self.count.wrapping_add(1) {
                // The next packet of the same session: send it without its header.
                self.count = count;
                return frame(DATA, &packet[WG_HEADER..], out);
            }
            if packet.starts_with(&WG_DATA) {
                self.prefix = prefix;
                self.count = count;
            }
        }
        frame(NORMAL, packet, out)
    }
}

fn frame(kind: u8, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    if payload.len() > MAX_PAYLOAD {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "WireGuard packet too large for Stealth"));
    }
    out.push(kind << 6 | (payload.len() >> 8) as u8);
    out.push(payload.len() as u8);
    out.extend_from_slice(payload);
    Ok(())
}

/// The type and payload length in a TunSafe frame header.
pub(crate) fn header(bytes: [u8; HEADER]) -> (u8, usize) {
    (bytes[0] >> 6, usize::from(bytes[0] & 0x3f) << 8 | usize::from(bytes[1]))
}

/// Rebuilds incoming WireGuard packets from TunSafe frames.
#[derive(Default)]
pub(crate) struct Decoder { prefix: [u8; WG_PREFIX], count: u64 }

impl Decoder {
    pub(crate) fn decode(&mut self, kind: u8, payload: &[u8]) -> io::Result<Vec<u8>> {
        let packet = match kind {
            NORMAL => payload.to_vec(),
            DATA => {
                let mut packet = Vec::with_capacity(WG_HEADER + payload.len());
                packet.extend_from_slice(&self.prefix);
                packet.extend_from_slice(&self.count.to_le_bytes());
                packet.extend_from_slice(payload);
                packet
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "Unknown Stealth frame type")),
        };
        // As Proton's client does: a full data packet sets the session, and
        // every packet advances the counter.
        if kind == NORMAL && packet.len() >= WG_HEADER && packet.starts_with(&WG_DATA) {
            self.prefix.copy_from_slice(&packet[..WG_PREFIX]);
            self.count = u64::from_le_bytes(packet[WG_PREFIX..WG_HEADER].try_into().expect("8-byte counter"));
        }
        self.count = self.count.wrapping_add(1);
        Ok(packet)
    }
}

/// Names Proton's apps send as the TLS server name, a few of the common ones.
const DECOYS: [&str; 24] = [
    "accounts.google.com", "android.googleapis.com", "api.accuweather.com", "api.amazon.com",
    "api.onedrive.com", "api.weather.com", "assets.msn.com", "cdn.cookielaw.org",
    "client.wns.windows.com", "connectivitycheck.gstatic.com", "dl.google.com", "edge.microsoft.com",
    "fonts.googleapis.com", "fonts.gstatic.com", "github.com", "go.microsoft.com",
    "graph.microsoft.com", "login.live.com", "login.microsoftonline.com", "outlook.office365.com",
    "play.googleapis.com", "update.googleapis.com", "www.googleapis.com", "www.gstatic.com",
];

fn decoy() -> &'static str {
    let mut noise = [0u8; 4];
    let index = if crate::sys::random(&mut noise).is_ok() { u32::from_be_bytes(noise) as usize % DECOYS.len() } else { 0 };
    DECOYS[index]
}

/// The TLS connection, with Chrome's handshake (see `chrome_tls`).
type Stream = crate::control_http::chrome_tls::ChromeTls;

/// Open the TCP connection, outside the tunnel, and the TLS session on it.
async fn connect(server: SocketAddr, fwmark: Option<u32>) -> io::Result<Stream> {
    let socket = if server.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
    // The mark keeps the connection off the tunnel's routes, as for WireGuard's UDP.
    if let Some(mark) = fwmark { crate::sys::mark_socket(socket2::SockRef::from(&socket), mark)?; }
    // BBR keeps the tunnel's rate on lossy links, where CUBIC backs off.
    crate::sys::use_bbr(socket2::SockRef::from(&socket));
    // As an entry layer, the exit VPN (OpenVPN) then adds 0.0.0.0/1 and
    // 128.0.0.0/1 routes to the main table, which the mark still follows, so
    // the TLS connection would loop into the exit tunnel and the layer stalls.
    // Bind it to the physical uplink, as the MASQUE layer does.
    #[cfg(target_os = "linux")]
    if fwmark.is_some() {
        if let Some(device) = tokio::task::spawn_blocking(move || uplink(server.is_ipv6())).await.ok().flatten() {
            crate::sys::bind_device(socket2::SockRef::from(&socket), &device, server.is_ipv6())?;
        }
    }
    let start = std::time::Instant::now();
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(server)).await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Stealth TCP connect timed out"))??;
    tcp.set_nodelay(true)?;
    crate::sys::limit_unsent(socket2::SockRef::from(&tcp), crate::fair_queue::UNSENT);
    crate::timing("Stealth TCP connect", start);
    let step = std::time::Instant::now();
    let tls = tokio::time::timeout(CONNECT_TIMEOUT, crate::control_http::chrome_tls::connect(tcp, decoy())).await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Stealth TLS handshake timed out"))??;
    crate::timing("Stealth TLS handshake", step);
    // Proton's apps wait briefly before the first WireGuard handshake; the
    // server can drop one that arrives right after the TLS handshake.
    tokio::time::sleep(Duration::from_millis(100)).await;
    Ok(tls)
}

/// The physical interface of the main table's default route. VPN tunnels
/// here never replace the default route (OpenVPN adds two /1 routes, and
/// WireGuard uses its own table), so this stays the uplink while they run.
#[cfg(target_os = "linux")]
fn uplink(ipv6: bool) -> Option<String> {
    let output = std::process::Command::new("ip").args([if ipv6 { "-6" } else { "-4" }, "route", "show", "default"])
        .stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
    uplink_from(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(target_os = "linux")]
fn uplink_from(routes: &str) -> Option<String> {
    routes.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        words.by_ref().find(|word| *word == "dev").and_then(|_| words.next())
    }).find(|device| !device.starts_with("mustela")).map(str::to_owned)
}

/// Why one TLS connection ended.
enum Ended { Closed, Failed(io::Error) }

/// Packets from the WireGuard engine, which `gate` counts until they are taken.
struct Outgoing { packets: mpsc::Receiver<Vec<u8>>, gate: Arc<Gate> }

impl Outgoing {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        let packet = self.packets.recv().await?;
        self.gate.taken(packet.len());
        Some(packet)
    }
}

/// Keeps one TLS connection to the server open while the transport is in use,
/// moving packets between it and the WireGuard engine.
async fn pump(server: SocketAddr, fwmark: Option<u32>, mut outgoing: Outgoing, incoming: mpsc::Sender<Vec<u8>>) {
    let mut delay = Duration::from_millis(500);
    loop {
        if incoming.is_closed() { return; }
        let stream = match connect(server, fwmark).await {
            Ok(stream) => { delay = Duration::from_millis(500); stream }
            Err(error) => {
                eprintln!("Mustela VPN Stealth: could not connect to {server}: {error}");
                // Drop what queued while there was no connection, then wait.
                let pause = tokio::time::sleep(delay);
                tokio::pin!(pause);
                loop {
                    tokio::select! {
                        () = &mut pause => break,
                        packet = outgoing.recv() => if packet.is_none() { return; },
                    }
                }
                delay = (delay * 2).min(Duration::from_secs(10));
                continue;
            }
        };
        eprintln!("Mustela VPN Stealth: connected to {server}");
        let (mut reader, mut writer) = tokio::io::split(stream);
        // When the oldest packet still waiting for an answer was sent, in ms
        // after `opened` plus one, or 0 when nothing waits.
        let opened = tokio::time::Instant::now();
        let waiting = std::sync::atomic::AtomicU64::new(0);
        let sent = tokio::sync::Notify::new();
        let now = || opened.elapsed().as_millis() as u64 + 1;
        let receive = async {
            let mut decoder = Decoder::default();
            let mut payload = vec![0u8; MAX_PAYLOAD];
            loop {
                let mut head = [0u8; HEADER];
                if let Err(error) = reader.read_exact(&mut head).await { return Ended::Failed(error); }
                waiting.store(0, Ordering::Relaxed);
                let (kind, size) = header(head);
                if let Err(error) = reader.read_exact(&mut payload[..size]).await { return Ended::Failed(error); }
                let packet = match decoder.decode(kind, &payload[..size]) { Ok(packet) => packet, Err(error) => return Ended::Failed(error) };
                if incoming.send(packet).await.is_err() { return Ended::Closed; }
            }
        };
        let send = async {
            let mut encoder = Encoder::default();
            let mut buffer = Vec::with_capacity(2048);
            while let Some(packet) = outgoing.recv().await {
                buffer.clear();
                if let Err(error) = encoder.encode(&packet, &mut buffer) { eprintln!("Mustela VPN Stealth: {error}"); continue; }
                if let Err(error) = writer.write_all(&buffer).await { return Ended::Failed(error); }
                if waiting.compare_exchange(0, now(), Ordering::Relaxed, Ordering::Relaxed).is_ok() { sent.notify_one(); }
            }
            Ended::Closed
        };
        // Sleeps while nothing waits for an answer, then until the oldest packet's time is up.
        let watchdog = async {
            loop {
                let since = waiting.load(Ordering::Relaxed);
                if since == 0 { sent.notified().await; continue; }
                let left = SILENCE.saturating_sub(Duration::from_millis(now().saturating_sub(since)));
                if !left.is_zero() { tokio::time::sleep(left).await; continue; }
                return Ended::Failed(io::Error::new(io::ErrorKind::TimedOut, format!("no answer for {} s", SILENCE.as_secs())));
            }
        };
        // On another network (other Wi-Fi, Ethernet plugged in) the TCP
        // connection's path is gone, so reconnect at once rather than after
        // the watchdog's silence. WireGuard inside keeps its session.
        let moved = async {
            #[cfg(not(target_os = "linux"))]
            return std::future::pending().await;
            #[cfg(target_os = "linux")]
            let SocketAddr::V4(v4) = server else { return std::future::pending().await };
            #[cfg(target_os = "linux")]
            {
            let peer = *v4.ip();
            let path = || async move { tokio::task::spawn_blocking(move || crate::sys::transport::path(peer)).await.ok().flatten() };
            let changes = crate::sys::transport::Changes::watch();
            let mut first = path().await;
            loop {
                changes.next().await;
                let Some(next) = path().await else { continue };
                match &first {
                    Some(old) if *old != next =>
                        return Ended::Failed(io::Error::other(format!("the network changed to {} ({})", next.0, next.1))),
                    Some(_) => {}
                    None => first = Some(next),
                }
            }
            }
        };
        let ended = tokio::select! { ended = receive => ended, ended = send => ended, ended = watchdog => ended, ended = moved => ended };
        match ended {
            Ended::Closed => return,
            Ended::Failed(error) => eprintln!("Mustela VPN Stealth: connection to {server} lost: {error}; reconnecting"),
        }
    }
}

/// Sends WireGuard packets into the Stealth connection.
#[derive(Clone)]
pub(crate) struct Sender { packets: mpsc::Sender<Vec<u8>>, gate: Arc<Gate> }

/// Receives WireGuard packets from the Stealth connection.
pub(crate) struct Receiver { packets: mpsc::Receiver<Vec<u8>>, server: SocketAddr }

/// How the WireGuard engine reaches the server: plain UDP, or Stealth.
pub(crate) enum Factory {
    Udp(Udp),
    Stealth(SocketAddr, Arc<Gate>),
}

impl Factory {
    /// What holds the device's packets back (see `paced`): Stealth has it, UDP needs none.
    pub(crate) fn gate(&self) -> Option<Arc<Gate>> {
        match self { Self::Udp(_) => None, Self::Stealth(_, gate) => Some(gate.clone()) }
    }
}

/// The platform's plain UDP transport (`sys::udp::Factory`).
pub(crate) type Udp = crate::sys::udp::Factory;

#[derive(Clone)]
pub(crate) enum Send { Udp(UdpSocket), Stealth(Sender) }
pub(crate) enum Recv { Udp(UdpSocket), Stealth(Receiver) }

impl UdpTransportFactory for Factory {
    type Send = Send;
    type Recv = Recv;

    async fn bind(&mut self, params: &UdpTransportFactoryParams) -> io::Result<(Send, Recv)> {
        match self {
            Self::Udp(udp) => {
                let (send, receive) = udp.bind(params).await?;
                // Both halves are the same socket.
                crate::sys::grow_udp_buffers(socket2::SockRef::from(&send));
                Ok((Send::Udp(send), Recv::Udp(receive)))
            }
            Self::Stealth(server, gate) => {
                #[cfg(target_os = "linux")]
                let fwmark = params.fwmark;
                // Android has no marks, but `mark_socket` keeps a socket out of the VPN there.
                #[cfg(target_os = "android")]
                let fwmark = Some(0);
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                let fwmark = None;
                let (outgoing_tx, outgoing_rx) = mpsc::channel(QUEUE);
                let (incoming_tx, incoming_rx) = mpsc::channel(QUEUE);
                gate.reset();
                let outgoing = Outgoing { packets: outgoing_rx, gate: gate.clone() };
                tokio::spawn(pump(*server, fwmark, outgoing, incoming_tx));
                Ok((Send::Stealth(Sender { packets: outgoing_tx, gate: gate.clone() }), Recv::Stealth(Receiver { packets: incoming_rx, server: *server })))
            }
        }
    }
}

/// The local port GotaTun is told. It opens a new socket only when its port
/// changes, and a reconnect asks for port 0, so this is any other one.
const PORT: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 1);

impl UdpSend for Send {
    type SendManyBuf = <UdpSocket as UdpSend>::SendManyBuf;

    async fn send_to(&self, packet: Packet, destination: SocketAddr) -> io::Result<()> {
        match self {
            Self::Udp(udp) => UdpSend::send_to(udp, packet, destination).await,
            // Like UDP, a packet that finds the queue full is lost; WireGuard retries.
            Self::Stealth(Sender { packets, gate }) => match packets.try_reserve() {
                Ok(slot) => { gate.queued(packet.len()); slot.send(packet.to_vec()); Ok(()) }
                Err(mpsc::error::TrySendError::Closed(())) =>
                    Err(io::Error::new(io::ErrorKind::BrokenPipe, "Stealth connection closed")),
                Err(mpsc::error::TrySendError::Full(())) => Ok(()),
            },
        }
    }

    fn max_number_of_packets_to_send(&self) -> usize {
        match self { Self::Udp(udp) => UdpSend::max_number_of_packets_to_send(udp), Self::Stealth(_) => 1 }
    }

    async fn send_many_to(&self, buffer: &mut Self::SendManyBuf, packets: &mut Vec<(Packet, SocketAddr)>) -> io::Result<()> {
        match self {
            Self::Udp(udp) => UdpSend::send_many_to(udp, buffer, packets).await,
            Self::Stealth(_) => {
                for (packet, destination) in packets.drain(..) { self.send_to(packet, destination).await?; }
                Ok(())
            }
        }
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        match self { Self::Udp(udp) => UdpSend::local_addr(udp), Self::Stealth(_) => Ok(Some(PORT)) }
    }

    #[cfg(target_os = "linux")]
    fn set_fwmark(&self, mark: u32) -> io::Result<()> {
        // A Stealth connection is marked when it opens.
        match self { Self::Udp(udp) => UdpSend::set_fwmark(udp, mark), Self::Stealth(_) => Ok(()) }
    }
}

impl UdpRecv for Recv {
    type RecvManyBuf = <UdpSocket as UdpRecv>::RecvManyBuf;

    async fn recv_from(&mut self, pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        match self {
            Self::Udp(udp) => UdpRecv::recv_from(udp, pool).await,
            Self::Stealth(receiver) => {
                let data = receiver.packets.recv().await
                    .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "Stealth connection closed"))?;
                let mut packet = pool.get();
                if data.len() > packet.len() {
                    return Ok((Packet::from_bytes(bytes::BytesMut::from(&data[..])), receiver.server));
                }
                packet[..data.len()].copy_from_slice(&data);
                packet.truncate(data.len());
                Ok((packet, receiver.server))
            }
        }
    }

    async fn recv_many_from(
        &mut self, buffer: &mut Self::RecvManyBuf, pool: &mut PacketBufPool, packets: &mut Vec<(Packet, SocketAddr)>,
    ) -> io::Result<()> {
        match self {
            Self::Udp(udp) => UdpRecv::recv_many_from(udp, buffer, pool, packets).await,
            Self::Stealth(_) => {
                let received = self.recv_from(pool).await?;
                packets.push(received);
                Ok(())
            }
        }
    }

    fn enable_udp_gro(&self) -> io::Result<()> {
        match self { Self::Udp(udp) => UdpRecv::enable_udp_gro(udp), Self::Stealth(_) => Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn the_uplink_is_the_physical_default_route() {
        assert_eq!(super::uplink_from("default via 192.168.1.1 dev wlan0 proto dhcp metric 600\n").as_deref(), Some("wlan0"));
        assert_eq!(super::uplink_from("default dev mustela0 scope link\ndefault via 10.0.0.1 dev eth0\n").as_deref(), Some("eth0"));
        assert_eq!(super::uplink_from(""), None);
    }
    use super::*;

    /// `wireguard_watch` asks for port 0 to reconnect on a new socket.
    #[tokio::test]
    async fn asking_for_a_new_socket_opens_a_new_connection() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (_wire, deliver, collect) = crate::auto::tunnel_speed::wire();
        let device = gotatun::device::build().with_udp(Factory::Stealth(server.local_addr().unwrap(), Arc::default()))
            .with_ip_pair(deliver, collect).with_private_key(gotatun::x25519::StaticSecret::from([1; 32]))
            .with_peer(gotatun::device::Peer::new([2; 32].into())).build().await.unwrap();
        let mut connections = Vec::new();
        for _ in 0..3 {
            let accepted = tokio::time::timeout(Duration::from_secs(2), server.accept()).await;
            connections.push(accepted.expect("a new connection").unwrap());
            device.set_listen_port(0).await.unwrap();
        }
        device.stop().await;
    }

    /// WireGuard binds again when its server goes silent or the network changes.
    #[tokio::test]
    async fn packets_a_replaced_connection_never_sent_do_not_hold_back_the_next() {
        // A server that accepts but never answers, so the packets stay queued.
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let mut factory = Factory::Stealth(address, Arc::default());
        let gate = factory.gate().unwrap();
        let params = UdpTransportFactoryParams { addr: None, port: 0,
            #[cfg(target_os = "linux")] fwmark: None };
        let (send, receive) = factory.bind(&params).await.unwrap();
        for _ in 0..20 { send.send_to(Packet::from_bytes(data(7, 1, &[0; 1200])[..].into()), address).await.unwrap(); }
        let open = || tokio::time::timeout(Duration::from_millis(200), gate.open());
        assert!(open().await.is_err());
        drop((send, receive));
        let _next = factory.bind(&params).await.unwrap();
        assert!(open().await.is_ok());
    }

    /// A WireGuard transport-data packet: type 4, receiver index, counter, payload.
    fn data(index: u32, counter: u64, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![4, 0, 0, 0];
        packet.extend_from_slice(&index.to_le_bytes());
        packet.extend_from_slice(&counter.to_le_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    fn frames(bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut result = Vec::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            let (kind, size) = header([rest[0], rest[1]]);
            result.push((kind, rest[HEADER..HEADER + size].to_vec()));
            rest = &rest[HEADER + size..];
        }
        result
    }

    #[test]
    fn consecutive_data_packets_drop_their_header_and_come_back_whole() {
        let packets = [data(7, 1, b"first"), data(7, 2, b"second"), data(7, 3, b"third"), data(9, 1, b"new session")];
        let mut encoder = Encoder::default();
        let mut wire = Vec::new();
        for packet in &packets { encoder.encode(packet, &mut wire).unwrap(); }
        let framed = frames(&wire);
        // The first packet of a session goes whole; the next ones go header-less.
        assert_eq!(framed.iter().map(|(kind, _)| *kind).collect::<Vec<_>>(), [NORMAL, DATA, DATA, NORMAL]);
        assert_eq!(framed[1].1, b"second");
        let mut decoder = Decoder::default();
        let decoded: Vec<_> = framed.iter().map(|(kind, payload)| decoder.decode(*kind, payload).unwrap()).collect();
        assert_eq!(decoded, packets);
    }

    #[test]
    fn handshakes_and_short_packets_go_whole() {
        let mut handshake = vec![1, 0, 0, 0];
        handshake.extend_from_slice(&[0xaa; 144]);
        let mut encoder = Encoder::default();
        let mut wire = Vec::new();
        encoder.encode(&handshake, &mut wire).unwrap();
        encoder.encode(&[4, 0, 0], &mut wire).unwrap();
        assert_eq!(frames(&wire), [(NORMAL, handshake), (NORMAL, vec![4, 0, 0])]);
    }

    #[test]
    fn frame_header_matches_tunsafe() {
        let mut out = Vec::new();
        frame(DATA, &[0u8; 0x123], &mut out).unwrap();
        assert_eq!(&out[..2], &[0b1000_0001, 0x23]);
        assert_eq!(header([0b1000_0001, 0x23]), (DATA, 0x123));
        assert!(frame(NORMAL, &[0u8; MAX_PAYLOAD + 1], &mut Vec::new()).is_err());
        assert!(Decoder::default().decode(0b01, b"x").is_err());
    }

    #[test]
    fn decoy_names_are_valid_server_names() {
        for name in DECOYS { assert!(rustls::pki_types::ServerName::try_from(name).is_ok()); }
    }
}
