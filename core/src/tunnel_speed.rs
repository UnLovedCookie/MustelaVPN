//! Measures a tunnel's download speed in process: a userspace TCP/IP stack
//! (smoltcp) sits where the TUN adapter would, behind a GotaTun device, and
//! downloads for a moment from Cloudflare's speed test through the tunnel.
//! Nothing touches the system's routes, so several tunnels can be tested at
//! once, on every connect, with nothing remembered.
//!
//! The service runs it (it holds the keys). `Link` is the stack's wire: packets
//! the stack sends go to the tunnel's `IpRecv`, packets the tunnel decrypts come
//! back through its `IpSend`.
use gotatun::{packet::{Ip, Packet, PacketBufPool}, tun::{IpRecv, IpSend, MtuWatcher}};
use smoltcp::{iface::{Config, Interface, SocketSet}, phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp, time::Instant as StackTime, wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address}};
use std::{collections::VecDeque, io::{Read, Write}, net::Ipv4Addr, sync::{mpsc, Arc}, time::{Duration, Instant}};
use tokio::sync::mpsc as async_mpsc;

/// The tunnel's packet size, and what the stack's segments are cut to.
const MTU: usize = 1280;
/// Cloudflare's speed test, which discards uploads and serves any size.
const CLOUDFLARE: (&str, &str) = ("speed.cloudflare.com", "/__down?bytes=50000000");
/// A second CDN to ask when Cloudflare refuses (it answers 429 to an address that asked
/// often, as Proton's shared exits do): anycast and served from a nearby edge.
const FALLBACK: (&str, &str) = ("cachefly.cachefly.net", "/50mb.test");
/// Cloudflare refuses a request for 100 MB with a 403; 50 MB is served.
/// A burst counts from this many bytes: less shows a connection, not a speed.
const MIN_BYTES: u64 = 50_000;
const BUFFER: usize = 1 << 20;

/// The stack's end of the tunnel: what arrives from it, and where its packets go.
pub(crate) struct Link {
    pub(crate) from_tunnel: mpsc::Receiver<Vec<u8>>,
    pub(crate) to_tunnel: async_mpsc::UnboundedSender<Vec<u8>>,
}

/// The tunnel's end of the same wire, for GotaTun's builder (`with_ip_pair`).
pub(crate) struct Deliver(mpsc::Sender<Vec<u8>>);
pub(crate) struct Collect { packets: async_mpsc::UnboundedReceiver<Vec<u8>> }

impl Deliver {
    /// Hands the stack a packet that came out of a tunnel; false once the stack is gone.
    pub(crate) fn push(&self, packet: Vec<u8>) -> bool { self.0.send(packet).is_ok() }
}
impl Collect {
    /// The next packet the stack sends into the tunnel.
    pub(crate) async fn next(&mut self) -> Option<Vec<u8>> { self.packets.recv().await }
}

/// One burst at a time: tunnels share the network's one line, so overlapping bursts
/// would each measure a share of it. Handshakes and setup still run in parallel.
/// How long a burst waits for the others' turns, and the least time worth a try.
const TURN_WAIT: Duration = Duration::from_millis(2500);
const MIN_ATTEMPT: Duration = Duration::from_millis(400);
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The speed test servers in the order to ask them. Every tunnel's test asks at once, so a
/// lookup is shared for a few seconds.
pub(crate) fn servers() -> Vec<Target> {
    static FOUND: std::sync::Mutex<Option<(Instant, Vec<Target>)>> = std::sync::Mutex::new(None);
    // Held through the lookup, so tests that start together wait for one answer.
    let mut found = FOUND.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, servers)) = found.as_ref().filter(|(at, servers)| at.elapsed() < Duration::from_secs(30) && !servers.is_empty()) {
        return servers.clone();
    }
    let servers = resolve(lookup);
    *found = Some((Instant::now(), servers.clone()));
    servers
}

/// The speed test servers by the system resolver alone. The desktop uses this one: `servers`' setup
/// resolver would link Tor into it, and the desktop's test never runs with a kill switch on.
#[cfg_attr(target_os = "android", allow(dead_code))]
pub(crate) fn servers_by_system() -> Vec<Target> { resolve(system_lookup) }

fn resolve(lookup: fn(&str) -> Option<Ipv4Addr>) -> Vec<Target> {
    std::thread::scope(|scope| {
        let lookups = [CLOUDFLARE, FALLBACK].map(|(host, path)| scope.spawn(move || Some(Target { host, path, ip: lookup(host)? })));
        lookups.into_iter().filter_map(|lookup| lookup.join().ok().flatten()).collect()
    })
}

/// A host's IPv4 address: by the setup resolver when a kill switch holds the system
/// resolver's traffic (a lookup would hang for seconds), else by the system resolver.
fn lookup(host: &str) -> Option<Ipv4Addr> {
    let setup = || crate::control_http::resolve_ipv4(host).ok()?.first().copied();
    if crate::kill_switch::armed() { return setup(); }
    system_lookup(host).or_else(setup)
}

fn system_lookup(host: &str) -> Option<Ipv4Addr> {
    std::net::ToSocketAddrs::to_socket_addrs(&(host, 443)).ok()?
        .find_map(|address| match address.ip() { std::net::IpAddr::V4(ip) => Some(ip), _ => None })
}

/// A speed test server: its name, the path of a big file and its address.
#[derive(Clone)]
pub(crate) struct Target { pub(crate) host: &'static str, pub(crate) path: &'static str, pub(crate) ip: Ipv4Addr }

pub(crate) fn wire() -> (Link, Deliver, Collect) {
    let (deliver, from_tunnel) = mpsc::channel();
    let (to_tunnel, packets) = async_mpsc::unbounded_channel();
    (Link { from_tunnel, to_tunnel }, Deliver(deliver), Collect { packets })
}

impl IpSend for Deliver {
    async fn send(&mut self, packet: Packet<Ip>) -> std::io::Result<()> {
        let bytes = packet.into_bytes();
        let bytes: &[u8] = bytes.as_ref();
        self.0.send(bytes.to_vec()).map_err(|_| std::io::ErrorKind::BrokenPipe.into())
    }
}

impl IpRecv for Collect {
    async fn recv<'a>(&'a mut self, pool: &mut PacketBufPool) -> std::io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        let _ = pool;
        let bytes = self.packets.recv().await.ok_or(std::io::ErrorKind::UnexpectedEof)?;
        let packet = Packet::from_bytes(bytes.as_slice().into()).try_into_ip().map_err(|_| std::io::ErrorKind::InvalidData)?;
        Ok(std::iter::once(packet))
    }
    fn mtu(&self) -> MtuWatcher { MtuWatcher::new(MTU as u16) }
}

/// The stack's network device: packets in a queue, sent straight to the wire.
struct Port { incoming: VecDeque<Vec<u8>>, out: async_mpsc::UnboundedSender<Vec<u8>> }
struct Rx(Vec<u8>);
struct Tx<'a>(&'a async_mpsc::UnboundedSender<Vec<u8>>);

impl RxToken for Rx { fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R { f(&self.0) } }
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buffer = vec![0; len];
        let result = f(&mut buffer);
        let _ = self.0.send(buffer);
        result
    }
}
impl Device for Port {
    type RxToken<'a> = Rx where Self: 'a;
    type TxToken<'a> = Tx<'a> where Self: 'a;
    fn receive(&mut self, _: StackTime) -> Option<(Rx, Tx<'_>)> { self.incoming.pop_front().map(|packet| (Rx(packet), Tx(&self.out))) }
    fn transmit(&mut self, _: StackTime) -> Option<Tx<'_>> { Some(Tx(&self.out)) }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps
    }
}

fn stack_time(start: Instant) -> StackTime { StackTime::from_micros(start.elapsed().as_micros() as i64) }

/// Mbit/s over `burst`, counting from the first body byte, downloading from
/// `server` through the tunnel: TLS to `HOST`, then a GET. None when the
/// connection or TLS fails, or the burst moved too little to show a speed.
/// `local` is the tunnel's address; `deadline` bounds setup and the burst.
pub(crate) fn download(link: Link, local: Ipv4Addr, servers: &[Target], burst: Duration, deadline: Duration) -> Option<f64> {
    // A burst that cannot take its turn soon gives up: its tunnel still counts, with no speed.
    let waiting = Instant::now();
    let _alone = loop {
        match ONE_AT_A_TIME.try_lock() {
            Ok(guard) => break guard,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) if waiting.elapsed() < TURN_WAIT => std::thread::sleep(Duration::from_millis(10)),
            Err(std::sync::TryLockError::WouldBlock) => { eprintln!("Mustela VPN speed test: no turn within {} ms", TURN_WAIT.as_millis()); return None; }
        }
    };
    // `deadline` covers every server asked, so a refusal cannot double the wait.
    let end = Instant::now() + deadline;
    for server in servers {
        let Some(left) = end.checked_duration_since(Instant::now()).filter(|left| *left > MIN_ATTEMPT) else { break };
        match run(&link, local, server, burst, left) {
            Ok(mbps) => return Some(mbps),
            Err(why) => eprintln!("Mustela VPN speed test: {} {why}", server.host),
        }
    }
    None
}

fn run(link: &Link, local: Ipv4Addr, server: &Target, burst: Duration, deadline: Duration) -> Result<f64, &'static str> {
    let start = Instant::now();
    let mut port = Port { incoming: VecDeque::new(), out: link.to_tunnel.clone() };
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut port, stack_time(start));
    let [a, b, c, d] = local.octets();
    iface.update_ip_addrs(|addrs| { let _ = addrs.push(IpCidr::new(IpAddress::v4(a, b, c, d), 32)); });
    // A gateway is not resolved on an IP medium, any address does.
    iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(a, b, c, d)).map_err(|_| "no route")?;
    let mut sockets = SocketSet::new(Vec::new());
    let handle = sockets.add(tcp::Socket::new(tcp::SocketBuffer::new(vec![0; BUFFER]), tcp::SocketBuffer::new(vec![0; BUFFER / 4])));
    let mut port_number = [0u8; 2];
    crate::sys::random(&mut port_number).map_err(|_| "no random")?;
    let local_port = 49152 + u16::from_le_bytes(port_number) % 16000;
    let [a, b, c, d] = server.ip.octets();
    sockets.get_mut::<tcp::Socket>(handle).connect(iface.context(), IpEndpoint::new(IpAddress::v4(a, b, c, d), 443), local_port).map_err(|_| "connect refused by the stack")?;

    let mut tls = rustls::ClientConnection::new(tls_config(), rustls::pki_types::ServerName::try_from(server.host).map_err(|_| "bad host")?).map_err(|_| "TLS setup")?;
    let mut sent_request = false;
    let mut body = Body::default();
    let mut buffer = vec![0u8; 16 * 1024];
    let mut plain = vec![0u8; 16 * 1024];
    while start.elapsed() < deadline {
        while let Ok(packet) = link.from_tunnel.try_recv() { port.incoming.push_back(packet); }
        iface.poll(stack_time(start), &mut port, &mut sockets);
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        if !socket.is_active() && start.elapsed() > Duration::from_millis(50) { return Err("TCP connection failed"); }
        if socket.may_recv() && socket.can_recv() {
            // Ciphertext from the socket into rustls, plaintext out of it. rustls holds only
            // so much unprocessed, so each piece is processed and drained before the next.
            let Ok(read) = socket.recv_slice(&mut buffer) else { return Err("TCP read failed") };
            let mut cursor = &buffer[..read];
            while !cursor.is_empty() {
                tls.read_tls(&mut cursor).map_err(|_| "TLS read")?;
                tls.process_new_packets().map_err(|_| "TLS handshake failed")?;
                if body.drain(&mut tls, &mut plain)? { return finish(body.began, body.bytes, "the download ended early"); }
            }
        }
        if !tls.is_handshaking() && !sent_request {
            let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", server.path, server.host);
            tls.writer().write_all(request.as_bytes()).map_err(|_| "request")?;
            sent_request = true;
        }
        while tls.wants_write() && socket.can_send() {
            let mut out = Vec::new();
            tls.write_tls(&mut out).map_err(|_| "TLS write")?;
            if socket.send_slice(&out).map_err(|_| "TCP write")? < out.len() { return Err("TCP write was short"); }
        }
        if body.began.is_some_and(|began| began.elapsed() >= burst) { return finish(body.began, body.bytes, "too little arrived"); }
        // Sleep until the stack wants to run or a packet arrives.
        let wait = iface.poll_delay(stack_time(start), &sockets).map_or(Duration::from_millis(5), |delay| Duration::from_micros(delay.total_micros()));
        match link.from_tunnel.recv_timeout(wait.min(Duration::from_millis(5))) {
            Ok(packet) => port.incoming.push_back(packet),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            // The tunnel was dropped: stop, do not spin until the deadline.
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err("the tunnel closed"),
        }
    }
    finish(body.began, body.bytes, "timed out before the download began")
}

/// The response so far: the body's first byte time and size, after the header.
#[derive(Default)]
struct Body { began: Option<Instant>, bytes: u64, header: Vec<u8> }

impl Body {
    /// Reads what rustls has decrypted. Ok(true) when the server ended the response.
    fn drain(&mut self, tls: &mut rustls::ClientConnection, plain: &mut [u8]) -> Result<bool, &'static str> {
        loop {
            match tls.reader().read(plain) {
                Ok(0) => return Ok(true),
                Ok(got) if self.began.is_some() => self.bytes += got as u64,
                Ok(got) => {
                    // Skip the response header, counting from the body.
                    self.header.extend_from_slice(&plain[..got]);
                    if let Some(end) = self.header.windows(4).position(|w| w == b"\r\n\r\n") {
                        if !self.header.starts_with(b"HTTP/1.1 200") && !self.header.starts_with(b"HTTP/2 200") {
                            let line = self.header.split(|byte| *byte == b'\r').next().unwrap_or_default();
                            eprintln!("Mustela VPN speed test: the server answered {:?}", String::from_utf8_lossy(&line[..line.len().min(40)]));
                            return Err("the speed test server refused");
                        }
                        self.began = Some(Instant::now());
                        self.bytes = (self.header.len() - end - 4) as u64;
                    }
                }
                Err(_) => return Ok(false),
            }
        }
    }
}

fn finish(began: Option<Instant>, bytes: u64, why: &'static str) -> Result<f64, &'static str> {
    let seconds = began.ok_or(why)?.elapsed().as_secs_f64();
    if bytes >= MIN_BYTES && seconds > 0.05 { Ok(bytes as f64 * 8.0 / seconds / 1_000_000.0) } else { Err(why) }
}

fn tls_config() -> Arc<rustls::ClientConfig> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions().expect("TLS versions").with_root_certificates(roots).with_no_client_auth())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tunnel_that_never_answers_gives_no_speed_and_returns_at_the_deadline() {
        let (link, _deliver, mut collect) = wire();
        let started = Instant::now();
        let target = Target { host: "speed.cloudflare.com", path: "/x", ip: Ipv4Addr::new(104, 18, 0, 1) };
        assert!(download(link, Ipv4Addr::new(10, 2, 0, 2), &[target], Duration::from_millis(100), Duration::from_millis(600)).is_none());
        assert!(started.elapsed() < Duration::from_secs(2));
        // The stack did send its SYN into the tunnel.
        let syn = collect.packets.try_recv().unwrap();
        assert_eq!(syn[0] >> 4, 4);
        assert_eq!(syn[9], 6);
    }

    #[test]
    fn speed_needs_enough_bytes_and_time() {
        assert!(finish(None, 1_000_000, "x").is_err());
        let began = Instant::now() - Duration::from_secs(1);
        assert!(finish(Some(began), 10_000, "x").is_err());
        let mbps = finish(Some(began), 12_500_000, "x").unwrap();
        assert!((mbps - 100.0).abs() < 5.0);
    }
}
