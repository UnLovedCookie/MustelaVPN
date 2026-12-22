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
use std::{collections::VecDeque, io::{Read, Write}, net::{Ipv4Addr, SocketAddr, TcpStream}, sync::{mpsc, Arc, Mutex, MutexGuard, TryLockError}, time::{Duration, Instant}};
use tokio::sync::mpsc as async_mpsc;

/// The tunnel's packet size, and what the stack's segments are cut to.
pub(crate) const MTU: usize = 1280;
/// Cloudflare's speed test. Data center addresses, such as Proton's shared exits, are refused
/// for asking much at once (403 from about 11 MB, 429 for asking often), so a download is several
/// files of 8 MB in a row and stops asking once the speed is known.
const CLOUDFLARE: Known = ("speed.cloudflare.com", "/__down?bytes=8000000", Ipv4Addr::new(162, 159, 140, 220));
/// A second CDN to ask when Cloudflare refuses (it answers 429 to an address that asked
/// often, as Proton's shared exits do): anycast and served from a nearby edge.
const FALLBACK: Known = ("cachefly.cachefly.net", "/10mb.test", Ipv4Addr::new(205, 234, 175, 175));
/// A server's name, its big file, and its long-standing anycast address for when a kill switch
/// holds the system resolver. TLS checks the name either way.
type Known = (&'static str, &'static str, Ipv4Addr);
/// The next file is asked for when this much of the current one is left, so the line stays busy.
const ASK_AHEAD: usize = 4_000_000;
/// A download counts from this many bytes: less shows a connection, not a speed.
const MIN_BYTES: u64 = 50_000;
/// The receive window: 4 MB carries 320 Mbit/s over a 100 ms round trip. Untouched pages take no memory.
const RECEIVE_BUFFER: usize = 4 << 20;
const SEND_BUFFER: usize = 16 << 10;
/// How long one server gets for TCP and TLS, and for its answer and the download once it has its turn.
const SETUP: Duration = Duration::from_millis(2500);
const TRANSFER: Duration = Duration::from_millis(2000);
/// Each direction's buffer for one of `tunnel_stream`'s account calls.
pub(crate) const BUFFER: usize = 1 << 20;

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

/// One download at a time: tunnels share the network's one line, so overlapping downloads
/// would each measure a share of it. Everything before the download runs in parallel.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
/// How long a tunnel that is ready waits for its turn: longer than every other tunnel's download together.
const TURN_WAIT: Duration = Duration::from_secs(5);

/// The speed test servers in the order to ask them. Every tunnel's test asks at once, so a
/// lookup is shared for a few seconds.
pub(crate) fn servers() -> Vec<Target> {
    static FOUND: Mutex<Option<(Instant, Vec<Target>)>> = Mutex::new(None);
    // Held through the lookup, so tests that start together wait for one answer.
    let mut found = FOUND.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, servers)) = found.as_ref().filter(|(at, servers)| at.elapsed() < Duration::from_secs(30) && !servers.is_empty()) {
        return servers.clone();
    }
    let servers: Vec<Target> = std::thread::scope(|scope| {
        let lookups: Vec<_> = [CLOUDFLARE, FALLBACK].map(|(host, path, known)| scope.spawn(move || Target { host, path, ip: lookup(host).unwrap_or(known) })).into();
        lookups.into_iter().filter_map(|lookup| lookup.join().ok()).collect()
    });
    *found = Some((Instant::now(), servers.clone()));
    servers
}

/// A host's IPv4 address from the system resolver, or None when it has none or a kill switch
/// holds it. The setup resolver is no substitute: over Tor it can outlast the whole comparison.
fn lookup(host: &str) -> Option<Ipv4Addr> {
    if crate::kill_switch::armed() { return None; }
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
pub(crate) struct Port { pub(crate) incoming: VecDeque<Vec<u8>>, pub(crate) out: async_mpsc::UnboundedSender<Vec<u8>> }
pub(crate) struct Rx(Vec<u8>);
pub(crate) struct Tx<'a>(&'a async_mpsc::UnboundedSender<Vec<u8>>);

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

pub(crate) fn stack_time(start: Instant) -> StackTime { StackTime::from_micros(start.elapsed().as_micros() as i64) }

/// Mbit/s through the tunnel behind `link`, whose address is `local`, or None when no server
/// answered or too little arrived to show a speed.
/// `tunnel` names it in the log.
pub(crate) fn download(tunnel: &str, link: Link, local: Ipv4Addr, servers: &[Target]) -> Option<f64> {
    first_speed(tunnel, servers, |server| run(&link, local, server))
}

/// The service request for the speed of the system's own route, for a tunnel that needs an
/// adapter (Riseup): `{"mbps":..}` or `{"none":true}`.
pub(crate) const SYSTEM_REQUEST: &str = "system-speed";
pub(crate) fn service_system() -> Result<String, String> {
    Ok(crate::object(&[match first_speed("the system's route", &servers(), run_system) {
        Some(mbps) => ("mbps", format!("{mbps:.1}")),
        None => ("none", "true".into()),
    }]))
}

fn first_speed(tunnel: &str, servers: &[Target], run: impl Fn(&Target) -> Result<f64, &'static str>) -> Option<f64> {
    servers.iter().find_map(|server| run(server)
        .inspect_err(|why| eprintln!("Mustela VPN speed test over {tunnel}: {} {why}", server.host)).ok())
}

fn run(link: &Link, local: Ipv4Addr, server: &Target) -> Result<f64, &'static str> {
    let start = Instant::now();
    let mut port = Port { incoming: VecDeque::new(), out: link.to_tunnel.clone() };
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut port, stack_time(start));
    let [a, b, c, d] = local.octets();
    iface.update_ip_addrs(|addrs| { let _ = addrs.push(IpCidr::new(IpAddress::v4(a, b, c, d), 32)); });
    // A gateway is not resolved on an IP medium, any address does.
    iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(a, b, c, d)).map_err(|_| "no route")?;
    let mut sockets = SocketSet::new(Vec::new());
    let handle = sockets.add(tcp::Socket::new(tcp::SocketBuffer::new(vec![0; RECEIVE_BUFFER]), tcp::SocketBuffer::new(vec![0; SEND_BUFFER])));
    let mut port_number = [0u8; 2];
    crate::sys::random(&mut port_number).map_err(|_| "no random")?;
    let local_port = 49152 + u16::from_le_bytes(port_number) % 16000;
    let [a, b, c, d] = server.ip.octets();
    sockets.get_mut::<tcp::Socket>(handle).connect(iface.context(), IpEndpoint::new(IpAddress::v4(a, b, c, d), 443), local_port).map_err(|_| "connect refused by the stack")?;

    let mut fetch = Fetch::new(server)?;
    let mut turn: Option<MutexGuard<'static, ()>> = None;
    let mut limit = start + SETUP;
    let mut buffer = vec![0u8; 16 * 1024];
    while Instant::now() < limit {
        while let Ok(packet) = link.from_tunnel.try_recv() { port.incoming.push_back(packet); }
        iface.poll(stack_time(start), &mut port, &mut sockets);
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        if !socket.is_active() && start.elapsed() > Duration::from_millis(50) { return Err("TCP connection failed"); }
        while socket.can_recv() {
            let read = socket.recv_slice(&mut buffer).map_err(|_| "TCP read failed")?;
            if fetch.feed(&buffer[..read])? { return fetch.speed(); }
        }
        // Ready to download: keep the connection open until the line is free.
        if turn.is_none() && fetch.ready() {
            if limit < start + SETUP + TURN_WAIT { limit = start + SETUP + TURN_WAIT; }
            turn = match ONE_AT_A_TIME.try_lock() {
                Ok(guard) => Some(guard),
                Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
                Err(TryLockError::WouldBlock) => None,
            };
            if turn.is_some() {
                fetch.request()?;
                limit = Instant::now() + TRANSFER;
            }
        }
        // The stack refuses data until TCP is up, so TLS's first message waits in `fetch` until then.
        if socket.can_send() {
            let out = fetch.output()?;
            if socket.send_slice(&out).map_err(|_| "TCP write")? < out.len() { return Err("TCP write was short"); }
        }
        if fetch.measured() { return fetch.speed(); }
        // Sleep until the stack wants to run or a packet arrives.
        let wait = iface.poll_delay(stack_time(start), &sockets).map_or(Duration::from_millis(5), |delay| Duration::from_micros(delay.total_micros()));
        match link.from_tunnel.recv_timeout(wait.min(Duration::from_millis(5))) {
            Ok(packet) => port.incoming.push_back(packet),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            // The tunnel was dropped: stop, do not spin until the deadline.
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err("the tunnel closed"),
        }
    }
    fetch.speed()
}

fn run_system(server: &Target) -> Result<f64, &'static str> {
    let mut stream = TcpStream::connect_timeout(&SocketAddr::from((server.ip, 443)), SETUP).map_err(|_| "TCP connection failed")?;
    stream.set_read_timeout(Some(Duration::from_millis(50))).map_err(|_| "no read timeout")?;
    let mut fetch = Fetch::new(server)?;
    let limit = Instant::now() + SETUP + TRANSFER;
    let mut buffer = vec![0u8; 64 * 1024];
    while Instant::now() < limit && !fetch.measured() {
        if fetch.ready() { fetch.request()?; }
        stream.write_all(&fetch.output()?).map_err(|_| "TCP write")?;
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => if fetch.feed(&buffer[..read])? { break; },
            Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => return Err("TCP read failed"),
        }
    }
    fetch.speed()
}

/// One HTTPS download, apart from the TCP connection that carries it: what arrives goes
/// into `feed`, what `output` returns is sent.
struct Fetch {
    tls: rustls::ClientConnection,
    server: Target,
    requested: Option<Instant>,
    /// Files asked for whose answer has not begun.
    awaited: usize,
    header: Vec<u8>,
    /// What is still to come of the current file.
    left: usize,
    meter: Option<Meter>,
}

impl Fetch {
    fn new(server: &Target) -> Result<Self, &'static str> {
        let name = rustls::pki_types::ServerName::try_from(server.host).map_err(|_| "bad host")?;
        let tls = rustls::ClientConnection::new(tls_config(), name).map_err(|_| "TLS setup")?;
        Ok(Self { tls, server: server.clone(), requested: None, awaited: 0, header: Vec::new(), left: 0, meter: None })
    }
    /// TLS is up and the download not asked for yet.
    fn ready(&self) -> bool { !self.tls.is_handshaking() && self.requested.is_none() }
    fn request(&mut self) -> Result<(), &'static str> {
        self.requested = Some(Instant::now());
        self.ask()
    }
    /// CacheFly answers a request without a browser's or curl's User-Agent with a 7-byte page.
    fn ask(&mut self) -> Result<(), &'static str> {
        self.awaited += 1;
        write!(self.tls.writer(), "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\n\r\n", self.server.path, self.server.host).map_err(|_| "request")
    }
    fn output(&mut self) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::new();
        while self.tls.wants_write() { self.tls.write_tls(&mut out).map_err(|_| "TLS write")?; }
        Ok(out)
    }
    /// Takes received bytes. Ok(true) when the server will send no more.
    fn feed(&mut self, mut received: &[u8]) -> Result<bool, &'static str> {
        let mut plain = [0u8; 16 * 1024];
        // rustls holds only so much unprocessed, so each piece is processed and drained before the next.
        while !received.is_empty() {
            self.tls.read_tls(&mut received).map_err(|_| "TLS read")?;
            self.tls.process_new_packets().map_err(|_| "TLS handshake failed")?;
            loop {
                match self.tls.reader().read(&mut plain) {
                    Ok(0) => return Ok(true),
                    Ok(got) => if self.body(&plain[..got])? { return Ok(true); },
                    Err(_) => break,
                }
            }
        }
        Ok(false)
    }
    /// Counts the files' bytes, skips the headers between them, and asks for the next file in
    /// time. Ok(true) when a later file is refused: what came before it still shows the speed.
    fn body(&mut self, mut plain: &[u8]) -> Result<bool, &'static str> {
        while !plain.is_empty() {
            if self.left == 0 {
                let before = self.header.len();
                self.header.extend_from_slice(plain);
                let Some(end) = self.header.windows(4).position(|w| w == b"\r\n\r\n").map(|at| at + 4) else { return Ok(false) };
                plain = &plain[end - before..];
                let header = String::from_utf8_lossy(&self.header[..end]).to_ascii_lowercase();
                self.header.clear();
                self.awaited = self.awaited.saturating_sub(1);
                if !header.starts_with("http/1.1 200") {
                    eprintln!("Mustela VPN speed test: the server answered {:?}", header.lines().next().unwrap_or_default().chars().take(40).collect::<String>());
                    return if self.meter.is_some() { Ok(true) } else { Err("refused") };
                }
                self.left = header.lines().find_map(|line| line.strip_prefix("content-length:")?.trim().parse().ok())
                    .filter(|size| *size as u64 >= MIN_BYTES).ok_or("answered with something other than its test file")?;
                let answer = self.requested.map(|at| at.elapsed()).unwrap_or_default();
                self.meter.get_or_insert_with(|| Meter::new(answer));
            }
            let piece = plain.len().min(self.left);
            if let Some(meter) = &mut self.meter { meter.add(piece); }
            self.left -= piece;
            plain = &plain[piece..];
            if self.left < ASK_AHEAD && self.awaited == 0 { self.ask()?; }
        }
        Ok(false)
    }
    fn measured(&self) -> bool { self.meter.as_ref().is_some_and(|meter| meter.settled(meter.slot())) }
    fn speed(&self) -> Result<f64, &'static str> {
        let meter = self.meter.as_ref().ok_or(if self.requested.is_some() { "timed out before the download began" }
            else if self.tls.is_handshaking() { "timed out before TLS was up" } else { "had no turn" })?;
        meter.mbps(meter.slot()).ok_or("sent too little")
    }
}

/// A download's speed once TCP has sped up, not its average: what arrives is counted in
/// `SLOT`s, and a steady window of a few slots is the speed. An average over a short
/// download mostly shows TCP's slow start, so it ranks tunnels by round trip once more.
struct Meter { began: Instant, slots: [u64; Self::MOST], window: usize }

impl Meter {
    const SLOT: Duration = Duration::from_millis(50);
    /// The longest download, in slots (0.8 s), for a tunnel that keeps speeding up.
    const MOST: usize = 16;

    /// `answer` is how long the request took to be answered: a window covers at least one
    /// round trip, as TCP speeds up once per round trip.
    fn new(answer: Duration) -> Self {
        let window = answer.as_millis().div_ceil(Self::SLOT.as_millis()).clamp(3, 6) as usize;
        Self { began: Instant::now(), slots: [0; Self::MOST], window }
    }
    /// The slot under way now; the ones before it are complete.
    fn slot(&self) -> usize { (self.began.elapsed().as_millis() / Self::SLOT.as_millis()) as usize }
    fn add(&mut self, bytes: usize) {
        // A server that answered and then stalled (fetching the file itself) is timed from when it sends.
        if self.slot() >= Self::MOST && self.total() < MIN_BYTES { (self.began, self.slots) = (Instant::now(), [0; Self::MOST]); }
        let slot = self.slot();
        if let Some(count) = self.slots.get_mut(slot) { *count += bytes as u64; }
    }
    /// Bytes in the window that ends before slot `end`.
    fn moved(&self, end: usize) -> u64 { self.slots[end - self.window..end].iter().sum() }
    /// Whether the last complete window was hardly faster than the one before it.
    fn steady(&self, now: usize) -> bool { now >= 2 * self.window && self.moved(now) * 10 <= self.moved(now - self.window) * 11 }
    fn settled(&self, now: usize) -> bool { self.total() >= MIN_BYTES && (now >= Self::MOST || self.steady(now)) }
    fn total(&self) -> u64 { self.slots.iter().sum() }
    /// The average of the last two windows once they are about equal: Wi-Fi delivers in bursts, so
    /// the fastest window alone reads above the line. A download still speeding up shows its fastest.
    fn mbps(&self, now: usize) -> Option<f64> {
        let now = now.min(Self::MOST);
        if now < self.window || self.total() < MIN_BYTES { return None; }
        let bytes = if self.steady(now) { (self.moved(now) + self.moved(now - self.window)) as f64 / 2.0 }
            else { (self.window..=now).map(|end| self.moved(end)).max()? as f64 };
        Some(bytes * 8.0 / (Self::SLOT.as_secs_f64() * self.window as f64) / 1_000_000.0)
    }
}

fn tls_config() -> Arc<rustls::ClientConfig> {
    #[allow(unused_mut)]
    let mut roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[cfg(test)]
    roots.add(tests::CERTIFICATE.cert.der().clone()).expect("test certificate");
    Arc::new(rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions().expect("TLS versions").with_root_certificates(roots).with_no_client_auth())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test server's certificate, which `tls_config` trusts in tests.
    pub(super) static CERTIFICATE: std::sync::LazyLock<rcgen::CertifiedKey<rcgen::KeyPair>> =
        std::sync::LazyLock::new(|| rcgen::generate_simple_self_signed(["speed.test".to_owned()]).unwrap());

    /// An HTTPS server at the far end of the wire, which sends a 1 MB file per request, until the client leaves.
    fn serve(ip: Ipv4Addr, deliver: Deliver, mut collect: Collect) {
        let key = rustls::pki_types::PrivateKeyDer::try_from(CERTIFICATE.signing_key.serialize_der()).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions().unwrap().with_no_client_auth()
            .with_single_cert(vec![CERTIFICATE.cert.der().clone()], key).unwrap();
        let mut tls = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let start = Instant::now();
        let (out, mut sent) = async_mpsc::unbounded_channel();
        let mut port = Port { incoming: VecDeque::new(), out };
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut port, stack_time(start));
        iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(ip.into(), 32)).unwrap());
        iface.routes_mut().add_default_ipv4_route(ip).unwrap();
        let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 64 << 10]), tcp::SocketBuffer::new(vec![0; 1 << 20]));
        socket.listen(443).unwrap();
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(socket);
        let (mut buffer, mut asked, mut left) = ([0u8; 16 << 10], 0, 0usize);
        while start.elapsed() < Duration::from_secs(10) {
            loop {
                match collect.packets.try_recv() {
                    Ok(packet) => port.incoming.push_back(packet),
                    Err(async_mpsc::error::TryRecvError::Empty) => break,
                    Err(_) => return,
                }
            }
            iface.poll(stack_time(start), &mut port, &mut sockets);
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            while socket.can_recv() {
                let read = socket.recv_slice(&mut buffer).unwrap();
                let mut received = &buffer[..read];
                while !received.is_empty() { tls.read_tls(&mut received).unwrap(); tls.process_new_packets().unwrap(); }
            }
            if let Ok(read) = tls.reader().read(&mut buffer) { asked += buffer[..read].windows(4).filter(|end| end == b"\r\n\r\n").count(); }
            while socket.can_send() && socket.send_capacity() - socket.send_queue() > 32 << 10 {
                if left == 0 && asked > 0 {
                    tls.writer().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n").unwrap();
                    (asked, left) = (asked - 1, 1_000_000);
                }
                let piece = left.min(buffer.len());
                tls.writer().write_all(&buffer[..piece]).unwrap();
                left -= piece;
                let mut bytes = Vec::new();
                while tls.wants_write() { tls.write_tls(&mut bytes).unwrap(); }
                if bytes.is_empty() { break; }
                assert_eq!(socket.send_slice(&bytes).unwrap(), bytes.len());
            }
            let mut idle = true;
            while let Ok(packet) = sent.try_recv() { idle = false; if !deliver.push(packet) { return; } }
            if idle { std::thread::sleep(Duration::from_millis(1)); }
        }
    }

    #[test]
    fn downloads_over_https_through_the_stack() {
        let (link, deliver, collect) = wire();
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let server = std::thread::spawn(move || serve(ip, deliver, collect));
        let speed = run(&link, Ipv4Addr::new(10, 2, 0, 2), &Target { host: "speed.test", path: "/x", ip });
        drop(link);
        server.join().unwrap();
        assert!(speed.unwrap() > 1.0);
    }

    #[test]
    fn counts_files_in_a_row_and_keeps_the_speed_when_a_later_one_is_refused() {
        let target = Target { host: "speed.test", path: "/x", ip: Ipv4Addr::LOCALHOST };
        let mut fetch = Fetch::new(&target).unwrap();
        let file = |size: usize| format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n{}", "x".repeat(size));
        // The second header arrives in two pieces, the first one behind the first file.
        let sent = file(60_000) + &file(50_000);
        let (first, second) = sent.as_bytes().split_at(60_050);
        assert_eq!((fetch.body(first), fetch.body(second)), (Ok(false), Ok(false)));
        assert_eq!((fetch.meter.as_ref().unwrap().total(), fetch.left), (110_000, 0));
        assert_eq!(fetch.body(b"HTTP/1.1 429 Too Many Requests\r\n\r\n"), Ok(true));
        assert_eq!(fetch.meter.as_ref().unwrap().total(), 110_000);
        // A page instead of the file is no speed.
        assert!(Fetch::new(&target).unwrap().body(file(7).as_bytes()).is_err());
        assert_eq!(Fetch::new(&target).unwrap().body(b"HTTP/1.1 429 Too Many Requests\r\n\r\n"), Err("refused"));
    }

    #[test]
    fn a_server_that_answers_and_then_stalls_is_timed_once_it_sends() {
        let mut meter = Meter::new(Duration::ZERO);
        meter.add(1000);
        meter.began -= Duration::from_secs(1);
        assert!(!meter.settled(meter.slot()));
        meter.add(60_000);
        assert_eq!((meter.slot(), meter.total()), (0, 60_000));
    }

    #[test]
    fn a_tunnel_that_never_answers_gives_no_speed_and_returns_at_the_deadline() {
        let (link, _deliver, mut collect) = wire();
        let started = Instant::now();
        let target = Target { host: "speed.cloudflare.com", path: "/x", ip: Ipv4Addr::new(104, 18, 0, 1) };
        assert!(download("a test", link, Ipv4Addr::new(10, 2, 0, 2), &[target]).is_none());
        assert!(started.elapsed() < SETUP + Duration::from_secs(1));
        // The stack did send its SYN into the tunnel.
        let syn = collect.packets.try_recv().unwrap();
        assert_eq!(syn[0] >> 4, 4);
        assert_eq!(syn[9], 6);
    }

    /// Runs a meter over a simulated TCP download: slow start from 14 KB per round trip up to the line's speed.
    fn simulate(line_mbps: f64, rtt_ms: usize) -> (f64, usize) {
        let mut meter = Meter::new(Duration::from_millis(rtt_ms as u64));
        let (line, mut window) = (line_mbps * 125.0, 14_000.0);
        for ms in 0..800 {
            if ms % 50 == 0 && meter.settled(ms / 50) { return (meter.mbps(ms / 50).unwrap(), ms); }
            if ms > 0 && ms % rtt_ms == 0 { window *= 2.0; }
            // Each round trip's data arrives at line speed, then the sender waits.
            let sent = (ms % rtt_ms) as f64 * line;
            meter.slots[ms / 50] += (window - sent).clamp(0.0, line) as u64;
        }
        (meter.mbps(16).unwrap(), 800)
    }

    #[test]
    fn measures_the_line_and_not_slow_start() {
        for (line, rtt) in [(20.0, 15), (100.0, 15), (100.0, 40), (300.0, 20), (20.0, 90), (100.0, 90)] {
            let (mbps, ms) = simulate(line, rtt);
            assert!((mbps / line - 1.0).abs() < 0.1, "{line} Mbit/s at {rtt} ms measured {mbps:.0} in {ms} ms");
        }
        // A near tunnel is measured sooner than the 0.4 s average it replaces.
        assert!(simulate(100.0, 15).1 <= 400);
    }

    #[test]
    fn a_download_of_a_few_bytes_shows_no_speed() {
        let mut meter = Meter::new(Duration::ZERO);
        meter.slots[0] = 10_000;
        assert!(!meter.settled(6) && !meter.settled(Meter::MOST) && meter.mbps(16).is_none());
        // Too early for a whole window.
        assert!(meter.mbps(1).is_none());
    }
}
