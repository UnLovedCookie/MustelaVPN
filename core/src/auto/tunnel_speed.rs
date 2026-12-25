//! Measures a tunnel's download speed in process: a userspace TCP/IP stack
//! (smoltcp) sits where the TUN adapter would, behind a GotaTun device, and
//! downloads for a moment from Cloudflare's speed test through the tunnel.
//! Nothing touches the system's routes, so several tunnels can be tested at
//! once, on every connect, with nothing remembered.
//!
//! The service runs it (it holds the keys). `Link` is the stack's wire: packets
//! the stack sends go to the tunnel's `IpRecv`, packets the tunnel decrypts come
//! back through its `IpSend`.
use super::held_window::Hold;
use gotatun::{packet::{Ip, Packet, PacketBufPool}, tun::{IpRecv, IpSend, MtuWatcher}};
use smoltcp::{iface::{Config, Interface, SocketHandle, SocketSet}, phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp, time::Instant as StackTime, wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address}};
use std::{collections::VecDeque, io::{Read, Write}, net::Ipv4Addr, sync::{mpsc, Arc, Mutex, MutexGuard, TryLockError}, time::{Duration, Instant}};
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
/// A download ends early only after this many bytes: TCP can start so slowly that it looks steady
/// far below the line's speed.
const STEADY_BYTES: u64 = 500_000;
/// The receive window: 4 MB carries 320 Mbit/s over a 100 ms round trip. Untouched pages take no memory.
const RECEIVE_BUFFER: usize = 4 << 20;
const SEND_BUFFER: usize = 16 << 10;
/// How long the servers get for TCP and TLS, and then for an answer, and for the download once a tunnel has its turn.
const SETUP: Duration = Duration::from_millis(2000);
const TRANSFER: Duration = Duration::from_millis(1800);
/// A server that has sent less than `MIN_BYTES` after this long has stalled, so the next is asked too.
const PATIENCE: Duration = Duration::from_millis(500);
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
    /// `next` for a thread of its own.
    pub(crate) fn blocking_next(&mut self) -> Option<Vec<u8>> { self.packets.blocking_recv() }
}

/// One download at a time: tunnels share the network's one line, so overlapping downloads
/// would each measure a share of it. Everything before the download runs in parallel.
static LINE: Mutex<()> = Mutex::new(());
/// Held by a tunnel that gets the line before the others waiting for it.
static NEXT: Mutex<()> = Mutex::new(());
type Held = MutexGuard<'static, ()>;

fn try_hold(lock: &'static Mutex<()>) -> Option<Held> {
    match lock.try_lock() {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// The line, if it is free and no other tunnel goes before this one. One that goes `first`
/// keeps `next` until it has the line.
fn take_line(first: bool, next: &mut Option<Held>) -> Option<Held> {
    let mine = next.take().or_else(|| try_hold(&NEXT))?;
    let line = try_hold(&LINE);
    if first && line.is_none() { *next = Some(mine); }
    line
}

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
pub(crate) struct Port { pub(crate) incoming: VecDeque<Vec<u8>>, out: async_mpsc::UnboundedSender<Vec<u8>>, hold: Option<Hold> }
impl Port {
    pub(crate) fn new(out: async_mpsc::UnboundedSender<Vec<u8>>) -> Self { Self { incoming: VecDeque::new(), out, hold: None } }
}
pub(crate) struct Rx(Vec<u8>);
pub(crate) struct Tx<'a>(&'a async_mpsc::UnboundedSender<Vec<u8>>, Option<&'a mut Hold>);

impl RxToken for Rx { fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R { f(&self.0) } }
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buffer = vec![0; len];
        let result = f(&mut buffer);
        if let Some(hold) = self.1 { hold.limit(&mut buffer); }
        let _ = self.0.send(buffer);
        result
    }
}
impl Device for Port {
    type RxToken<'a> = Rx where Self: 'a;
    type TxToken<'a> = Tx<'a> where Self: 'a;
    fn receive(&mut self, _: StackTime) -> Option<(Rx, Tx<'_>)> { self.incoming.pop_front().map(|packet| (Rx(packet), Tx(&self.out, self.hold.as_mut()))) }
    fn transmit(&mut self, _: StackTime) -> Option<Tx<'_>> { Some(Tx(&self.out, self.hold.as_mut())) }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps
    }
}

pub(crate) fn stack_time(start: Instant) -> StackTime { StackTime::from_micros(start.elapsed().as_micros() as i64) }

/// Mbit/s through the tunnel behind `link`, whose address is `local`, or None when no server
/// answered or too little arrived to show a speed. `tunnel` names it in the log.
///
/// All servers are connected to at once and the first one ready is asked for its file. Another is
/// asked as soon as that one refuses or stalls, and the first to deliver is the one measured. It
/// sends only a little until this tunnel has the line (see `held_window`), and is timed from then.
/// `first` puts this tunnel before the others that wait for the line.
pub(crate) fn download(tunnel: &str, link: Link, local: Ipv4Addr, servers: &[Target], first: bool) -> Option<f64> {
    race(tunnel, &link, local, servers, first).inspect_err(|why| eprintln!("Mustela VPN speed test over {tunnel}: no speed, {why}")).ok()
}

fn race(tunnel: &str, link: &Link, local: Ipv4Addr, servers: &[Target], first_in_line: bool) -> Result<f64, &'static str> {
    let start = Instant::now();
    let mut port = Port { hold: Some(Hold::new(RECEIVE_BUFFER)), ..Port::new(link.to_tunnel.clone()) };
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut port, stack_time(start));
    let [a, b, c, d] = local.octets();
    iface.update_ip_addrs(|addrs| { let _ = addrs.push(IpCidr::new(IpAddress::v4(a, b, c, d), 32)); });
    // A gateway is not resolved on an IP medium, any address does.
    iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(a, b, c, d)).map_err(|_| "no route")?;
    let mut sockets = SocketSet::new(Vec::new());
    let mut lanes = servers.iter().map(|server| Lane::open(server, &mut iface, &mut sockets)).collect::<Result<Vec<_>, _>>()?;

    let (mut turn, mut next) = (None, None);
    // When a server first answered.
    let mut ready: Option<Instant> = None;
    // When a server was last asked, unless it has failed since.
    let mut asked: Option<Instant> = None;
    let (mut answering, mut limit) = (false, start + SETUP);
    while Instant::now() < limit {
        while let Ok(packet) = link.from_tunnel.try_recv() { port.incoming.push_back(packet); }
        iface.poll(stack_time(start), &mut port, &mut sockets);
        let mut at = 0;
        while let Some(lane) = lanes.get_mut(at) {
            match lane.advance(sockets.get_mut(lane.socket), start) {
                Ok(Some(speed)) => {
                    let ms = |at: Option<Instant>| at.map_or(0, |at| (at - start).as_millis());
                    eprintln!("Mustela VPN speed test over {tunnel}: {speed:.0} Mbit/s from {}; round trip {} ms, ready after {} ms, had the line from {} to {} ms, KB per {} ms: {:?}",
                        lane.fetch.server.host, lane.fetch.round_trip.as_millis(), ms(ready), ms(lane.fetch.began), start.elapsed().as_millis(),
                        Meter::SLOT.as_millis(), lane.fetch.meter.as_ref().map(|meter| meter.slots.map(|bytes| bytes / 1000)).unwrap_or_default());
                    return Ok(speed);
                }
                Ok(None) => at += 1,
                Err(why) => {
                    eprintln!("Mustela VPN speed test over {tunnel}: {} {why}", lane.fetch.server.host);
                    if lane.fetch.requested.is_some() { asked = None; }
                    sockets.remove(lanes.remove(at).socket);
                }
            }
        }
        if lanes.is_empty() { return Err("every server failed"); }
        if let Some(first) = lanes.iter().position(|lane| lane.fetch.delivers()) {
            // The others would only take a share of the line.
            let first = lanes.swap_remove(first);
            for lane in lanes.drain(..) { sockets.remove(lane.socket); }
            lanes.push(first);
        } else if let Some(lane) = lanes.iter_mut().find(|lane| turn.is_none() && lane.fetch.meter.is_some()) {
            // The file waits at the server until the line is free.
            if ready.is_none() { (ready, limit) = (Some(Instant::now()), start + SETUP + TURN_WAIT); }
            turn = take_line(first_in_line, &mut next);
            if turn.is_some() {
                lane.fetch.begin();
                let opening = port.hold.take().and_then(|hold| hold.release(lane.port));
                if let Some(packet) = opening { let _ = port.out.send(packet); }
                (asked, limit) = (Some(Instant::now()), Instant::now() + TRANSFER);
            }
        } else if asked.is_none_or(|at| at.elapsed() > PATIENCE) {
            if let Some(lane) = lanes.iter_mut().find(|lane| lane.fetch.ready()) {
                if !answering { (answering, limit) = (true, Instant::now() + TRANSFER); }
                lane.fetch.request(turn.is_some())?;
                asked = Some(Instant::now());
                continue;
            }
        }
        // Sleep until the stack wants to run or a packet arrives.
        let wait = iface.poll_delay(stack_time(start), &sockets).map_or(Duration::from_millis(5), |delay| Duration::from_micros(delay.total_micros()));
        match link.from_tunnel.recv_timeout(wait.min(Duration::from_millis(5))) {
            Ok(packet) => port.incoming.push_back(packet),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            // The tunnel was dropped: stop, do not spin until the deadline.
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err("the tunnel closed"),
        }
    }
    // One that delivers is alone by now; otherwise the first server says how far it got.
    lanes[0].fetch.speed()
}

/// One server's download in the race, on its own TCP connection.
struct Lane { fetch: Fetch, socket: SocketHandle, port: u16 }

impl Lane {
    fn open(server: &Target, iface: &mut Interface, sockets: &mut SocketSet) -> Result<Self, &'static str> {
        let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; RECEIVE_BUFFER]), tcp::SocketBuffer::new(vec![0; SEND_BUFFER]));
        let mut port_number = [0u8; 2];
        crate::sys::random(&mut port_number).map_err(|_| "no random")?;
        let local_port = 49152 + u16::from_le_bytes(port_number) % 16000;
        let [a, b, c, d] = server.ip.octets();
        socket.connect(iface.context(), IpEndpoint::new(IpAddress::v4(a, b, c, d), 443), local_port).map_err(|_| "connect refused by the stack")?;
        Ok(Self { fetch: Fetch::new(server)?, socket: sockets.add(socket), port: local_port })
    }
    /// Moves bytes between the connection and the download, and gives the speed once it is known.
    fn advance(&mut self, socket: &mut tcp::Socket, start: Instant) -> Result<Option<f64>, &'static str> {
        if !socket.is_active() && start.elapsed() > Duration::from_millis(50) { return Err("TCP connection failed"); }
        if self.fetch.round_trip.is_zero() && socket.may_send() { self.fetch.round_trip = start.elapsed(); }
        while socket.can_recv() {
            let ended = socket.recv(|bytes| (bytes.len(), self.fetch.feed(bytes))).map_err(|_| "TCP read failed")??;
            if ended {
                if self.fetch.began.is_none() { return Err("closed before its turn"); }
                return self.fetch.speed().map(Some);
            }
        }
        // The stack refuses data until TCP is up, so TLS's first message waits in `fetch` until then.
        if socket.can_send() {
            let out = self.fetch.output()?;
            if socket.send_slice(&out).map_err(|_| "TCP write")? < out.len() { return Err("TCP write was short"); }
        }
        if self.fetch.measured() { self.fetch.speed().map(Some) } else { Ok(None) }
    }
}

/// One HTTPS download, apart from the TCP connection that carries it: what arrives goes
/// into `feed`, what `output` returns is sent.
struct Fetch {
    tls: rustls::ClientConnection,
    server: Target,
    /// How long TCP took to connect.
    round_trip: Duration,
    requested: Option<Instant>,
    /// When the tunnel got the line.
    began: Option<Instant>,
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
        Ok(Self { tls, server: server.clone(), round_trip: Duration::ZERO, requested: None, began: None, awaited: 0, header: Vec::new(), left: 0, meter: None })
    }
    /// TLS is up and the download not asked for yet.
    fn ready(&self) -> bool { !self.tls.is_handshaking() && self.requested.is_none() }
    /// Asks for the file. With the line taken (`now`) it counts at once, otherwise from `begin`.
    fn request(&mut self, now: bool) -> Result<(), &'static str> {
        self.requested = Some(Instant::now());
        if now { self.began = self.requested; }
        self.ask()
    }
    /// The tunnel has the line: what arrives from now on counts.
    fn begin(&mut self) {
        self.began = Some(Instant::now());
        self.meter = Some(Meter::new(self.round_trip));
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
                self.meter.get_or_insert_with(|| Meter::new(self.round_trip));
            }
            let piece = plain.len().min(self.left);
            if let Some(meter) = &mut self.meter { meter.add(piece); }
            self.left -= piece;
            plain = &plain[piece..];
            if self.left < ASK_AHEAD && self.awaited == 0 { self.ask()?; }
        }
        Ok(false)
    }
    /// Enough has come to show a speed, so this server has not stalled.
    fn delivers(&self) -> bool { self.began.is_some() && self.meter.as_ref().is_some_and(|meter| meter.total() >= MIN_BYTES) }
    fn measured(&self) -> bool { self.began.is_some() && self.meter.as_ref().is_some_and(|meter| meter.settled(meter.slot())) }
    fn speed(&self) -> Result<f64, &'static str> {
        let meter = self.meter.as_ref().ok_or(if self.requested.is_some() { "timed out before the download began" } else { "timed out before TLS was up" })?;
        if self.began.is_none() { return Err("had no turn"); }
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

    /// A window covers at least one round trip, as TCP speeds up once per round trip.
    fn new(round_trip: Duration) -> Self {
        let window = round_trip.as_millis().div_ceil(Self::SLOT.as_millis()).clamp(3, 6) as usize;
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
    /// Whether the last complete window was hardly faster than the one before it, and not far below
    /// the fastest: a download that stalled after a burst says nothing about the tunnel's speed.
    fn steady(&self, now: usize) -> bool {
        if now < 2 * self.window { return false; }
        let last = self.moved(now);
        last * 10 <= self.moved(now - self.window) * 11 && last * 2 >= self.fastest(now)
    }
    /// Bytes in the fastest window before slot `now`.
    fn fastest(&self, now: usize) -> u64 { (self.window..=now).map(|end| self.moved(end)).max().unwrap_or(0) }
    fn settled(&self, now: usize) -> bool {
        self.total() >= MIN_BYTES && now >= Self::MOST || self.total() >= STEADY_BYTES && self.steady(now)
    }
    fn total(&self) -> u64 { self.slots.iter().sum() }
    /// The average of the last two windows once they are about equal: Wi-Fi delivers in bursts, so
    /// the fastest window alone reads above the line. A download still speeding up shows its fastest.
    fn mbps(&self, now: usize) -> Option<f64> {
        let now = now.min(Self::MOST);
        if now < self.window || self.total() < MIN_BYTES { return None; }
        let bytes = if self.steady(now) { (self.moved(now) + self.moved(now - self.window)) as f64 / 2.0 }
            else { self.fastest(now) as f64 };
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
pub(super) mod tests {
    use super::*;

    /// The test server's certificate, which `tls_config` trusts in tests.
    pub(super) static CERTIFICATE: std::sync::LazyLock<rcgen::CertifiedKey<rcgen::KeyPair>> =
        std::sync::LazyLock::new(|| rcgen::generate_simple_self_signed(["speed.test".to_owned()]).unwrap());

    /// TLS for a test server named "speed.test".
    pub(in crate::auto) fn server_config() -> Arc<rustls::ServerConfig> {
        let key = rustls::pki_types::PrivateKeyDer::try_from(CERTIFICATE.signing_key.serialize_der()).unwrap();
        Arc::new(rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions().unwrap().with_no_client_auth()
            .with_single_cert(vec![CERTIFICATE.cert.der().clone()], key).unwrap())
    }

    /// Held by a test that takes the line, which the whole process shares.
    static LINE_TESTS: Mutex<()> = Mutex::new(());
    const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 2);

    /// HTTPS servers at the far end of the wire, until the client leaves. The path says what one
    /// does when asked: "/file" sends a 1 MB file per request, "/refuse" answers 429, "/stall" nothing.
    fn serve(servers: &[Target], deliver: Deliver, mut collect: Collect) {
        struct Client { socket: SocketHandle, tls: rustls::ServerConnection, path: &'static str, asked: usize, left: usize }
        let config = server_config();
        let start = Instant::now();
        let (out, mut sent) = async_mpsc::unbounded_channel();
        let mut port = Port::new(out);
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut port, stack_time(start));
        iface.update_ip_addrs(|addrs| for server in servers { addrs.push(IpCidr::new(server.ip.into(), 32)).unwrap(); });
        iface.routes_mut().add_default_ipv4_route(servers[0].ip).unwrap();
        let mut sockets = SocketSet::new(Vec::new());
        let mut clients: Vec<Client> = servers.iter().map(|server| {
            let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 64 << 10]), tcp::SocketBuffer::new(vec![0; 1 << 20]));
            socket.listen((IpAddress::from(server.ip), 443)).unwrap();
            Client { socket: sockets.add(socket), tls: rustls::ServerConnection::new(config.clone()).unwrap(), path: server.path, asked: 0, left: 0 }
        }).collect();
        let mut buffer = [0u8; 16 << 10];
        while start.elapsed() < Duration::from_secs(10) {
            loop {
                match collect.packets.try_recv() {
                    Ok(packet) => port.incoming.push_back(packet),
                    Err(async_mpsc::error::TryRecvError::Empty) => break,
                    Err(_) => return,
                }
            }
            iface.poll(stack_time(start), &mut port, &mut sockets);
            for Client { socket, tls, path, asked, left } in &mut clients {
                let socket = sockets.get_mut::<tcp::Socket>(*socket);
                while socket.can_recv() {
                    let read = socket.recv_slice(&mut buffer).unwrap();
                    let mut received = &buffer[..read];
                    while !received.is_empty() { tls.read_tls(&mut received).unwrap(); tls.process_new_packets().unwrap(); }
                }
                if let Ok(read) = tls.reader().read(&mut buffer) { *asked += buffer[..read].windows(4).filter(|end| end == b"\r\n\r\n").count(); }
                while socket.can_send() && socket.send_capacity() - socket.send_queue() > 32 << 10 {
                    if *left == 0 && *asked > 0 && *path != "/stall" {
                        *asked -= 1;
                        if *path == "/refuse" {
                            tls.writer().write_all(b"HTTP/1.1 429 Too Many Requests\r\n\r\n").unwrap();
                        } else {
                            tls.writer().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n").unwrap();
                            *left = 1_000_000;
                        }
                    }
                    let piece = (*left).min(buffer.len());
                    tls.writer().write_all(&buffer[..piece]).unwrap();
                    *left -= piece;
                    let mut bytes = Vec::new();
                    while tls.wants_write() { tls.write_tls(&mut bytes).unwrap(); }
                    if bytes.is_empty() { break; }
                    assert_eq!(socket.send_slice(&bytes).unwrap(), bytes.len());
                }
            }
            let mut idle = true;
            while let Ok(packet) = sent.try_recv() { idle = false; if !deliver.push(packet) { return; } }
            if idle { std::thread::sleep(Duration::from_millis(1)); }
        }
    }

    /// The race's result and duration against servers that do what `paths` say.
    fn race_against(paths: &[&'static str]) -> (Result<f64, &'static str>, Duration) {
        let servers: Vec<Target> = paths.iter().zip(1..).map(|(path, last)| Target { host: "speed.test", path, ip: Ipv4Addr::new(192, 0, 2, last) }).collect();
        let (link, deliver, collect) = wire();
        std::thread::scope(|scope| {
            scope.spawn(|| serve(&servers, deliver, collect));
            let started = Instant::now();
            let speed = race("a test", &link, LOCAL, &servers, false);
            let took = started.elapsed();
            drop(link);
            (speed, took)
        })
    }

    #[test]
    fn a_tunnel_that_goes_first_gets_the_line_before_the_others() {
        let _alone = LINE_TESTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let hold = |first, next: &mut Option<Held>| loop {
            // Other tests download too, so the line may be taken for a moment.
            if let Some(line) = take_line(first, next) { return line; }
            std::thread::sleep(Duration::from_millis(1));
        };
        let line = hold(false, &mut None);
        let mut next = None;
        assert!(take_line(true, &mut next).is_none() && next.is_some());
        drop(line);
        assert!(take_line(false, &mut None).is_none());
        let line = hold(true, &mut next);
        assert!(next.is_none());
        drop(line);
        drop(hold(false, &mut None));
    }

    #[test]
    fn a_server_sends_little_until_the_tunnel_has_the_line_and_then_at_once() {
        let _alone = LINE_TESTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let servers = [Target { host: "speed.test", path: "/file", ip: Ipv4Addr::new(192, 0, 2, 1) }];
        let (Link { from_tunnel, to_tunnel }, server, collect) = wire();
        let (deliver, counted) = mpsc::channel();
        let link = Link { from_tunnel: counted, to_tunnel };
        let arrived = AtomicUsize::new(0);
        let mut next = None;
        let line = loop {
            if let Some(line) = take_line(false, &mut next) { break line; }
            std::thread::sleep(Duration::from_millis(1));
        };
        let (servers, count) = (&servers, &arrived);
        std::thread::scope(|scope| {
            scope.spawn(move || serve(servers, server, collect));
            scope.spawn(move || for packet in from_tunnel { count.fetch_add(packet.len(), SeqCst); if deliver.send(packet).is_err() { break; } });
            let speed = scope.spawn(move || race("a test", &link, LOCAL, servers, true));
            std::thread::sleep(Duration::from_millis(900));
            let waiting = arrived.load(SeqCst);
            // Packet headers and acknowledgements come on top of the window.
            assert!(waiting > 1000 && waiting < super::super::held_window::ROOM * 11 / 10, "{waiting} bytes");
            assert!(!speed.is_finished());
            drop(line);
            let released = Instant::now();
            assert!(speed.join().unwrap().unwrap() > 1.0);
            assert!(released.elapsed() < Duration::from_millis(1100) && arrived.load(SeqCst) > 2 * waiting, "{:?}", released.elapsed());
        });
    }

    #[test]
    fn a_refusal_or_a_stall_passes_the_download_on() {
        let _alone = LINE_TESTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for paths in [&["/file"][..], &["/file", "/file"], &["/refuse", "/file"], &["/stall", "/file"]] {
            let (speed, took) = race_against(paths);
            assert!(speed.unwrap() > 1.0, "{paths:?}");
            // Connecting and up to 0.8 s of download, after waiting out a stalled server.
            let wait = if paths[0] == "/stall" { PATIENCE } else { Duration::ZERO };
            assert!(took >= wait && took < wait + Duration::from_millis(1300), "{paths:?} took {took:?}");
        }
        assert_eq!(race_against(&["/refuse", "/refuse"]).0, Err("every server failed"));
        let (speed, took) = race_against(&["/stall", "/stall"]);
        assert!(speed.is_err() && took < TRANSFER + Duration::from_millis(500), "took {took:?}");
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
        assert!(download("a test", link, LOCAL, &[target], false).is_none());
        assert!(started.elapsed() < SETUP + Duration::from_secs(1));
        // The stack did send its SYN into the tunnel.
        let syn = collect.packets.try_recv().unwrap();
        assert_eq!(syn[0] >> 4, 4);
        assert_eq!(syn[9], 6);
    }

    #[test]
    fn a_download_that_stalls_is_not_steady() {
        let mut meter = Meter::new(Duration::ZERO);
        meter.slots[..4].fill(100_000);
        assert!(!meter.steady(6) && !meter.steady(7));
        assert_eq!(meter.mbps(Meter::MOST).map(f64::round), Some(16.0));
        meter.slots.fill(100_000);
        assert!(meter.steady(6) && meter.settled(6));
        // A flat start this slow is TCP's, not the line's.
        meter.slots.fill(8_000);
        assert!(meter.steady(6) && !meter.settled(6) && meter.settled(Meter::MOST));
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
