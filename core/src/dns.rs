//! Loopback-only DNS forwarder for systemd-resolved or the Windows DNS client.
use crate::dns_transport::{ProtocolKind, Resolver, Upstream};
use futures::{stream, StreamExt};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{atomic::{AtomicU64, AtomicUsize, Ordering}, mpsc, Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

#[cfg(unix)]
pub const ADDRESS: &str = "127.0.0.2:5053";
// The Windows DNS client only queries port 53.
#[cfg(windows)]
pub const ADDRESS: &str = "127.0.0.2:53";
#[derive(Clone, Copy)]
struct Transport { resolver: Option<Resolver>, protocol: ProtocolKind, fallback: bool }

fn transport(mode: &str) -> Option<Transport> {
    let (resolver, protocol) = match mode.split_once('-') {
        Some(("auto", protocol)) => (None, protocol),
        Some((id, protocol)) => match Resolver::ALL.into_iter().find(|resolver| resolver.id() == id) {
            Some(resolver) => (Some(resolver), protocol),
            None => (Some(Resolver::Quad9), mode),
        },
        None => (Some(Resolver::Quad9), mode),
    };
    let (protocol, fallback) = match protocol {
        "h3" => (ProtocolKind::H3, false),
        "auto" | "h3-fallback" => (ProtocolKind::H3, true),
        "h2" => (ProtocolKind::H2, false),
        "doq" => (ProtocolKind::Doq, false),
        "doq-fallback" => (ProtocolKind::Doq, true),
        _ => return None,
    };
    if resolver.is_some_and(|resolver| !resolver.supports(protocol)) { return None; }
    Some(Transport { resolver, protocol, fallback })
}

pub fn valid_mode(mode: &str) -> bool { transport(mode).is_some() }

pub(crate) fn valid_resolver(id: &str) -> bool {
    Resolver::ALL.into_iter().any(|resolver| resolver.id() == id)
}

fn example_query() -> Vec<u8> {
    vec![0x54,0x51,1,0,0,1,0,0,0,0,0,0,7,b'e',b'x',b'a',b'm',b'p',b'l',b'e',
         3,b'c',b'o',b'm',0,0,1,0,1]
}
async fn probe(upstream: &Upstream, query: &[u8]) -> Result<i32, String> {
    let (reply, version) = upstream.query_async(query).await?;
    let rcode = reply[3] & 15;
    if rcode != 0 { return Err(format!("DNS probe returned rcode {rcode}.")); }
    if reply[2] & 2 != 0 || reply[6..8] == [0, 0] {
        return Err("DNS probe returned no complete answer.".into());
    }
    Ok(version)
}

fn u16_at(data: &[u8], p: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*data.get(p)?, *data.get(p+1)?]) as usize)
}
fn skip_name(data: &[u8], mut p: usize) -> Option<usize> {
    let start = p;
    loop {
        let n = *data.get(p)? as usize;
        p += 1;
        if n == 0 { return Some(p); }
        if n & 0xc0 == 0xc0 {
            data.get(p)?;
            return Some(p+1);
        }
        if n > 63 || p + n > data.len() || p + n - start > 255 { return None; }
        p += n;
    }
}
fn question_end(query: &[u8]) -> Option<usize> {
    if query.len() < 12 || query.len() > 4096 || query[2] & 0xf8 != 0 ||
        u16_at(query, 4)? != 1 || u16_at(query, 6)? != 0 || u16_at(query, 8)? != 0 ||
        u16_at(query, 10)? > 1 { return None; }
    let end = skip_name(query, 12)?.checked_add(4)?;
    if end > query.len() { None } else { Some(end) }
}
fn udp_limit(query: &[u8], end: usize) -> usize {
    if u16_at(query, 10) == Some(1) {
        if let Some(rr) = skip_name(query, end) {
            if u16_at(query, rr) == Some(41) {
                return u16_at(query, rr+2).unwrap_or(512).clamp(512, 4096);
            }
        }
    }
    512
}
fn error_reply(query: &[u8], truncated: bool) -> Vec<u8> {
    let Some(end) = question_end(query) else { return Vec::new(); };
    let mut reply = query[..end].to_vec();
    reply[2] = 0x80 | (query[2] & 1) | if truncated { 2 } else { 0 };
    reply[3] = 0x80 | (query[3] & 0x10) | if truncated { 0 } else { 2 };
    reply[6..12].fill(0);
    reply
}
enum Target { Udp(Arc<UdpSocket>, SocketAddr), Tcp(mpsc::SyncSender<Vec<u8>>) }
struct Job { query: Vec<u8>, target: Target, created: Instant }
impl Job {
    fn deliver(self, mut reply: Vec<u8>) {
        match self.target {
            Target::Udp(socket, address) => {
                if let Some(end) = question_end(&self.query) {
                    if reply.len() > udp_limit(&self.query, end) { reply = error_reply(&self.query, true); }
                }
                if !reply.is_empty() { let _ = socket.send_to(&reply, address); }
            }
            Target::Tcp(sender) => { let _ = sender.send(reply); }
        }
    }
    fn reject(self) { let reply = error_reply(&self.query, false); self.deliver(reply); }
}
#[derive(Default)]
struct Stats { queries: AtomicU64, h3: AtomicU64, doq: AtomicU64, h2: AtomicU64, errors: AtomicU64 }
fn handle_tcp(mut stream: TcpStream, sender: &mpsc::SyncSender<Job>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_nodelay(true);
    // A bounded number of queries per connection avoids monopolizing workers.
    for _ in 0..32 {
        let mut prefix = [0;2];
        if stream.read_exact(&mut prefix).is_err() { return; }
        let size = u16::from_be_bytes(prefix) as usize;
        if !(12..=4096).contains(&size) { return; }
        let mut query = vec![0; size];
        if stream.read_exact(&mut query).is_err() || question_end(&query).is_none() { return; }
        let (tx, rx) = mpsc::sync_channel(1);
        match sender.try_send(Job { query, target: Target::Tcp(tx), created: Instant::now() }) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(job)) => job.reject(),
            Err(_) => return,
        }
        let Ok(reply) = rx.recv_timeout(Duration::from_secs(6)) else { return; };
        if reply.len() < 12 || stream.write_all(&(reply.len() as u16).to_be_bytes()).is_err() ||
            stream.write_all(&reply).is_err() { return; }
    }
}
/// Binds the listener. On Windows a client that closed its socket before the
/// reply arrived would otherwise fail the next receive and end the listener.
fn bind_udp(address: &str) -> std::io::Result<UdpSocket> {
    let socket = UdpSocket::bind(address)?;
    #[cfg(windows)]
    crate::sys::udp::ignore_icmp_errors(&socket)?;
    Ok(socket)
}
const WORKERS: usize = 16;
const QUEUE: usize = 256;
/// A query that waited longer is dropped: the client has given up or retried.
const MAX_WAIT: Duration = Duration::from_secs(2);
#[derive(Clone)]
struct Selection { upstream: Arc<Upstream>, device: &'static str, generation: u64 }
pub struct Forwarder {
    selection: Arc<RwLock<Option<Selection>>>,
    generation: AtomicU64,
    stats: Arc<Stats>,
}
impl Forwarder {
    pub fn report_stats(&self, previous: &mut u64) {
        let current = self.stats.queries.load(Ordering::Relaxed);
        if current == *previous { return; }
        *previous = current;
        eprintln!("Mustela VPN DNS: {current} queries, {} DoH3, {} HTTP/2, {} DoQ, {} errors",
            self.stats.h3.load(Ordering::Relaxed), self.stats.h2.load(Ordering::Relaxed),
            self.stats.doq.load(Ordering::Relaxed), self.stats.errors.load(Ordering::Relaxed));
    }
    pub fn select(&self, device: &'static str, mode: &str) -> Result<&'static str, String> {
        let transport = transport(mode).ok_or("Invalid DNS mode.")?;
        // Through Proton Stealth, use HTTP/2 to avoid stalling a QUIC
        // handshake on the outer TCP connection.
        let (protocol, fallback) = if transport.protocol == ProtocolKind::H3 && crate::gota::over_stealth() {
            (ProtocolKind::H2, false)
        } else {
            (transport.protocol, transport.fallback)
        };
        let ipv6 = crate::openvpn::active().is_none();
        let query = example_query();
        let auto = transport.resolver.is_none();
        let (resolver, upstream) = crate::control_http::runtime()?.block_on(async {
            let candidates = Resolver::ALL.into_iter().filter(|&resolver|
                transport.resolver.is_none_or(|selected| selected == resolver) && resolver.supports(protocol));
            let probes = stream::iter(candidates.map(|resolver| {
                let query = &query;
                async move {
                    let start = Instant::now();
                    let upstream = Upstream::new(device, resolver, ipv6, protocol, fallback);
                    let result = probe(&upstream, query).await.map(|version| (upstream, version));
                    (resolver, start.elapsed(), result)
                }
            }));
            let mut pending = std::pin::pin!(probes.buffer_unordered(Resolver::ALL.len()));
            let mut errors = Vec::new();
            while let Some((resolver, elapsed, result)) = pending.next().await {
                match result {
                    Ok((upstream, version)) => {
                        if auto {
                            let protocol = match version { 4 => "DoQ", 3 => "DoH3", _ => "DoH2" };
                            eprintln!("Mustela VPN DNS Automatic selected {} via {protocol} on {device} in {} ms.",
                                resolver.id(), elapsed.as_millis());
                        }
                        return Ok((resolver, upstream));
                    }
                    Err(error) => errors.push(format!("{}: {error}", resolver.id())),
                }
            }
            Err(format!("Encrypted DNS probe on {device} failed: {}", errors.join("; ")))
        })?;
        let generation = self.generation.fetch_add(1, Ordering::Relaxed) + 1;
        *self.selection.write().unwrap() = Some(Selection { upstream: Arc::new(upstream), device, generation });
        Ok(resolver.id())
    }
    pub fn clear(&self) { *self.selection.write().unwrap()=None; }
    pub fn start() -> Result<Self,String> {
        let selection=Arc::new(RwLock::new(None::<Selection>));
        let socket = Arc::new(bind_udp(ADDRESS).map_err(|e| format!("Could not bind DNS UDP: {e}"))?);
        let tcp = TcpListener::bind(ADDRESS).map_err(|e| format!("Could not bind DNS TCP: {e}"))?;
        // Each worker blocks on one upstream query, so a page that starts dozens
        // of lookups at once needs several workers and room to queue the rest.
        let (sender, receiver) = mpsc::sync_channel::<Job>(QUEUE);
        let receiver = Arc::new(Mutex::new(receiver));
        let stats = Arc::new(Stats::default());
        let last_error=Arc::new(Mutex::new(None::<Instant>));
        for _ in 0..WORKERS {
            let last_error=Arc::clone(&last_error);
            let receiver = Arc::clone(&receiver);
            let stats = Arc::clone(&stats);
            let selection=Arc::clone(&selection);
            std::thread::spawn(move || loop {
                let job = { receiver.lock().unwrap().recv() };
                let Ok(job) = job else { break; };
                stats.queries.fetch_add(1, Ordering::Relaxed);
                if job.created.elapsed() > MAX_WAIT {
                    stats.errors.fetch_add(1, Ordering::Relaxed);
                    job.reject(); continue;
                }
                let Some(chosen)=selection.read().unwrap().clone() else {job.reject(); continue;};
                let reply = match chosen.upstream.query(&job.query) {
                    Ok((reply, version)) => {
                        if version == 4 { stats.doq.fetch_add(1, Ordering::Relaxed); }
                        else if version == 3 { stats.h3.fetch_add(1, Ordering::Relaxed); }
                        else { stats.h2.fetch_add(1, Ordering::Relaxed); }
                        reply
                    }
                    Err(error) => {
                        let mut last=last_error.lock().unwrap();
                        if last.is_none_or(|time|time.elapsed()>=Duration::from_secs(5)){
                            eprintln!("Mustela VPN upstream DNS on {}: {error}",chosen.device);
                            *last=Some(Instant::now());
                        }
                        stats.errors.fetch_add(1, Ordering::Relaxed);
                        error_reply(&job.query, false)
                    }
                };
                if selection.read().unwrap().as_ref().is_some_and(|current|current.generation==chosen.generation) {
                    job.deliver(reply);
                } else {job.reject();}
            });
        }
        let tcp_sender = sender.clone();
        let connections = Arc::new(AtomicUsize::new(0));
        std::thread::spawn(move || {
            for connection in tcp.incoming() {
                let Ok(stream) = connection else { continue; };
                if connections.fetch_add(1, Ordering::Relaxed) >= 16 {
                    connections.fetch_sub(1, Ordering::Relaxed); continue;
                }
                let sender = tcp_sender.clone();
                let count = Arc::clone(&connections);
                std::thread::spawn(move || {
                    handle_tcp(stream, &sender);
                    count.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });
        std::thread::spawn(move || loop {
            let mut buffer = [0;4097];
            let Ok((size,address))=socket.recv_from(&mut buffer) else { break; };
            if question_end(&buffer[..size]).is_none() { continue; }
            let job = Job { query: buffer[..size].to_vec(), target: Target::Udp(Arc::clone(&socket), address), created: Instant::now() };
            match sender.try_send(job) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(job)) => job.reject(),
                Err(_) => break,
            }
        });
        Ok(Self {selection,generation:AtomicU64::new(0),stats})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn wire_header_and_servfail_are_validated() {
        let q = example_query();
        assert_eq!(question_end(&q), Some(q.len()));
        let r = error_reply(&q, false);
        assert_eq!(&r[..2], &q[..2]); assert_eq!(r[3] & 15, 2);
        assert_eq!(&r[6..12], &[0;6]);
        let t = error_reply(&q, true); assert_ne!(t[2] & 2, 0); assert_eq!(t[3] & 15, 0);
        let mut bad = q.clone(); bad[2] |= 0x80; assert!(question_end(&bad).is_none());
        assert!(question_end(&q[..15]).is_none());
        assert!(question_end(&vec![0;4097]).is_none());
    }
    #[test] fn a_vanished_client_does_not_stop_the_listener() {
        let listener = bind_udp("127.0.0.1:0").unwrap();
        listener.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let vanished = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        listener.send_to(b"reply", vanished).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.send_to(b"query", listener.local_addr().unwrap()).unwrap();
        assert_eq!(listener.recv_from(&mut [0;16]).unwrap(), (5, client.local_addr().unwrap()));
    }
    #[test] fn fallback_is_explicit_and_provider_scoped() {
        let doq=transport("adguard-doq").unwrap();
        assert_eq!((doq.resolver, doq.protocol, doq.fallback), (Some(Resolver::AdGuard), ProtocolKind::Doq, false));
        assert!(transport("adguard-doq-fallback").unwrap().fallback);
        assert!(transport("quad9-h3-fallback").unwrap().fallback);
        assert!(!valid_mode("quad9-udp"));
    }
    #[test]
    fn automatic_and_manual_modes_respect_protocol_support() {
        let automatic = transport("auto-doq-fallback").unwrap();
        assert_eq!((automatic.resolver, automatic.protocol, automatic.fallback), (None, ProtocolKind::Doq, true));
        assert!(valid_mode("cloudflare-h3-fallback"));
        assert!(!valid_mode("cloudflare-doq-fallback"));
        assert!(valid_mode("controld-doq"));
        assert!(!valid_mode("unknown-h3"));
    }
    #[test] fn edns_udp_budget_is_bounded() {
        let mut q = example_query();
        assert_eq!(udp_limit(&q, q.len()), 512);
        let end = q.len(); q[11] = 1;
        q.extend_from_slice(&[0,0,41,4,208,0,0,0,0,0,0]);
        assert_eq!(udp_limit(&q, end), 1232);
        q[end+3] = 255; q[end+4] = 255;
        assert_eq!(udp_limit(&q, end), 4096);
    }
}
