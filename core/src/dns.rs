//! Loopback-only DNS forwarder for systemd-resolved or the Windows DNS client.
use crate::dns_transport::{ProtocolKind, Upstream};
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
struct Transport { provider: i32, protocol: i32, fallback: bool }
fn transport(mode: &str) -> Option<Transport> {
    let (provider, protocol) = mode.split_once('-').unwrap_or(("quad9",mode));
    let provider = match provider {"quad9"=>0,"adguard"=>1,_=>return None};
    let (protocol, fallback) = match protocol {
        "h3"=>(0,false), "auto"|"h3-fallback"=>(0,true), "h2"=>(2,false),
        "doq"=>(3,false), "doq-fallback"=>(3,true), _=>return None,
    };
    Some(Transport {provider,protocol,fallback})
}
pub fn valid_mode(mode: &str) -> bool { transport(mode).is_some() }

fn example_query() -> Vec<u8> {
    vec![0x54,0x51,1,0,0,1,0,0,0,0,0,0,7,b'e',b'x',b'a',b'm',b'p',b'l',b'e',
         3,b'c',b'o',b'm',0,0,1,0,1]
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
    pub fn select(&self, device: &'static str, mode: &str) -> Result<(), String> {
        let transport=transport(mode).ok_or("Invalid DNS mode.")?;
        let generation=self.generation.fetch_add(1,Ordering::Relaxed)+1;
        let primary = match transport.protocol {
            3 => ProtocolKind::Doq,
            2 => ProtocolKind::H2,
            _ => ProtocolKind::H3,
        };
        // Over Proton Stealth every packet already crosses TCP, and QUIC's
        // handshake stalled there (HTTP/3 used its whole 2.3 s through a far
        // server). Start on HTTPS/2 with its full budget instead.
        let (primary, fallback) = if matches!(primary, ProtocolKind::H3) && crate::gota::over_stealth() {
            (ProtocolKind::H2, false)
        } else { (primary, transport.fallback) };
        let ipv6 = crate::openvpn::active().is_none();
        let upstream = Arc::new(Upstream::new(device, transport.provider == 1, ipv6, primary, fallback));
        *self.selection.write().unwrap()=Some(Selection {upstream,device,generation});
        Ok(())
    }
    pub fn probe(&self) -> Result<(), String> {
        let chosen = self.selection.read().unwrap().clone().ok_or("No encrypted DNS upstream is configured.")?;
        let query = example_query();
        let (reply, _) = chosen.upstream.query(&query)
            .map_err(|error| format!("Encrypted upstream on {} failed: {error}", chosen.device))?;
        if reply.len() < 12 || reply[..2] != query[..2] || reply[2] & 0x80 == 0 || reply[3] & 15 != 0 {
            let rcode=reply.get(3).map(|byte| byte & 15);
            return Err(match rcode {
                Some(5) => format!("Encrypted upstream on {} refused the DNS probe (REFUSED, rcode 5).", chosen.device),
                Some(2) => format!("Encrypted upstream on {} failed to resolve the DNS probe (SERVFAIL, rcode 2).", chosen.device),
                Some(code) if code != 0 => format!("Encrypted upstream on {} returned DNS rcode {code}.", chosen.device),
                _ => format!("Encrypted upstream on {} returned an invalid DNS probe response.", chosen.device),
            });
        }
        Ok(())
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
                        if last.map_or(true,|time|time.elapsed()>=Duration::from_secs(5)){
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
        assert_eq!((doq.provider,doq.protocol,doq.fallback),(1,3,false));
        assert!(transport("adguard-doq-fallback").unwrap().fallback);
        assert!(transport("quad9-h3-fallback").unwrap().fallback);
        assert!(!valid_mode("quad9-udp"));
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
