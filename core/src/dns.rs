//! Loopback-only DNS forwarder for systemd-resolved or the Windows DNS client.
use crate::dns_transport::{ProtocolKind, Upstream};
use crate::dns_wire::{error_reply, example_query, question_end, transport, udp_limit};
pub use crate::dns_wire::valid_mode;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{atomic::{AtomicU64, AtomicUsize, Ordering}, mpsc, Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

#[cfg(unix)]
pub const ADDRESS: &str = "127.0.0.2:5053";
// The Windows DNS client only queries port 53.
#[cfg(windows)]
pub const ADDRESS: &str = "127.0.0.2:53";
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
        let ipv6 = crate::openvpn::active().is_none();
        let upstream = Arc::new(Upstream::new(device, transport.provider == 1, ipv6, primary, transport.fallback));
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
}
