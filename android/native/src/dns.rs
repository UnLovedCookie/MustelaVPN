//! Encrypted DNS inside the tunnel.
//!
//! The desktop runs a loopback forwarder that the system resolver uses.
//! Android cannot point its resolver at an app's socket, so the tunnel
//! answers the queries Android sends to [`packet::DNS_V4`] itself. Answers
//! come from the same DoH3, DoQ and HTTP/2 upstreams as on the desktop, over
//! sockets that Android routes through the tunnel. Answers too large for UDP
//! are truncated, and the client's retry over TCP is served by tcp_dns.rs.
use crate::dns_transport::{ProtocolKind, Upstream};
use crate::dns_wire::{error_reply, example_query, question_end, transport, udp_limit};
use crate::packet::{self, Hit};
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

/// Where reply packets go: the VPN interface, as if they came from the tunnel.
pub(crate) trait Sink: Send + Sync {
    fn send(&self, packet: &[u8]);
    /// Releases the interface. Later replies are dropped.
    fn close(&self) {}
}

/// Queries wait in a bounded queue for a pool of workers, as on the desktop.
const WORKERS: usize = 16;
const QUEUE: usize = 256;
/// A query that waited longer is answered with an error: the client has
/// given up or retried.
const MAX_WAIT: Duration = Duration::from_secs(2);

struct Job { query: Vec<u8>, client: SocketAddrV4, tcp: bool, created: Instant }

#[derive(Default)]
pub(crate) struct Stats { pub(crate) queries: AtomicU64, pub(crate) errors: AtomicU64 }

pub(crate) struct Resolver {
    upstream: Arc<Upstream>,
    sender: Mutex<Option<mpsc::SyncSender<Job>>>,
    sink: Arc<dyn Sink>,
    mtu: usize,
    ids: AtomicU16,
    tcp: crate::tcp_dns::Connections,
    pub(crate) stats: Arc<Stats>,
}

impl Resolver {
    /// Starts the workers for `mode`, such as "quad9-h3-fallback". `ipv6`
    /// says whether the tunnel carries IPv6, so the upstream may use it.
    pub(crate) fn start(mode: &str, ipv6: bool, sink: Arc<dyn Sink>, mtu: usize) -> Result<Arc<Self>, String> {
        let choice = transport(mode).ok_or("Invalid DNS mode.")?;
        let primary = match choice.protocol { 3 => ProtocolKind::Doq, 2 => ProtocolKind::H2, _ => ProtocolKind::H3 };
        let upstream = Arc::new(Upstream::new("tun", choice.provider == 1, ipv6, primary, choice.fallback));
        let (sender, receiver) = mpsc::sync_channel::<Job>(QUEUE);
        let resolver = Arc::new(Self {
            upstream, sender: Mutex::new(Some(sender)), sink, mtu,
            ids: AtomicU16::new(1), tcp: Default::default(), stats: Arc::new(Stats::default()),
        });
        let receiver = Arc::new(Mutex::new(receiver));
        for index in 0..WORKERS {
            let receiver = Arc::clone(&receiver);
            // Workers hold a weak reference, so a stopped resolver is freed.
            let resolver = Arc::downgrade(&resolver);
            std::thread::Builder::new().name(format!("mustela-dns-{index}")).spawn(move || loop {
                let job = match receiver.lock() { Ok(receiver) => receiver.recv(), Err(_) => break };
                let Ok(job) = job else { break };
                let Some(resolver) = resolver.upgrade() else { break };
                resolver.answer(job);
            }).map_err(|error| error.to_string())?;
        }
        Ok(resolver)
    }

    /// Handles a packet read from the VPN interface. True when it was for the
    /// resolver: it is then answered or dropped and must not be forwarded.
    pub(crate) fn intercept(&self, packet: &[u8]) -> bool {
        match packet::classify(packet) {
            None => false,
            Some(Hit::Drop) => true,
            Some(Hit::Reset(reply)) => { self.sink.send(&reply); true }
            Some(Hit::Query { client, query }) => {
                if question_end(query).is_some() { self.submit(Job { query: query.to_vec(), client, tcp: false, created: Instant::now() }); }
                true
            }
            Some(Hit::Tcp { client, segment }) => {
                if self.stopped() { return true; }
                let output = self.tcp.segment(client, segment, self.mtu);
                for packet in &output.packets { self.sink.send(packet); }
                for query in output.queries {
                    if question_end(&query).is_some() {
                        self.submit(Job { query, client, tcp: true, created: Instant::now() });
                    } else {
                        // A malformed query still gets its turn, so the
                        // connection can close once everything is answered.
                        for packet in self.tcp.respond(client, &[]) { self.sink.send(&packet); }
                    }
                }
                true
            }
        }
    }

    fn stopped(&self) -> bool { self.sender.lock().map_or(true, |sender| sender.is_none()) }

    /// Queues a query for the workers, or answers SERVFAIL when they are behind.
    fn submit(&self, job: Job) {
        let sent = self.sender.lock().ok().and_then(|sender| sender.as_ref().map(|sender| sender.try_send(job)));
        if let Some(Err(mpsc::TrySendError::Full(job) | mpsc::TrySendError::Disconnected(job))) = sent {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            self.deliver(&job, &error_reply(&job.query, false));
        }
    }

    fn answer(&self, job: Job) {
        self.stats.queries.fetch_add(1, Ordering::Relaxed);
        if job.created.elapsed() > MAX_WAIT {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            return self.deliver(&job, &error_reply(&job.query, false));
        }
        let reply = match self.upstream.query(&job.query) {
            Ok((reply, _)) => reply,
            Err(error) => {
                if self.stats.errors.fetch_add(1, Ordering::Relaxed).is_multiple_of(50) {
                    crate::log::warn(&format!("Encrypted DNS upstream: {error}"));
                }
                error_reply(&job.query, false)
            }
        };
        if self.stopped() { return; }
        self.deliver(&job, &reply);
    }

    fn deliver(&self, job: &Job, reply: &[u8]) {
        if job.tcp {
            // Over TCP an answer may use the whole 64 KiB a message can hold.
            for packet in self.tcp.respond(job.client, reply) { self.sink.send(&packet); }
            return;
        }
        let Some(end) = question_end(&job.query) else { return };
        let truncated;
        // Larger answers are truncated, and the client asks again over TCP.
        let reply = if reply.len() > udp_limit(&job.query, end).min(packet::MAX_REPLY) {
            truncated = error_reply(&job.query, true);
            &truncated[..]
        } else { reply };
        if reply.is_empty() { return; }
        let id = self.ids.fetch_add(1, Ordering::Relaxed);
        for packet in packet::udp_reply(job.client, reply, self.mtu, id) { self.sink.send(&packet); }
    }

    /// Resolves a fixed name through the upstream, as the desktop service
    /// does before it switches the system resolver.
    pub(crate) fn probe(&self) -> Result<(), String> {
        let query = example_query();
        let (reply, _) = self.upstream.query(&query).map_err(|error| format!("Encrypted DNS upstream failed: {error}"))?;
        if reply.len() < 12 || reply[..2] != query[..2] || reply[2] & 0x80 == 0 || reply[3] & 15 != 0 {
            return Err(match reply.get(3).map(|byte| byte & 15) {
                Some(5) => "Encrypted DNS refused the probe through this exit (REFUSED, rcode 5).".into(),
                Some(code) if code != 0 => format!("Encrypted DNS returned rcode {code} for the probe."),
                _ => "Encrypted DNS returned an invalid probe response.".into(),
            });
        }
        Ok(())
    }

    /// Stops answering. Queued queries are dropped; the workers exit.
    pub(crate) fn stop(&self) {
        if let Ok(mut sender) = self.sender.lock() { *sender = None; }
        self.tcp.clear();
        self.sink.close();
    }
}

impl Drop for Resolver {
    fn drop(&mut self) { self.stop(); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Collect(Mutex<Vec<Vec<u8>>>);
    impl Sink for Collect {
        fn send(&self, packet: &[u8]) { self.0.lock().unwrap().push(packet.to_vec()); }
    }

    #[test]
    fn consumes_resolver_traffic_and_answers_errors_without_a_network() {
        let sink = Arc::new(Collect::default());
        let resolver = Resolver::start("quad9-h3", true, sink.clone(), 1280).unwrap();
        let ordinary = crate::packet::tests::udp_query("10.0.0.2:5000".parse().unwrap(), 53, b"x");
        let mut ordinary = ordinary;
        ordinary[19] = 1;
        assert!(!resolver.intercept(&ordinary));
        // A stopped resolver drops queries but still consumes them.
        resolver.stop();
        let query = crate::packet::tests::udp_query("10.0.0.2:5000".parse().unwrap(), 53, &example_query());
        assert!(resolver.intercept(&query));
        assert!(Resolver::start("quad9-udp", true, sink, 1280).is_err());
    }

    #[test]
    fn oversized_answers_are_truncated_for_the_client() {
        let sink = Arc::new(Collect::default());
        let resolver = Resolver::start("adguard-doq", false, sink.clone(), 1280).unwrap();
        let job = Job { query: example_query(), client: "10.0.0.2:5000".parse().unwrap(), tcp: false, created: Instant::now() };
        let mut large = example_query();
        large[2] |= 0x80;
        large.resize(600, 0);
        resolver.deliver(&job, &large);
        let packets = sink.0.lock().unwrap();
        assert_eq!(packets.len(), 1);
        let dns = &packets[0][28..];
        assert_ne!(dns[2] & 2, 0, "the client must retry over TCP or with a larger buffer");
        assert_eq!(&dns[..2], &job.query[..2]);
    }
}
