//! Encrypted DNS inside the tunnel.
//!
//! The desktop runs a loopback forwarder that the system resolver uses.
//! Android cannot point its resolver at an app's socket, so the tunnel
//! answers the queries Android sends to [`packet::DNS_V4`] itself. The
//! answers come from the desktop's own forwarder (core/src/dns/, without its
//! listener): the same resolvers, Automatic DNS and DoH3, DoQ and HTTP/2
//! upstreams, over sockets that Android routes through the tunnel. Answers
//! too large for UDP are truncated, and the client's retry over TCP is served
//! by tcp_dns.rs.
use crate::dns::{error_reply, question_end, udp_limit, Forwarder, UpstreamStatus};
use crate::packet::{self, Hit};
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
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
/// The name upstream sockets report; Android needs no device to bind them to.
const DEVICE: &str = crate::sys::TUNNEL_DEVICE;
/// Time for closed resolver connections to send their last packets.
const CLOSE_GRACE: Duration = Duration::from_millis(250);

struct Job { query: Vec<u8>, client: SocketAddrV4, tcp: bool, created: Instant }

pub(crate) struct Resolver {
    forwarder: Arc<Forwarder>,
    mode: String,
    sender: Mutex<Option<mpsc::SyncSender<Job>>>,
    sink: Arc<dyn Sink>,
    mtu: usize,
    ids: AtomicU16,
    tcp: crate::tcp_dns::Connections,
    stopped: Arc<AtomicBool>,
}

/// Set when Automatic DNS should look at its resolver: core/src/dns/ asks when it
/// stops answering or starts refusing queries, and `stop` when it ends.
static CHANGED: (Mutex<bool>, std::sync::Condvar) = (Mutex::new(false), std::sync::Condvar::new());

pub(crate) fn notify_change() {
    if let Ok(mut changed) = CHANGED.0.lock() { *changed = true; CHANGED.1.notify_all(); }
}

fn wait_for_change(limit: Duration) {
    let Ok(guard) = CHANGED.0.lock() else { std::thread::sleep(limit); return; };
    if let Ok((mut guard, _)) = CHANGED.1.wait_timeout_while(guard, limit, |changed| !*changed) { *guard = false; }
}

impl Resolver {
    /// Starts the workers for `mode`, such as "auto-auto" or
    /// "quad9-h3-fallback". No resolver answers until `select` has run.
    pub(crate) fn start(mode: &str, sink: Arc<dyn Sink>, mtu: usize) -> Result<Arc<Self>, String> {
        if !crate::dns::valid_mode(mode) { return Err("Invalid DNS mode.".into()); }
        let (sender, receiver) = mpsc::sync_channel::<Job>(QUEUE);
        let resolver = Arc::new(Self {
            forwarder: Arc::new(Forwarder::new()), mode: mode.to_owned(),
            sender: Mutex::new(Some(sender)), sink, mtu,
            ids: AtomicU16::new(1), tcp: Default::default(), stopped: Arc::new(AtomicBool::new(false)),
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

    /// Compares the eligible resolvers through the tunnel, as the desktop
    /// service does before it switches the system resolver, and keeps the
    /// first that answers. Then watches it: Automatic DNS compares again
    /// when its resolver stops answering (an outage, or it started refusing
    /// this exit).
    pub(crate) fn select(self: &Arc<Self>) -> Result<UpstreamStatus, String> {
        let status = self.forwarder.select(DEVICE, &self.mode)?;
        if self.stopped() {
            // `stop` ran meanwhile and cleared the resolver before this one was chosen.
            self.forwarder.clear();
            return Err("The tunnel closed.".into());
        }
        let resolver = Arc::downgrade(self);
        let stopped = Arc::clone(&self.stopped);
        let _ = std::thread::Builder::new().name("mustela-dns-health".into()).spawn(move || {
            let mut compared: Option<Instant> = None;
            while !stopped.load(Ordering::Acquire) {
                // Failed queries wake this, so an idle phone does not. The limit is only a safety net.
                wait_for_change(Duration::from_secs(600));
                let Some(resolver) = resolver.upgrade() else { break };
                if crate::controller::no_network() || !resolver.forwarder.stalled() || compared.is_some_and(|time| time.elapsed() < crate::dns::RESELECT_INTERVAL) { continue; }
                compared = Some(Instant::now());
                let name = |status: UpstreamStatus| status.resolver.unwrap_or("the same resolver");
                match resolver.forwarder.reselect(DEVICE, &resolver.mode) {
                    Ok((Some(refusing), status)) => crate::log::info(&format!(
                        "Automatic DNS: {refusing} kept refusing queries, now using {}.", name(status))),
                    Ok((None, status)) => crate::log::info(&format!(
                        "Automatic DNS: the resolver stopped answering, now using {}.", name(status))),
                    Err(error) => crate::log::warn(&format!("Automatic DNS found no resolver that answers: {error}")),
                }
            }
        });
        Ok(status)
    }

    /// The resolver answering now and the protocol it uses.
    pub(crate) fn status(&self) -> Option<UpstreamStatus> { self.forwarder.status() }

    /// Queries answered and failed so far.
    pub(crate) fn counts(&self) -> (u64, u64) { self.forwarder.counts() }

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

    pub(crate) fn stopped(&self) -> bool { self.stopped.load(Ordering::Acquire) }

    /// Queues a query for the workers, or answers SERVFAIL when they are behind
    /// or the phone has no network: waiting queries would delay the first ones after it returns.
    fn submit(&self, job: Job) {
        if crate::controller::no_network() { return self.deliver(&job, &error_reply(&job.query, false)); }
        let sent = self.sender.lock().ok().and_then(|sender| sender.as_ref().map(|sender| sender.try_send(job)));
        if let Some(Err(mpsc::TrySendError::Full(job) | mpsc::TrySendError::Disconnected(job))) = sent {
            self.deliver(&job, &error_reply(&job.query, false));
        }
    }

    fn answer(&self, job: Job) {
        // None: the query waited too long, or the resolver changed meanwhile.
        let reply = crate::tailnet::answer(&job.query).unwrap_or_else(|| self.forwarder.answer(&job.query, job.created).unwrap_or_else(|| error_reply(&job.query, false)));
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

    /// Stops answering. Queued queries are dropped; the workers exit. The
    /// engines call this while the tunnel is still up, so the resolver
    /// connections it closes send their last packets through the tunnel:
    /// it waits a moment for them.
    pub(crate) fn stop(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) { return; }
        notify_change();
        if let Ok(mut sender) = self.sender.lock() { *sender = None; }
        self.forwarder.clear();
        self.tcp.clear();
        self.sink.close();
        std::thread::sleep(CLOSE_GRACE);
    }
}

impl Drop for Resolver {
    fn drop(&mut self) { self.stop(); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::example_query;

    #[derive(Default)]
    struct Collect(Mutex<Vec<Vec<u8>>>);
    impl Sink for Collect {
        fn send(&self, packet: &[u8]) { self.0.lock().unwrap().push(packet.to_vec()); }
    }

    #[test]
    fn consumes_resolver_traffic_and_answers_errors_without_a_network() {
        let sink = Arc::new(Collect::default());
        let resolver = Resolver::start("quad9-h3", sink.clone(), 1280).unwrap();
        let mut ordinary = crate::packet::tests::udp_query("10.0.0.2:5000".parse().unwrap(), 53, b"x");
        ordinary[19] = 1;
        assert!(!resolver.intercept(&ordinary));
        // With no resolver selected, a query gets SERVFAIL rather than silence.
        let query = crate::packet::tests::udp_query("10.0.0.2:5000".parse().unwrap(), 53, &example_query());
        assert!(resolver.intercept(&query));
        let deadline = Instant::now() + Duration::from_secs(2);
        while sink.0.lock().unwrap().is_empty() && Instant::now() < deadline { std::thread::sleep(Duration::from_millis(10)); }
        let replies = sink.0.lock().unwrap().clone();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0][28 + 3] & 15, 2, "SERVFAIL");
        // A stopped resolver drops queries but still consumes them.
        resolver.stop();
        assert!(resolver.intercept(&query));
        assert!(Resolver::start("quad9-udp", sink, 1280).is_err());
    }

    #[test]
    fn oversized_answers_are_truncated_for_the_client() {
        let sink = Arc::new(Collect::default());
        let resolver = Resolver::start("adguard-doq", sink.clone(), 1280).unwrap();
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
