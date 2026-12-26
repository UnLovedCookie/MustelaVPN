//! Loopback-only DNS forwarder for systemd-resolved or the Windows DNS client.
pub(crate) mod dnscrypt;
pub(crate) mod transport;
use crate::dns::transport::{ProtocolKind, Resolver, Upstream, RESOLVERS};
use tokio_util::sync::CancellationToken;
use futures::{stream::FuturesUnordered, StreamExt};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::{atomic::{AtomicU32, AtomicU64, Ordering}, mpsc, Arc, Mutex, RwLock};
// Only the desktop's local listeners use these; Android answers from the tun.
#[cfg(not(target_os = "android"))]
use std::{net::TcpListener, sync::atomic::AtomicUsize};
use std::time::{Duration, Instant};

#[cfg(unix)]
pub const ADDRESS: &str = "127.0.0.2:5053";
// The Windows DNS client only queries port 53.
#[cfg(windows)]
pub const ADDRESS: &str = "127.0.0.2:53";
#[derive(Clone, Copy, PartialEq, Eq)]
enum AutomaticConfiguration { Any, Ads, Malware, Unfiltered }

impl AutomaticConfiguration {
    const OPTIONS: [(&'static str, &'static str, Self); 4] = [
        ("auto", "Automatic", Self::Any),
        ("auto_ads", "Ad Blocking", Self::Ads),
        ("auto_malware", "Malware Filtering", Self::Malware),
        ("auto_unfiltered", "Unfiltered", Self::Unfiltered),
    ];

    fn includes(self, resolver: &Resolver) -> bool {
        let configuration = match resolver.id {
            "adguard" | "controld_ads" => Self::Ads,
            "quad9" | "controld_malware" | "cloudflare_malware" => Self::Malware,
            "quad9_unfiltered" | "adguard_unfiltered" | "controld" | "cloudflare" => Self::Unfiltered,
            // Specialized presets require an explicit configuration.
            _ => return false,
        };
        self == Self::Any || self == configuration
    }
}

#[derive(Clone, Copy)]
enum ResolverChoice {
    Automatic(AutomaticConfiguration),
    Fixed(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProtocolChoice {
    /// Benchmark every protocol the resolvers support and keep the fastest.
    Automatic,
    /// One protocol. With `true`, HTTP/2 takes over when it stops working
    /// (the "DoQ with fallback" setting of older builds).
    Fixed(ProtocolKind, bool),
}

struct Transport {
    resolver: ResolverChoice,
    protocol: ProtocolChoice,
}

impl Transport {
    fn compatible(&self, resolver: &Resolver) -> bool {
        let selected = match self.resolver {
            ResolverChoice::Automatic(configuration) => configuration.includes(resolver),
            ResolverChoice::Fixed(id) => resolver.id == id,
        };
        selected && match self.protocol {
            ProtocolChoice::Automatic => true,
            ProtocolChoice::Fixed(protocol, _) => resolver.supports(protocol),
        }
    }
}

fn transport(mode: &str) -> Option<Transport> {
    let (id, kind) = match mode {
        "h3" | "auto" | "h3-fallback" | "h2" | "doq" | "doq-fallback" => ("quad9", mode),
        _ => mode.split_once('-')?,
    };
    let protocol = match kind {
        // DoH3 with fallback was the Automatic protocol before it benchmarked.
        "auto" | "h3-fallback" => ProtocolChoice::Automatic,
        "doq-fallback" => ProtocolChoice::Fixed(ProtocolKind::Doq, true),
        other => ProtocolChoice::Fixed(ProtocolKind::from_id(other)?, false),
    };
    let automatic = AutomaticConfiguration::OPTIONS.into_iter().find(|(key, _, _)| *key == id);
    let resolver = if let Some((_, _, configuration)) = automatic {
        ResolverChoice::Automatic(configuration)
    } else {
        let resolver = RESOLVERS.iter().find(|entry| entry.id == id)?;
        if let ProtocolChoice::Fixed(protocol, _) = protocol { if !resolver.supports(protocol) { return None; } }
        ResolverChoice::Fixed(resolver.id)
    };
    Some(Transport { resolver, protocol })
}

fn provider_of(resolver: &str) -> &str { resolver.split_once('_').map_or(resolver, |(provider, _)| provider) }

/// The (resolver, protocol) pairs to benchmark. Configurations of one
/// provider share its servers, so only the first eligible one of each
/// provider is timed. Through Proton Stealth (a TCP tunnel) the Automatic
/// protocol only considers TCP protocols: QUIC handshakes stall over TCP.
/// `protocol` is the chosen one, or Automatic once that one got no answer.
fn candidates(transport: &Transport, protocol: ProtocolChoice, excluded: &[&str], over_stealth: bool) -> Vec<(Resolver, ProtocolKind)> {
    let mut providers = Vec::new();
    let mut pairs = Vec::new();
    for resolver in RESOLVERS.iter().filter(|resolver| transport.compatible(resolver)) {
        let provider = resolver.provider();
        if providers.contains(&provider) || excluded.iter().any(|id| provider_of(id) == provider) { continue; }
        providers.push(provider);
        match protocol {
            ProtocolChoice::Fixed(protocol, _) => pairs.push((*resolver, protocol)),
            ProtocolChoice::Automatic => pairs.extend(ProtocolKind::ALL.into_iter()
                .filter(|protocol| resolver.supports(*protocol) && !(over_stealth && protocol.udp()))
                .map(|protocol| (*resolver, protocol))),
        }
    }
    pairs
}

/// Queries each benchmarked pair answers after its first one. The first
/// answer includes the handshake; these show the round trip every later
/// lookup pays on the pooled connection.
const WARM_QUERIES: usize = 3;
const WARM_LIMIT: Duration = Duration::from_millis(1000);
/// How long the benchmark may take before the fastest finished pair wins.
/// DNS already works on the first pair to answer while it runs.
const BENCHMARK_BUDGET: Duration = Duration::from_secs(4);

/// A pair's benchmark score in milliseconds: the median round trip on the
/// warm connection, plus a tenth of the handshake (paid again only when an
/// idle connection is reopened). None if no warm query answered.
fn score(setup: Duration, warm: &mut [Duration]) -> Option<f64> {
    if warm.is_empty() { return None; }
    warm.sort();
    Some(warm[warm.len() / 2].as_secs_f64() * 1000.0 + setup.as_secs_f64() * 100.0)
}

enum Event {
    Answered(Arc<Upstream>),
    Failed(String),
}

/// The protocol to fall back to when the chosen one stops working: the
/// fastest of the other kind (UDP or TCP) measured for the same resolver.
/// Without one, DoH2, or DoT for DoH2 itself (another port, so it still
/// helps when one is blocked).
fn alternate_for(primary: &Upstream, measured: &[(Arc<Upstream>, f64)]) -> Option<ProtocolKind> {
    measured.iter()
        .filter(|(upstream, _)| upstream.resolver().id == primary.resolver().id && upstream.primary().udp() != primary.primary().udp())
        .min_by(|a, b| a.1.total_cmp(&b.1)).map(|(upstream, _)| upstream.primary())
        .or(Some(if primary.primary() == ProtocolKind::H2 { ProtocolKind::Dot } else { ProtocolKind::H2 }))
}

/// DNS configurations in display order, with each provider's default first.
pub fn dns_configurations(provider: &str) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
    AutomaticConfiguration::OPTIONS.into_iter().filter(move |_| provider == "auto").map(|(id, label, _)| (id, label))
        .chain(RESOLVERS.iter().filter(move |resolver| resolver.provider() == provider)
            .map(|resolver| (resolver.id, resolver.label)))
}

pub fn valid_mode(mode: &str) -> bool { transport(mode).is_some() }

/// The DNS mode for a filtering configuration and a protocol choice. Where the
/// resolver does not offer that protocol, Automatic picks one it does.
pub fn offered_mode(configuration: &str, protocol: &str) -> String {
    if configuration == "default" { return configuration.into(); }
    let mode = format!("{configuration}-{protocol}");
    if valid_mode(&mode) { mode } else { format!("{configuration}-auto") }
}

pub(crate) fn valid_status_resolver(mode: &str, winner: Option<&str>) -> bool {
    let Some(transport) = transport(mode) else { return false; };
    match (transport.resolver, winner) {
        (ResolverChoice::Automatic(_), Some(winner)) => RESOLVERS.iter().any(|resolver| {
            resolver.id == winner && transport.compatible(resolver)
        }),
        (ResolverChoice::Fixed(_), None) => true,
        _ => false,
    }
}

pub(crate) fn example_query() -> Vec<u8> {
    vec![0x54,0x51,1,0,0,1,0,0,0,0,0,0,7,b'e',b'x',b'a',b'm',b'p',b'l',b'e',
         3,b'c',b'o',b'm',0,0,1,0,1]
}
pub(crate) fn check_probe(reply: &[u8], query: &[u8]) -> Result<(), String> {
    let end = query.len();
    if end < 12 || reply.len() < end || reply[..2] != query[..2] || reply[2] & 0xfa != 0x80
        || reply[4..6] != [0, 1] || reply[12..end] != query[12..]
    {
        return Err("Invalid or truncated DNS probe response.".into());
    }
    let rcode = reply[3] & 15;
    if rcode != 0 { return Err(format!("DNS probe returned rcode {rcode}.")); }
    if reply[6..8] == [0, 0] { return Err("DNS probe returned no answer.".into()); }
    let complete_answer = skip_name(reply, end)
        .and_then(|record| u16_at(reply, record + 8).map(|length| record + 10 + length))
        .is_some_and(|end| end <= reply.len());
    if !complete_answer { return Err("Incomplete DNS probe answer.".into()); }
    Ok(())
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
pub(crate) fn question_end(query: &[u8]) -> Option<usize> {
    if query.len() < 12 || query.len() > 4096 || query[2] & 0xf8 != 0 ||
        u16_at(query, 4)? != 1 || u16_at(query, 6)? != 0 || u16_at(query, 8)? != 0 ||
        u16_at(query, 10)? > 1 { return None; }
    let end = skip_name(query, 12)?.checked_add(4)?;
    if end > query.len() { None } else { Some(end) }
}
pub(crate) fn udp_limit(query: &[u8], end: usize) -> usize {
    if u16_at(query, 10) == Some(1) {
        if let Some(rr) = skip_name(query, end) {
            if u16_at(query, rr) == Some(41) {
                return u16_at(query, rr+2).unwrap_or(512).clamp(512, 4096);
            }
        }
    }
    512
}
pub(crate) fn error_reply(query: &[u8], truncated: bool) -> Vec<u8> {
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
struct Stats { queries: AtomicU64, h3: AtomicU64, h2: AtomicU64, dot: AtomicU64, doq: AtomicU64, dnscrypt: AtomicU64, errors: AtomicU64 }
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
const NO_CANDIDATES: &str = "No eligible encrypted DNS resolver.";
/// How long a refused query waits for Automatic DNS to switch resolvers.
const REFUSAL_RETRY: Duration = Duration::from_millis(1500);
/// A refused query gives up early if the resolver has not refused enough
/// queries by then to be replaced: a single refusal is that name's answer.
const REFUSAL_SETTLE: Duration = Duration::from_millis(300);

/// Waits for the service to replace a refusing Automatic DNS resolver on the
/// same connection, and returns the new selection.
fn replacement(selection: &RwLock<Option<Selection>>, chosen: &Selection) -> Option<Selection> {
    chosen.automatic_resolver?;
    let start = Instant::now();
    let mut notified = false;
    while start.elapsed() < REFUSAL_RETRY {
        let refusing = chosen.health.refusing();
        if refusing && !notified {
            // Wake the service loop so the comparison starts now.
            crate::routing_service::notify_change();
            notified = true;
        }
        if !refusing && start.elapsed() >= REFUSAL_SETTLE { return None; }
        match selection.read().unwrap().as_ref() {
            Some(current) if current.generation != chosen.generation => return None,
            Some(current) if !Arc::ptr_eq(&current.upstream, &chosen.upstream) => return Some(current.clone()),
            Some(_) => {}
            None => return None,
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    None
}
const WORKERS: usize = 16;
const QUEUE: usize = 256;
/// A query that waited longer is dropped: the client has given up or retried.
const MAX_WAIT: Duration = Duration::from_secs(2);
/// Failed upstream queries in a row (timeouts, refused, no connection) before
/// Automatic DNS compares resolvers again. An answer, SERVFAIL included,
/// resets the count, so one broken domain never triggers it.
const STALL_FAILURES: u32 = 4;
/// And how long the selection must have gone without any answer.
const STALL_TIME: Duration = Duration::from_secs(5);
/// Refused queries (HTTP 403/429, DNS REFUSED) within `REFUSAL_WINDOW` that
/// make Automatic DNS drop the resolver for the rest of the connection: it is
/// rate-limiting or blocking this VPN exit, as happens on shared exits.
const REFUSAL_LIMIT: u32 = 5;
const REFUSAL_WINDOW: Duration = Duration::from_secs(10);
/// Time between comparisons while no resolver answers.
pub(crate) const RESELECT_INTERVAL: Duration = Duration::from_secs(20);

/// Whether the selected resolver still answers.
struct Health { failures: AtomicU32, last_answer: Mutex<Instant>, refusals: Mutex<(Instant, u32)> }

impl Health {
    fn new() -> Self {
        Self { failures: AtomicU32::new(0), last_answer: Mutex::new(Instant::now()), refusals: Mutex::new((Instant::now(), 0)) }
    }
    fn refused(&self) {
        let mut refusals = self.refusals.lock().unwrap();
        if refusals.0.elapsed() >= REFUSAL_WINDOW { *refusals = (Instant::now(), 0); }
        refusals.1 += 1;
    }
    fn refusing(&self) -> bool {
        let refusals = self.refusals.lock().unwrap();
        refusals.1 >= REFUSAL_LIMIT && refusals.0.elapsed() < REFUSAL_WINDOW
    }
    fn answered(&self) {
        self.failures.store(0, Ordering::Relaxed);
        *self.last_answer.lock().unwrap() = Instant::now();
    }
    /// Wakes the loop that compares resolvers once this one counts as stalled.
    fn failed(&self) {
        self.failures.fetch_add(1, Ordering::Relaxed);
        if self.stalled() { crate::routing_service::notify_change(); }
    }
    fn stalled(&self) -> bool {
        self.failures.load(Ordering::Relaxed) >= STALL_FAILURES && self.last_answer.lock().unwrap().elapsed() >= STALL_TIME
    }
}

#[derive(Clone)]
struct Selection {
    upstream: Arc<Upstream>,
    device: &'static str,
    generation: u64,
    automatic_resolver: Option<&'static str>,
    health: Arc<Health>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct UpstreamStatus {
    pub resolver: Option<&'static str>,
    pub protocol: &'static str,
}

impl Selection {
    fn status(&self) -> UpstreamStatus {
        UpstreamStatus { resolver: self.automatic_resolver, protocol: self.upstream.active_protocol().id() }
    }
}
pub struct Forwarder {
    selection: Arc<RwLock<Option<Selection>>>,
    /// Resolvers Automatic DNS stopped using on this connection because
    /// they refused its queries.
    excluded: Mutex<Vec<&'static str>>,
    generation: AtomicU64,
    /// Ends the comparison under way, which goes on after its first answer.
    comparing: Mutex<CancellationToken>,
    stats: Arc<Stats>,
    last_error: Arc<Mutex<Option<Instant>>>,
}
impl Forwarder {
    pub fn report_stats(&self, previous: &mut u64) {
        let current = self.stats.queries.load(Ordering::Relaxed);
        if current == *previous { return; }
        *previous = current;
        eprintln!("Mustela VPN DNS: {current} queries, {} DoH3, {} DoH2, {} DoT, {} DoQ, {} DNSCrypt, {} errors",
            self.stats.h3.load(Ordering::Relaxed), self.stats.h2.load(Ordering::Relaxed),
            self.stats.dot.load(Ordering::Relaxed), self.stats.doq.load(Ordering::Relaxed),
            self.stats.dnscrypt.load(Ordering::Relaxed), self.stats.errors.load(Ordering::Relaxed));
    }
    /// Probes each eligible resolver through the tunnel, then installs the
    /// winner with its warmed connection pool.
    pub(crate) fn select(&self, device: &'static str, mode: &str) -> Result<UpstreamStatus, String> {
        self.excluded.lock().unwrap().clear();
        let generation = self.generation.fetch_add(1, Ordering::Relaxed) + 1;
        self.select_from(device, mode, &[], generation, crate::openvpn::active().is_none())
    }

    /// Compares resolvers again for a stalled Automatic DNS selection. A
    /// resolver that kept refusing is left out for the rest of the connection,
    /// unless no other one is eligible.
    /// Returns the resolver it dropped for refusing, if any, and the new pick.
    pub(crate) fn reselect(&self, device: &'static str, mode: &str) -> Result<(Option<&'static str>, UpstreamStatus), String> {
        let refusing = self.selection.read().unwrap().as_ref()
            .filter(|selected| selected.health.refusing()).and_then(|selected| selected.automatic_resolver);
        // Same connection: answers from the previous resolver still count.
        let generation = self.generation.load(Ordering::Relaxed);
        let mut excluded = self.excluded.lock().unwrap().clone();
        if let Some(resolver) = refusing {
            if !excluded.contains(&resolver) { excluded.push(resolver); }
        }
        let ipv6 = crate::openvpn::active().is_none();
        let result = match self.select_from(device, mode, &excluded, generation, ipv6) {
            Err(error) if error == NO_CANDIDATES => { excluded.clear(); self.select_from(device, mode, &[], generation, ipv6) }
            result => result,
        };
        *self.excluded.lock().unwrap() = excluded;
        result.map(|status| (refusing, status))
    }

    /// Compares the pairs `mode` allows (see `compare`). Some VPN servers block one
    /// protocol, as Windscribe's do DoH3. A chosen protocol that gets no answer gives
    /// way to the same resolvers' other encrypted ones, instead of ending the connection.
    fn select_from(&self, device: &'static str, mode: &str, excluded: &[&str], generation: u64, ipv6: bool) -> Result<UpstreamStatus, String> {
        let transport = transport(mode).ok_or("Invalid DNS mode.")?;
        let result = self.compare(device, &transport, transport.protocol, excluded, generation, ipv6);
        let Err(error) = &result else { return result };
        // A cancelled comparison means the tunnel closed.
        let closed = self.comparing.lock().unwrap().is_cancelled();
        if closed || error == NO_CANDIDATES || transport.protocol == ProtocolChoice::Automatic { return result; }
        crate::diagnostic("WARN", &format!("{}. Trying the other encrypted DNS protocols.", error.trim_end_matches('.')));
        self.compare(device, &transport, ProtocolChoice::Automatic, excluded, generation, ipv6)
    }

    /// Benchmarks the eligible (resolver, protocol) pairs through the tunnel.
    /// The first pair to answer is installed at once, so DNS works while the
    /// rest are timed; the fastest pair then replaces it, keeping its warmed
    /// connection, unless the selection changed in the meantime.
    /// `ipv6`: whether the tunnel carries IPv6 (OpenVPN tunnels here do not).
    fn compare(&self, device: &'static str, transport: &Transport, protocol: ProtocolChoice, excluded: &[&str], generation: u64, ipv6: bool) -> Result<UpstreamStatus, String> {
        let pairs = candidates(transport, protocol, excluded, crate::gota::over_stealth());
        if pairs.is_empty() { return Err(NO_CANDIDATES.into()); }
        let automatic = matches!(transport.resolver, ResolverChoice::Automatic(_));
        let benchmark = pairs.len() > 1;
        let runtime = crate::control_http::runtime()?;
        let (sender, events) = std::sync::mpsc::channel();
        let (installed, wait_installed) = std::sync::mpsc::channel::<Arc<Upstream>>();
        let selection = Arc::clone(&self.selection);
        // A single protocol with HTTP/2 fallback hedges its first query too.
        let fixed_fallback = matches!(protocol, ProtocolChoice::Fixed(_, true)).then_some(ProtocolKind::H2);
        let ended = CancellationToken::new();
        std::mem::replace(&mut *self.comparing.lock().unwrap(), ended.clone()).cancel();
        std::thread::spawn(move || {
            let deadline = tokio::time::Instant::now() + if benchmark { BENCHMARK_BUDGET } else { Duration::from_secs(10) };
            let mut measured: Vec<(Arc<Upstream>, f64)> = Vec::new();
            runtime.block_on(async {
                let mut pending: FuturesUnordered<_> = pairs.into_iter().map(|(resolver, protocol)| {
                    let sender = sender.clone();
                    async move {
                        let upstream = Arc::new(Upstream::new(device, resolver, ipv6, protocol, fixed_fallback));
                        let query = example_query();
                        let start = Instant::now();
                        if let Err(error) = upstream.probe(&query).await {
                            let _ = sender.send(Event::Failed(format!("{} over {}: {error}", resolver.id, protocol.id())));
                            return None;
                        }
                        let setup = start.elapsed();
                        let _ = sender.send(Event::Answered(Arc::clone(&upstream)));
                        if !benchmark { return None; }
                        let mut warm = Vec::new();
                        for _ in 0..WARM_QUERIES {
                            let start = Instant::now();
                            if matches!(tokio::time::timeout(WARM_LIMIT, upstream.probe(&query)).await, Ok(Ok(()))) { warm.push(start.elapsed()); }
                        }
                        score(setup, &mut warm).map(|score| (upstream, score))
                    }
                }).collect();
                drop(sender);
                let _ = tokio::time::timeout_at(deadline, ended.run_until_cancelled(async {
                    while let Some(result) = pending.next().await { measured.extend(result); }
                })).await;
            });
            // Unfinished pairs were dropped with their connections.
            let Ok(first) = wait_installed.recv() else { return };
            measured.sort_by(|a, b| a.1.total_cmp(&b.1));
            let Some((best, _)) = measured.first() else { return };
            let summary = measured.iter().map(|(upstream, score)| format!("{} {} {score:.0} ms",
                upstream.resolver().id, upstream.primary().id())).collect::<Vec<_>>().join(", ");
            let mut current = selection.write().unwrap();
            let unchanged = current.as_ref().is_some_and(|current| current.generation == generation && Arc::ptr_eq(&current.upstream, &first));
            if !unchanged { return; }
            if !Arc::ptr_eq(best, &first) {
                if protocol == ProtocolChoice::Automatic { best.set_alternate(alternate_for(best, &measured)); }
                *current = Some(Selection {
                    upstream: Arc::clone(best),
                    device,
                    generation,
                    automatic_resolver: automatic.then_some(best.resolver().id),
                    health: Arc::new(Health::new()),
                });
            }
            drop(current);
            eprintln!("Mustela VPN DNS benchmark on {device}: {summary}; using {} over {}", best.resolver().id, best.primary().id());
        });
        let mut errors = Vec::new();
        let first = loop {
            match events.recv() {
                Ok(Event::Answered(upstream)) => break upstream,
                Ok(Event::Failed(error)) => errors.push(error),
                Err(_) => return Err(format!("Encrypted DNS probe on {device} failed: {}", errors.join("; "))),
            }
        };
        let alternate = match protocol {
            ProtocolChoice::Automatic => alternate_for(&first, &[]),
            ProtocolChoice::Fixed(_, fallback) => fallback.then_some(ProtocolKind::H2),
        };
        first.set_alternate(alternate);
        let selected = Selection {
            upstream: Arc::clone(&first),
            device,
            generation,
            automatic_resolver: automatic.then_some(first.resolver().id),
            health: Arc::new(Health::new()),
        };
        let status = selected.status();
        *self.selection.write().unwrap() = Some(selected);
        let _ = installed.send(first);
        Ok(status)
    }

    /// True when Automatic DNS should compare resolvers again: the one it
    /// picked has stopped answering (an outage) or keeps refusing this VPN
    /// exit (rate limiting). A fixed resolver already retries its other addresses and
    /// protocol on every query, so a new comparison would not help it.
    pub(crate) fn stalled(&self) -> bool {
        self.selection.read().unwrap().as_ref()
            .is_some_and(|selected| selected.automatic_resolver.is_some()
                && (selected.health.stalled() || selected.health.refusing()))
    }

    pub(crate) fn status(&self) -> Option<UpstreamStatus> {
        self.selection.read().unwrap().as_ref().map(Selection::status)
    }
    /// Forgets the resolver and ends a comparison, so neither opens connections once the tunnel closes.
    pub fn clear(&self) {
        self.comparing.lock().unwrap().cancel();
        *self.selection.write().unwrap() = None;
        self.excluded.lock().unwrap().clear();
    }
    /// A forwarder with no listener: queries come to `answer`. Android's
    /// tunnel hands it the packets addressed to its resolver.
    pub(crate) fn new() -> Self {
        Self { selection: Arc::new(RwLock::new(None)), excluded: Mutex::new(Vec::new()), generation: AtomicU64::new(0),
            comparing: Default::default(), stats: Arc::new(Stats::default()), last_error: Arc::new(Mutex::new(None)) }
    }
    /// Answers one query through the selected resolver: its reply, a
    /// SERVFAIL when the resolver fails, or `None` when the selection changed
    /// meanwhile (the reply belongs to an old tunnel, so the client retries).
    pub(crate) fn answer(&self, query: &[u8], created: Instant) -> Option<Vec<u8>> {
        self.stats.queries.fetch_add(1, Ordering::Relaxed);
        // Tailscale's devices are known here; their names stay inside.
        if let Some(reply) = crate::tailnet::answer(query) { return Some(reply); }
        if created.elapsed() > MAX_WAIT {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let mut chosen = self.selection.read().unwrap().clone()?;
        let mut result = chosen.upstream.query(query);
        let mut refusal_counted = false;
        // A query the refusing resolver turned away is asked again on
        // the resolver Automatic DNS switches to, instead of failing.
        if result.as_ref().is_err_and(|error| crate::dns::transport::is_refusal(error)) {
            chosen.health.refused();
            refusal_counted = true;
            if let Some(replacement) = replacement(&self.selection, &chosen) {
                chosen = replacement;
                refusal_counted = false;
                result = chosen.upstream.query(query);
            }
        }
        let reply = match result {
            Ok((reply, protocol)) => {
                let count = match protocol {
                    ProtocolKind::H3 => &self.stats.h3,
                    ProtocolKind::H2 => &self.stats.h2,
                    ProtocolKind::Dot => &self.stats.dot,
                    ProtocolKind::Doq => &self.stats.doq,
                    ProtocolKind::DnsCrypt => &self.stats.dnscrypt,
                };
                count.fetch_add(1, Ordering::Relaxed);
                chosen.health.answered();
                reply
            }
            Err(error) => {
                let mut last = self.last_error.lock().unwrap();
                if last.is_none_or(|time| time.elapsed() >= Duration::from_secs(5)) {
                    let message = format!("Mustela VPN upstream DNS on {}: {error}", chosen.device);
                    #[cfg(target_os = "android")]
                    crate::diagnostic("WARN", &message);
                    #[cfg(not(target_os = "android"))]
                    eprintln!("{message}");
                    *last = Some(Instant::now());
                }
                self.stats.errors.fetch_add(1, Ordering::Relaxed);
                if !crate::dns::transport::is_refusal(&error) { chosen.health.failed(); }
                else if !refusal_counted { chosen.health.refused(); }
                error_reply(query, false)
            }
        };
        self.selection.read().unwrap().as_ref().is_some_and(|current| current.generation == chosen.generation)
            .then_some(reply)
    }
    /// Queries answered and failed so far.
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    pub(crate) fn counts(&self) -> (u64, u64) {
        (self.stats.queries.load(Ordering::Relaxed), self.stats.errors.load(Ordering::Relaxed))
    }
    #[cfg(not(target_os = "android"))]
    pub fn start() -> Result<Arc<Self>,String> {
        let forwarder = Arc::new(Self::new());
        let socket = Arc::new(bind_udp(ADDRESS).map_err(|e| format!("Could not bind DNS UDP: {e}"))?);
        let tcp = TcpListener::bind(ADDRESS).map_err(|e| format!("Could not bind DNS TCP: {e}"))?;
        // Each worker blocks on one upstream query, so a page that starts dozens
        // of lookups at once needs several workers and room to queue the rest.
        let (sender, receiver) = mpsc::sync_channel::<Job>(QUEUE);
        let receiver = Arc::new(Mutex::new(receiver));
        for _ in 0..WORKERS {
            let receiver = Arc::clone(&receiver);
            let forwarder = Arc::clone(&forwarder);
            std::thread::spawn(move || loop {
                let job = { receiver.lock().unwrap().recv() };
                let Ok(job) = job else { break; };
                match forwarder.answer(&job.query, job.created) {
                    Some(reply) => job.deliver(reply),
                    None => job.reject(),
                }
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
        Ok(forwarder)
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
        assert!(matches!(doq.resolver, ResolverChoice::Fixed("adguard")));
        assert_eq!(doq.protocol, ProtocolChoice::Fixed(ProtocolKind::Doq, false));
        assert_eq!(transport("adguard-doq-fallback").unwrap().protocol, ProtocolChoice::Fixed(ProtocolKind::Doq, true));
        assert_eq!(transport("quad9-h3-fallback").unwrap().protocol, ProtocolChoice::Automatic);
        assert!(!valid_mode("quad9-udp"));
    }
    #[test]
    fn probe_requires_a_matching_complete_answer() {
        let query = example_query();
        let mut reply = query.clone();
        reply[2] = 0x81;
        assert!(check_probe(&reply, &query).is_err());
        reply[7] = 1;
        reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        assert!(check_probe(&reply, &query).is_ok());
        assert!(check_probe(&reply[..reply.len() - 1], &query).is_err());
        reply[12] = 6;
        assert!(check_probe(&reply, &query).is_err());
    }

    #[test]
    fn automatic_dns_filters_resolvers_by_policy_and_protocol() {
        let eligible = |mode| {
            let transport = transport(mode).unwrap();
            RESOLVERS.iter().filter(|resolver| transport.compatible(resolver))
                .map(|resolver| resolver.id).collect::<Vec<_>>()
        };
        assert_eq!(eligible("auto-auto"), [
            "quad9", "quad9_unfiltered", "adguard", "adguard_unfiltered", "controld",
            "controld_malware", "controld_ads", "cloudflare", "cloudflare_malware",
        ]);
        assert_eq!(eligible("auto_ads-auto"), ["adguard", "controld_ads"]);
        assert_eq!(eligible("auto_malware-auto"), ["quad9", "controld_malware", "cloudflare_malware"]);
        assert_eq!(eligible("auto_unfiltered-auto"), ["quad9_unfiltered", "adguard_unfiltered", "controld", "cloudflare"]);
        assert_eq!(eligible("auto_malware-doq"), ["quad9", "controld_malware"]);
        assert_eq!(eligible("auto_unfiltered-doq"), ["quad9_unfiltered", "adguard_unfiltered", "controld"]);
        assert_eq!(eligible("doq-fallback"), ["quad9"]);
        assert_eq!(eligible("controld_ads-auto"), ["controld_ads"]);
        assert_eq!(eligible("controld_family-doq"), ["controld_family"]);
        assert_eq!(eligible("cloudflare_family-h3"), ["cloudflare_family"]);
        assert_eq!(dns_configurations("controld").next(), Some(("controld", "Unfiltered")));
        assert!(!valid_mode("cloudflare-doq"));
        assert!(!valid_mode("cloudflare_family-doq"));
        assert!(!valid_mode("controld_unknown-auto"));
        assert!(!valid_mode("unknown-h3"));
        assert!(valid_status_resolver("auto-doq", Some("controld")));
        assert!(!valid_status_resolver("auto-doq", Some("cloudflare")));
        assert!(!valid_status_resolver("auto-doq", None));
        assert!(valid_status_resolver("auto-auto", Some("controld_ads")));
        assert!(valid_status_resolver("auto_ads-auto", Some("controld_ads")));
        assert!(!valid_status_resolver("auto_ads-auto", Some("controld")));
        assert!(!valid_status_resolver("auto_malware-doq", Some("cloudflare_malware")));
        assert!(!valid_status_resolver("auto-auto", Some("quad9_ecs")));
        assert!(valid_status_resolver("controld_ads-auto", None));
        assert!(valid_status_resolver("quad9-h3", None));
        // DoT everywhere, DNSCrypt only where the provider runs it.
        for resolver in RESOLVERS { assert!(valid_mode(&format!("{}-dot", resolver.id)) && valid_mode(&format!("{}-h2", resolver.id))); }
        assert!(valid_mode("quad9_ecs-dnscrypt") && valid_mode("adguard_family-dnscrypt"));
        assert!(!valid_mode("controld-dnscrypt") && !valid_mode("cloudflare-dnscrypt"));
        assert_eq!(eligible("auto-dnscrypt"), ["quad9", "quad9_unfiltered", "adguard", "adguard_unfiltered"]);
        assert!(!valid_mode("quad9-doh"));
    }

    #[test]
    fn automatic_protocol_benchmarks_each_provider_once_per_protocol() {
        let named = |pairs: Vec<(Resolver, ProtocolKind)>| pairs.into_iter()
            .map(|(resolver, protocol)| format!("{} {}", resolver.id, protocol.id())).collect::<Vec<_>>();
        let pairs = |mode, excluded: &[&str], stealth| {
            let transport = transport(mode).unwrap();
            named(candidates(&transport, transport.protocol, excluded, stealth))
        };
        assert_eq!(pairs("auto-auto", &[], false), [
            "quad9 h3", "quad9 h2", "quad9 dot", "quad9 doq", "quad9 dnscrypt",
            "adguard h3", "adguard h2", "adguard dot", "adguard doq", "adguard dnscrypt",
            "controld h3", "controld h2", "controld dot", "controld doq",
            "cloudflare h3", "cloudflare h2", "cloudflare dot",
        ]);
        assert_eq!(pairs("auto_ads-doq", &[], false), ["adguard doq", "controld_ads doq"]);
        assert_eq!(pairs("cloudflare-auto", &[], false), ["cloudflare h3", "cloudflare h2", "cloudflare dot"]);
        assert_eq!(pairs("quad9-auto", &[], true), ["quad9 h2", "quad9 dot"], "TCP protocols only over Stealth");
        assert_eq!(pairs("quad9-h3", &[], true), ["quad9 h3"], "a chosen protocol is kept");
        // Once it got no answer, only resolvers that offer it are asked over the others, so the status stays valid.
        let others = |mode, stealth| named(candidates(&transport(mode).unwrap(), ProtocolChoice::Automatic, &[], stealth));
        assert_eq!(others("quad9-h3", true), ["quad9 h2", "quad9 dot"]);
        assert_eq!(others("auto_malware-doq", true), ["quad9 h2", "quad9 dot", "controld_malware h2", "controld_malware dot"]);
        // A refusing resolver takes its provider's other configurations with it.
        assert_eq!(pairs("auto_unfiltered-h2", &["controld"], false), ["quad9_unfiltered h2", "adguard_unfiltered h2", "cloudflare h2"]);
        assert_eq!(pairs("auto_ads-h2", &["controld_ads"], false), ["adguard h2"]);
    }

    #[test]
    fn benchmark_scores_the_warm_round_trip() {
        let ms = Duration::from_millis;
        assert_eq!(score(ms(100), &mut [ms(30), ms(10), ms(20)]), Some(30.0));
        assert_eq!(score(ms(300), &mut []), None);
        let upstream = |protocol| Arc::new(Upstream::new("lo", RESOLVERS[0], false, protocol, None));
        let doq = upstream(ProtocolKind::Doq);
        assert_eq!(alternate_for(&doq, &[]), Some(ProtocolKind::H2));
        let measured = [(upstream(ProtocolKind::H2), 40.0), (upstream(ProtocolKind::Dot), 25.0), (upstream(ProtocolKind::H3), 20.0)];
        assert_eq!(alternate_for(&doq, &measured), Some(ProtocolKind::Dot), "fastest TCP protocol");
        assert_eq!(alternate_for(&upstream(ProtocolKind::Dot), &measured), Some(ProtocolKind::H3), "fastest UDP protocol");
        assert_eq!(alternate_for(&upstream(ProtocolKind::H2), &[]), Some(ProtocolKind::Dot));
        assert_eq!(alternate_for(&upstream(ProtocolKind::Dot), &[]), Some(ProtocolKind::H2));
    }

    #[test] fn only_repeated_failures_without_answers_count_as_stalled() {
        let health = Health::new();
        for _ in 0..STALL_FAILURES { health.failed(); }
        assert!(!health.stalled(), "a fresh selection gets time to answer");
        *health.last_answer.lock().unwrap() -= STALL_TIME;
        assert!(health.stalled());
        health.answered();
        assert!(!health.stalled());
        *health.last_answer.lock().unwrap() -= STALL_TIME;
        for _ in 1..STALL_FAILURES { health.failed(); }
        assert!(!health.stalled(), "fewer failures than the limit");
    }

    #[test] fn a_chosen_protocol_without_an_answer_gives_way_to_the_others() {
        // Nothing answers on an interface that does not exist, so both rounds report their protocols.
        let forwarder = Forwarder::new();
        let error = forwarder.select_from("mustela-none", "quad9-h3", &[], 1, false).err().unwrap();
        assert!(error.contains("quad9 over h2") && error.contains("quad9 over dot"), "{error}");
        let error = forwarder.select_from("mustela-none", "quad9-auto", &[], 1, false).err().unwrap();
        assert_eq!(error.matches("quad9 over h3").count(), 1, "Automatic has nothing else to try: {error}");
    }

    #[test] fn a_burst_of_refusals_marks_the_resolver_as_refusing() {
        let health = Health::new();
        for _ in 1..REFUSAL_LIMIT { health.refused(); }
        assert!(!health.refusing());
        health.refused();
        assert!(health.refusing());
        health.refusals.lock().unwrap().0 -= REFUSAL_WINDOW;
        assert!(!health.refusing(), "old refusals expire");
        health.refused();
        assert!(!health.refusing());
    }

    #[test] fn a_refused_query_moves_to_the_replacement_resolver() {
        let selection = |resolver: &'static str, generation| Selection {
            upstream: Arc::new(Upstream::new("lo", *RESOLVERS.iter().find(|entry| entry.id == resolver).unwrap(),
                false, ProtocolKind::H3, Some(ProtocolKind::H2))),
            device: "lo", generation, automatic_resolver: Some(resolver), health: Arc::new(Health::new()),
        };
        // The resolver refuses a burst and the service swaps in another on the same connection.
        let chosen = selection("controld", 1);
        for _ in 0..REFUSAL_LIMIT { chosen.health.refused(); }
        let shared = Arc::new(RwLock::new(Some(chosen.clone())));
        let swap = Arc::clone(&shared);
        let swapper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            *swap.write().unwrap() = Some(selection("adguard_unfiltered", 1));
        });
        let replaced = replacement(&shared, &chosen).expect("the query waits for the new resolver");
        assert_eq!(replaced.automatic_resolver, Some("adguard_unfiltered"));
        swapper.join().unwrap();

        // One refusal is that name's answer: no long wait.
        let chosen = selection("controld", 1);
        chosen.health.refused();
        let shared = RwLock::new(Some(chosen.clone()));
        let started = Instant::now();
        assert!(replacement(&shared, &chosen).is_none());
        assert!(started.elapsed() < REFUSAL_RETRY);

        // A new connection is never a replacement.
        let chosen = selection("controld", 1);
        for _ in 0..REFUSAL_LIMIT { chosen.health.refused(); }
        let shared = RwLock::new(Some(selection("adguard_unfiltered", 2)));
        assert!(replacement(&shared, &chosen).is_none());
    }

    /// Live check of every resolver and protocol, and of the Automatic
    /// benchmark, on a real interface (no root needed):
    /// `MUSTELA_DNS_DEVICE=wlan0 cargo test -p mustela-core --lib live_dns -- --ignored --nocapture`
    #[test] #[ignore] fn live_dns_protocols_and_benchmark() {
        let device: &'static str = std::env::var("MUSTELA_DNS_DEVICE").expect("MUSTELA_DNS_DEVICE").leak();
        // Set MUSTELA_DNS_IPV6=1 on a link with IPv6.
        let ipv6 = std::env::var("MUSTELA_DNS_IPV6").is_ok_and(|value| value == "1");
        let runtime = crate::control_http::runtime().unwrap();
        let mut failures = Vec::new();
        // MUSTELA_DNS_ONLY=cloudflare limits the run to one provider.
        let only = std::env::var("MUSTELA_DNS_ONLY").ok();
        for resolver in RESOLVERS.iter().filter(|resolver| only.as_deref().is_none_or(|only| resolver.provider() == only)) {
            for protocol in ProtocolKind::ALL.into_iter().filter(|protocol| resolver.supports(*protocol)) {
                let upstream = Upstream::new(device, *resolver, ipv6, protocol, None);
                let start = Instant::now();
                let cold = runtime.block_on(upstream.probe(&example_query()));
                let setup = start.elapsed();
                let start = Instant::now();
                let warm = runtime.block_on(upstream.probe(&example_query()));
                let big = upstream.query(&[0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 6, b'g', b'o', b'o', b'g', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 16, 0, 1]);
                println!("{:22} {:9} cold {:>5} ms  warm {:>4} ms  TXT {}", resolver.id, protocol.id(), setup.as_millis(), start.elapsed().as_millis(),
                    big.as_ref().map_or_else(|error| format!("ERR {error}"), |(reply, _)| format!("{} bytes", reply.len())));
                if let Err(error) = cold.and(warm) { failures.push(format!("{} {}: {error}", resolver.id, protocol.id())); }
            }
        }
        let forwarder = Forwarder::new();
        let modes: &[&str] = if only.is_some() { &[] } else { &["auto-auto", "quad9-auto", "adguard-auto", "auto_ads-dnscrypt"] };
        for mode in modes.iter().copied() {
            let start = Instant::now();
            let first = match forwarder.select_from(device, mode, &[], 1, ipv6) {
                Ok(first) => first,
                Err(error) => { failures.push(format!("{mode}: {error}")); continue; }
            };
            println!("{mode}: first answer {:?} over {} after {} ms", first.resolver, first.protocol, start.elapsed().as_millis());
            std::thread::sleep(BENCHMARK_BUDGET + Duration::from_millis(500));
            let best = forwarder.status().unwrap();
            let selection = forwarder.selection.read().unwrap().clone().unwrap();
            println!("{mode}: benchmark chose {:?} over {} (fallback {:?})", best.resolver, best.protocol, selection.upstream.alternate());
        }
        assert!(failures.is_empty(), "{failures:#?}");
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
