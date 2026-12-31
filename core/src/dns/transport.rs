//! Encrypted DNS connections belong to a single tunnel session.
use bytes::{Buf, Bytes};
use futures::{future::{self, Either}, stream, StreamExt};
use http::{header, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::{crypto::rustls::QuicClientConfig, Endpoint};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{collections::HashMap, future::Future, net::{IpAddr, SocketAddr, UdpSocket}, sync::{atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering}, Arc}, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpSocket, sync::{mpsc, oneshot, Mutex, MutexGuard}};
use tokio_rustls::TlsConnector;

const LIMIT: usize = u16::MAX as usize;
const DNS_TYPE: &str = "application/dns-message";
const QUERY_BUDGET: Duration = Duration::from_millis(4600);
const FALLBACK_BUDGET: Duration = Duration::from_millis(2300);
const ATTEMPT: Duration = Duration::from_millis(1100);
/// How long a query waits on the pooled connection before it also tries a new
/// one. Most answers come back within 150 ms; a slower one is an uncached
/// lookup at the resolver or a connection that died silently. Racing a new
/// connection covers the second without giving up on the first, which used to
/// cost a full `ATTEMPT` (about 1.2 s in bursts of lookups).
const HEDGE: Duration = Duration::from_millis(600);
/// A new DNS-over-HTTPS (TCP) connection needs three round trips (TCP, TLS,
/// the query). Through a layered VPN (Proton Stealth, then OpenVPN over TCP)
/// one round trip can reach 300 ms, so HTTPS/2 gets most of its budget.
const ATTEMPT_H2: Duration = Duration::from_millis(2000);

/// Start of the error for a query the resolver answered with a refusal
/// (HTTP 403 or 429, or DNS REFUSED). The connection itself works, so it is
/// kept: dropping it and reconnecting for every refused query in a burst
/// multiplied the handshakes a rate-limiting resolver saw, and it refused
/// even more (30 of 50 lookups failed from a busy Riseup exit).
const REFUSED: &str = "Resolver refused the query";

pub(crate) fn is_refusal(error: &str) -> bool { error.starts_with(REFUSED) }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProtocolKind { H3, H2, Dot, Doq, DnsCrypt }

impl ProtocolKind {
    pub(crate) const ALL: [Self; 5] = [Self::H3, Self::H2, Self::Dot, Self::Doq, Self::DnsCrypt];

    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::H3 => "h3",
            Self::H2 => "h2",
            Self::Dot => "dot",
            Self::Doq => "doq",
            Self::DnsCrypt => "dnscrypt",
        }
    }

    pub(crate) fn from_id(id: &str) -> Option<Self> { Self::ALL.into_iter().find(|protocol| protocol.id() == id) }

    /// Runs over UDP, so a network that blocks or throttles UDP stops it.
    pub(crate) fn udp(self) -> bool { matches!(self, Self::H3 | Self::Doq | Self::DnsCrypt) }
}

#[derive(Clone, Copy)]
pub(crate) struct Resolver {
    pub(crate) id: &'static str,
    pub(crate) label: &'static str,
    https_host: &'static str,
    https_path: &'static str,
    quic_host: Option<&'static str>,
    dnscrypt: Option<crate::dns::dnscrypt::Provider>,
    addresses: [&'static str; 4],
}

impl Resolver {
    const fn doh(
        id: &'static str, label: &'static str, host: &'static str,
        doq: bool, addresses: [&'static str; 4],
    ) -> Self {
        Self {
            id, label, https_host: host, https_path: "/dns-query",
            quic_host: if doq { Some(host) } else { None }, dnscrypt: None, addresses,
        }
    }

    /// The resolver also answers DNSCrypt on `port` of the same addresses.
    const fn dnscrypt(mut self, name: &'static str, port: u16, key: [u8; 32]) -> Self {
        self.dnscrypt = Some(crate::dns::dnscrypt::Provider { name, port, key });
        self
    }

    const fn control_d(id: &'static str, label: &'static str, path: &'static str, quic_host: &'static str) -> Self {
        Self {
            id, label, https_host: "freedns.controld.com", https_path: path, quic_host: Some(quic_host), dnscrypt: None,
            addresses: ["2606:1a40::11", "76.76.2.11", "2606:1a40:1::11", "76.76.10.11"],
        }
    }

    pub(crate) fn provider(&self) -> &'static str {
        self.id.split_once('_').map_or(self.id, |(provider, _)| provider)
    }

    pub(crate) fn supports(&self, protocol: ProtocolKind) -> bool {
        match protocol {
            ProtocolKind::Doq => self.quic_host.is_some(),
            ProtocolKind::DnsCrypt => self.dnscrypt.is_some(),
            ProtocolKind::H3 | ProtocolKind::H2 | ProtocolKind::Dot => true,
        }
    }

    /// The name DNS over TLS checks the certificate for: Control D and the
    /// DoQ providers use their DoQ name, Cloudflare its DoH name.
    fn tls_host(&self) -> &'static str { self.quic_host.unwrap_or(self.https_host) }
}

/// DNSCrypt keys from the providers' stamps in the public resolver list
/// (https://github.com/DNSCrypt/dnscrypt-resolvers, v3/public-resolvers.md).
const QUAD9_DNSCRYPT: [u8; 32] = [0x67, 0xc8, 0x47, 0xb8, 0xc8, 0x75, 0x8c, 0xd1, 0x20, 0x24, 0x55, 0x43, 0xbe, 0x75, 0x67, 0x46, 0xdf, 0x34, 0xdf, 0x1d, 0x84, 0xc0, 0x0b, 0x8c, 0x47, 0x03, 0x68, 0xdf, 0x82, 0x1d, 0x86, 0x3e];
const ADGUARD_DNSCRYPT: [u8; 32] = [0xd1, 0x2b, 0x47, 0xf2, 0x52, 0xdc, 0xf2, 0xc2, 0xbb, 0xf8, 0x99, 0x10, 0x86, 0xea, 0xf7, 0x9c, 0xe4, 0x49, 0x5d, 0x8b, 0x16, 0xc8, 0xa0, 0xc4, 0x32, 0x2e, 0x52, 0xca, 0x3f, 0x39, 0x08, 0x73];
const ADGUARD_UNFILTERED_DNSCRYPT: [u8; 32] = [0xb5, 0xe8, 0x44, 0xd6, 0xb8, 0x3a, 0x3e, 0x3e, 0x12, 0x68, 0xeb, 0x68, 0x1f, 0xbe, 0xa7, 0x0d, 0xe3, 0xc5, 0xfa, 0x68, 0xdb, 0xd6, 0x88, 0x14, 0x1d, 0xbf, 0x2e, 0xc0, 0x66, 0xb2, 0xda, 0xfa];
const ADGUARD_FAMILY_DNSCRYPT: [u8; 32] = [0xb8, 0x31, 0x5d, 0xd7, 0xb1, 0x4b, 0x6e, 0xe3, 0x20, 0xa4, 0x70, 0xdc, 0x2e, 0xd6, 0xb1, 0xaa, 0x39, 0x8c, 0xc9, 0xe5, 0x86, 0xf8, 0x5d, 0x45, 0x45, 0xd6, 0xb8, 0xc9, 0xb5, 0x00, 0x5a, 0xba];
const QUAD9_PROVIDER: &str = "2.dnscrypt-cert.quad9.net";

// Each provider's first configuration is its default when selected manually.
pub(crate) const RESOLVERS: &[Resolver] = &[
    Resolver::doh("quad9", "Malware Blocking", "dns.quad9.net", true,
        ["2620:fe::fe", "9.9.9.9", "2620:fe::9", "149.112.112.112"])
        .dnscrypt(QUAD9_PROVIDER, 8443, QUAD9_DNSCRYPT),
    Resolver::doh("quad9_unfiltered", "Unfiltered", "dns10.quad9.net", true,
        ["2620:fe::10", "9.9.9.10", "2620:fe::fe:10", "149.112.112.10"])
        .dnscrypt(QUAD9_PROVIDER, 8443, QUAD9_DNSCRYPT),
    Resolver::doh("quad9_ecs", "Malware + ECS", "dns11.quad9.net", true,
        ["2620:fe::11", "9.9.9.11", "2620:fe::fe:11", "149.112.112.11"])
        .dnscrypt(QUAD9_PROVIDER, 8443, QUAD9_DNSCRYPT),
    Resolver::doh("quad9_unfiltered_ecs", "Unfiltered + ECS", "dns12.quad9.net", true,
        ["2620:fe::12", "9.9.9.12", "2620:fe::fe:12", "149.112.112.12"])
        .dnscrypt(QUAD9_PROVIDER, 8443, QUAD9_DNSCRYPT),
    Resolver::doh("adguard", "Ads & Tracking", "dns.adguard-dns.com", true,
        ["2a10:50c0::ad1:ff", "94.140.14.14", "2a10:50c0::ad2:ff", "94.140.15.15"])
        .dnscrypt("2.dnscrypt.default.ns1.adguard.com", 5443, ADGUARD_DNSCRYPT),
    Resolver::doh("adguard_unfiltered", "Unfiltered", "unfiltered.adguard-dns.com", true,
        ["2a10:50c0::1:ff", "94.140.14.140", "2a10:50c0::2:ff", "94.140.14.141"])
        .dnscrypt("2.dnscrypt.unfiltered.ns1.adguard.com", 5443, ADGUARD_UNFILTERED_DNSCRYPT),
    Resolver::doh("adguard_family", "Family Protection", "family.adguard-dns.com", true,
        ["2a10:50c0::bad1:ff", "94.140.14.15", "2a10:50c0::bad2:ff", "94.140.15.16"])
        .dnscrypt("2.dnscrypt.family.ns1.adguard.com", 5443, ADGUARD_FAMILY_DNSCRYPT),
    Resolver::control_d("controld", "Unfiltered", "/p0", "p0.freedns.controld.com"),
    Resolver::control_d("controld_malware", "Malware Blocking", "/p1", "p1.freedns.controld.com"),
    Resolver::control_d("controld_ads", "Ads & Tracking", "/p2", "p2.freedns.controld.com"),
    Resolver::control_d("controld_social", "Social Blocking", "/p3", "p3.freedns.controld.com"),
    Resolver::control_d("controld_family", "Family Friendly", "/family", "family.freedns.controld.com"),
    Resolver::control_d("controld_uncensored", "Uncensored", "/uncensored", "uncensored.freedns.controld.com"),
    Resolver::doh("cloudflare", "Unfiltered", "cloudflare-dns.com", false,
        ["2606:4700:4700::1111", "1.1.1.1", "2606:4700:4700::1001", "1.0.0.1"]),
    Resolver::doh("cloudflare_malware", "Malware Blocking", "security.cloudflare-dns.com", false,
        ["2606:4700:4700::1112", "1.1.1.2", "2606:4700:4700::1002", "1.0.0.2"]),
    Resolver::doh("cloudflare_family", "Malware & Adult Sites", "family.cloudflare-dns.com", false,
        ["2606:4700:4700::1113", "1.1.1.3", "2606:4700:4700::1003", "1.0.0.3"]),
];

#[derive(Clone)]
enum Connection {
    H3(h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>, quinn::Connection, Arc<Endpoint>),
    H2(http2::SendRequest<Full<Bytes>>),
    Dot(Dot),
    Doq(quinn::Connection, Arc<Endpoint>),
    DnsCrypt(Arc<crate::dns::dnscrypt::Session>),
}

impl Connection {
    /// False once the connection is known to be closed (idle timeout, GOAWAY,
    /// reset), so a query goes straight to a new one.
    fn alive(&self) -> bool {
        match self {
            Connection::H3(_, quic, _) | Connection::Doq(quic, _) => quic.close_reason().is_none(),
            Connection::H2(sender) => !sender.is_closed(),
            Connection::Dot(dot) => !dot.closed.load(Ordering::Relaxed),
            Connection::DnsCrypt(session) => session.alive(),
        }
    }
}

type Pending = Arc<std::sync::Mutex<HashMap<u16, ([u8; 2], oneshot::Sender<Vec<u8>>)>>>;

/// A DNS-over-TLS connection (RFC 7858). Queries are pipelined: each gets an
/// ID unique on this connection, and the original ID is put back on its answer.
#[derive(Clone)]
struct Dot {
    requests: mpsc::Sender<(Vec<u8>, oneshot::Sender<Vec<u8>>)>,
    closed: Arc<AtomicBool>,
}

impl Dot {
    fn start<S>(stream: S) -> Self
    where S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (requests, mut receiver) = mpsc::channel::<(Vec<u8>, oneshot::Sender<Vec<u8>>)>(64);
        let closed = Arc::new(AtomicBool::new(false));
        let pending: Pending = Arc::default();
        let reading = {
            let (closed, pending) = (Arc::clone(&closed), Arc::clone(&pending));
            tokio::spawn(async move {
                while let Ok(length) = reader.read_u16().await {
                    let mut reply = vec![0; length as usize];
                    if length < 12 || reader.read_exact(&mut reply).await.is_err() { break; }
                    let waiting = pending.lock().unwrap().remove(&u16::from_be_bytes([reply[0], reply[1]]));
                    if let Some((id, answer)) = waiting {
                        reply[..2].copy_from_slice(&id);
                        let _ = answer.send(reply);
                    }
                }
                closed.store(true, Ordering::Relaxed);
                pending.lock().unwrap().clear();
            })
        };
        let writing_closed = Arc::clone(&closed);
        tokio::spawn(async move {
            let mut next: u16 = 0;
            while let Some((mut wire, answer)) = receiver.recv().await {
                if writing_closed.load(Ordering::Relaxed) { break; }
                let id = {
                    let mut pending = pending.lock().unwrap();
                    if pending.len() >= u16::MAX as usize { continue; }
                    while pending.contains_key(&next) { next = next.wrapping_add(1); }
                    let id = next;
                    next = next.wrapping_add(1);
                    pending.insert(id, ([wire[0], wire[1]], answer));
                    id
                };
                wire[..2].copy_from_slice(&id.to_be_bytes());
                let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&wire);
                if writer.write_all(&framed).await.is_err() || writer.flush().await.is_err() { break; }
            }
            writing_closed.store(true, Ordering::Relaxed);
            reading.abort();
        });
        Self { requests, closed }
    }

    async fn query(&self, wire: &[u8]) -> Result<Vec<u8>, String> {
        if wire.len() < 12 { return Err("Invalid DNS query.".into()); }
        let (answer, reply) = oneshot::channel();
        self.requests.send((wire.to_vec(), answer)).await.map_err(|_| "DNS over TLS connection closed.")?;
        reply.await.map_err(|_| "DNS over TLS connection closed.".into())
    }
}

/// One protocol's connection, shared by every query.
#[derive(Default)]
struct Pool {
    connection: Mutex<Option<(u64, Connection)>>,
    /// Held while a query opens the first connection, so a page's burst of
    /// lookups waits for that one instead of each making its own handshakes.
    opening: Mutex<()>,
}

impl Pool {
    async fn alive(&self) -> Option<(u64, Connection)> {
        self.connection.lock().await.as_ref().filter(|(_, connection)| connection.alive()).cloned()
    }
    /// Forgets connection `id`, unless another query already replaced it.
    async fn discard(&self, id: u64) {
        let mut pooled = self.connection.lock().await;
        if pooled.as_ref().is_some_and(|(current, _)| *current == id) { *pooled = None; }
    }
}

#[derive(Clone, Copy)]
struct Query<'a> {
    wire: &'a [u8],
    validate: fn(&[u8], &[u8]) -> Result<(), String>,
}

/// While DNS is being set up, how long DoH3 gets before HTTP/2 joins the
/// race. A QUIC handshake and one query take two round trips, so an answer
/// later than this means UDP is blocked or throttled on this path. Waiting for
/// the whole `FALLBACK_BUDGET` instead held every connect for 2.3 s there.
const PROBE_HEDGE: Duration = Duration::from_millis(900);

/// Reuse the transport that worked on this tunnel. If it stops working,
/// try the alternate transport for the same resolver and promote it on success.
/// With `hedge`, the other transport also starts once the first has taken
/// that long, and whichever answers first is kept.
async fn query_with_fallback<T, F>(
    primary: ProtocolKind,
    alternate: ProtocolKind,
    prefer_h2: &AtomicBool,
    hedge: Option<Duration>,
    attempt: impl Fn(ProtocolKind) -> F,
) -> Result<T, String>
where
    F: Future<Output = Result<T, String>>,
{
    let using_h2 = prefer_h2.load(Ordering::Relaxed);
    let (first, second) = if using_h2 { (alternate, primary) } else { (primary, alternate) };
    let first_attempt = attempt(first);
    tokio::pin!(first_attempt);
    let first_result = match hedge {
        Some(delay) => match tokio::time::timeout(delay, &mut first_attempt).await {
            Ok(result) => result,
            Err(_) => {
                let racing = [
                    Either::Left(Box::pin(async { (&mut first_attempt).await.map(|reply| (reply, false)) })),
                    Either::Right(Box::pin(async { attempt(second).await.map(|reply| (reply, true)) })),
                ];
                let ((reply, switched), _) = future::select_ok(racing).await?;
                if switched { prefer_h2.store(!using_h2, Ordering::Relaxed); }
                return Ok(reply);
            }
        },
        None => first_attempt.await,
    };
    match first_result {
        Ok(reply) => Ok(reply),
        // The resolver refuses this exit; its other protocol would be refused too.
        Err(error) if is_refusal(&error) => Err(error),
        Err(_) => {
            let reply = attempt(second).await?;
            prefer_h2.store(!using_h2, Ordering::Relaxed);
            Ok(reply)
        }
    }
}

pub(crate) struct Upstream {
    device: &'static str,
    resolver: Resolver,
    doh_uri: Uri,
    ipv6: bool,
    /// TLS settings with a session store of their own, so a resolver cannot
    /// link two tunnels (two exits) by a resumed session.
    tls: rustls::ClientConfig,
    primary: ProtocolKind,
    /// The protocol a query moves to when the primary one stops working
    /// (0: none, else 1 + its index in `ProtocolKind::ALL`), and whether
    /// it is in use now.
    alternate: AtomicU8,
    prefer_alternate: AtomicBool,
    connection_id: AtomicU64,
    primary_pool: Pool,
    fallback_pool: Pool,
}

impl Upstream {
    pub(crate) fn new(device: &'static str, resolver: Resolver, ipv6: bool, primary: ProtocolKind, alternate: Option<ProtocolKind>) -> Self {
        let doh_uri = format!("https://{}{}", resolver.https_host, resolver.https_path)
            .parse().expect("fixed DoH endpoint");
        let mut tls = (*crate::control_http::tls()).clone();
        tls.resumption = rustls::client::Resumption::in_memory_sessions(8);
        let upstream = Self {
            device, resolver, doh_uri, ipv6, tls, primary,
            alternate: AtomicU8::new(0),
            prefer_alternate: AtomicBool::new(false),
            connection_id: AtomicU64::new(0),
            primary_pool: Pool::default(),
            fallback_pool: Pool::default(),
        };
        upstream.set_alternate(alternate);
        upstream
    }

    pub(crate) fn resolver(&self) -> &Resolver { &self.resolver }
    pub(crate) fn primary(&self) -> ProtocolKind { self.primary }

    /// Sets the fallback protocol. Only before the upstream carries queries:
    /// the fallback pool would otherwise hold the old protocol's connection.
    pub(crate) fn set_alternate(&self, alternate: Option<ProtocolKind>) {
        let code = alternate.filter(|alternate| *alternate != self.primary && self.resolver.supports(*alternate))
            .and_then(|alternate| ProtocolKind::ALL.iter().position(|kind| *kind == alternate)).map_or(0, |index| index as u8 + 1);
        self.alternate.store(code, Ordering::Relaxed);
    }

    pub(crate) fn alternate(&self) -> Option<ProtocolKind> {
        match self.alternate.load(Ordering::Relaxed) {
            0 => None,
            code => ProtocolKind::ALL.get(code as usize - 1).copied(),
        }
    }

    pub(crate) fn active_protocol(&self) -> ProtocolKind {
        match self.alternate() {
            Some(alternate) if self.prefer_alternate.load(Ordering::Relaxed) => alternate,
            _ => self.primary,
        }
    }

    pub(crate) fn query(&self, query: &[u8]) -> Result<(Vec<u8>, ProtocolKind), String> {
        crate::control_http::runtime()?.block_on(self.resolve(Query { wire: query, validate: check_reply }, None))
    }

    pub(crate) async fn probe(&self, query: &[u8]) -> Result<(), String> {
        let query = Query { wire: query, validate: crate::dns::check_probe };
        self.resolve(query, Some(PROBE_HEDGE)).await.map(|_| ())
    }

    async fn resolve(&self, query: Query<'_>, hedge: Option<Duration>) -> Result<(Vec<u8>, ProtocolKind), String> {
        if let Some(alternate) = self.alternate() {
            query_with_fallback(self.primary, alternate, &self.prefer_alternate, hedge,
                |protocol| self.query_protocol(query, protocol, FALLBACK_BUDGET)).await
        } else {
            self.query_protocol(query, self.primary, QUERY_BUDGET).await
        }
    }

    async fn query_protocol(&self, query: Query<'_>, protocol: ProtocolKind, budget: Duration) -> Result<(Vec<u8>, ProtocolKind), String> {
        let pool = if protocol == self.primary { &self.primary_pool } else { &self.fallback_pool };
        tokio::time::timeout(budget, self.try_protocol(protocol, pool, query)).await
            .unwrap_or_else(|_| Err(format!("Encrypted DNS query over {protocol:?} timed out.")))
            .map(|reply| (reply, protocol))
    }

    async fn try_protocol(&self, protocol: ProtocolKind, pool: &Pool, query: Query<'_>) -> Result<Vec<u8>, String> {
        let (id, connection) = match pool.alive().await {
            Some(pooled) => pooled,
            None => {
                // Another query may be opening the connection already. One that
                // takes long may never open, so do not wait on it for good.
                let opening = tokio::time::timeout(HEDGE, pool.opening.lock()).await.ok();
                match pool.alive().await {
                    Some(pooled) => pooled,
                    None => return self.fresh(protocol, pool, query, opening).await,
                }
            }
        };
        let reused = tokio::time::timeout(ATTEMPT, self.exchange(connection, query));
        tokio::pin!(reused);
        match tokio::time::timeout(HEDGE, &mut reused).await {
            Ok(Ok(Ok(reply))) => return Ok(reply),
            Ok(Ok(Err(error))) if is_refusal(&error) => return Err(error),
            Ok(_) => {
                pool.discard(id).await;
                return self.fresh(protocol, pool, query, None).await;
            }
            Err(_) => {}
        }
        let reused = async { reused.await.unwrap_or_else(|_| Err("Encrypted DNS query timed out.".into())) };
        let fresh = self.fresh(protocol, pool, query, None);
        future::select_ok([Either::Left(Box::pin(reused)), Either::Right(Box::pin(fresh))]).await.map(|(reply, _)| reply)
    }

    /// Opens a new connection (two addresses at a time, IPv6 first) and asks it.
    /// An empty pool shares it as soon as it is open, which ends `opening`;
    /// a pooled one is replaced only once the new one has answered.
    async fn fresh(&self, protocol: ProtocolKind, pool: &Pool, query: Query<'_>, opening: Option<MutexGuard<'_, ()>>) -> Result<Vec<u8>, String> {
        let opening = &std::sync::Mutex::new(opening);
        let mut last = String::from("No reachable encrypted DNS address.");
        let addresses = self.resolver.addresses.into_iter().map(|address| {
            address.parse::<IpAddr>().expect("fixed resolver IP")
        });
        let attempts = addresses.filter(|ip| self.ipv6 || ip.is_ipv4()).map(|ip| async move {
            let limit = if protocol.udp() { ATTEMPT } else { ATTEMPT_H2 };
            tokio::time::timeout(limit, async {
                // Give IPv6 a chance without making a broken IPv6 path delay IPv4.
                if self.ipv6 && ip.is_ipv4() { tokio::time::sleep(Duration::from_millis(30)).await; }
                let connection = self.connect(ip, protocol).await?;
                let id = self.connection_id.fetch_add(1, Ordering::Relaxed);
                {
                    let mut pooled = pool.connection.lock().await;
                    if !pooled.as_ref().is_some_and(|(_, current)| current.alive()) { *pooled = Some((id, connection.clone())); }
                }
                drop(opening.lock().unwrap().take());
                let reply = self.exchange(connection.clone(), query).await;
                match &reply {
                    Ok(_) => *pool.connection.lock().await = Some((id, connection)),
                    Err(error) if is_refusal(error) => {}
                    Err(_) => pool.discard(id).await,
                }
                reply
            }).await
        });
        let mut attempts = Box::pin(stream::iter(attempts).buffer_unordered(2));
        while let Some(result) = attempts.next().await {
            match result {
                Ok(Ok(reply)) => return Ok(reply),
                Ok(Err(error)) => last = error,
                Err(_) if !is_refusal(&last) => last = format!("Encrypted DNS over {protocol:?} got no answer in time."),
                Err(_) => {}
            }
        }
        Err(last)
    }

    async fn connect(&self, ip: IpAddr, protocol: ProtocolKind) -> Result<Connection, String> {
        let (host, port) = match protocol {
            ProtocolKind::Doq => (self.resolver.quic_host.ok_or("Resolver does not support DoQ.")?, 853),
            ProtocolKind::Dot => (self.resolver.tls_host(), 853),
            ProtocolKind::DnsCrypt => {
                let provider = self.resolver.dnscrypt.ok_or("Resolver does not support DNSCrypt.")?;
                let session = crate::dns::dnscrypt::Session::open(SocketAddr::new(ip, provider.port), self.device, &provider).await?;
                return Ok(Connection::DnsCrypt(Arc::new(session)));
            }
            ProtocolKind::H3 | ProtocolKind::H2 => (self.resolver.https_host, 443),
        };
        let peer = SocketAddr::new(ip, port);
        let mut tls = self.tls.clone();
        if matches!(protocol, ProtocolKind::Dot) {
            let socket = if ip.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }
                .map_err(|e| e.to_string())?;
            crate::sys::bind_device(SockRef::from(&socket), self.device, ip.is_ipv6()).map_err(|e| e.to_string())?;
            let stream = socket.connect(peer).await.map_err(|e| e.to_string())?;
            let _ = stream.set_nodelay(true);
            tls.alpn_protocols.clear();
            let host = rustls::pki_types::ServerName::try_from(host).map_err(|e| e.to_string())?;
            let stream = TlsConnector::from(Arc::new(tls)).connect(host, stream).await.map_err(|e| e.to_string())?;
            return Ok(Connection::Dot(Dot::start(stream)));
        }
        if matches!(protocol, ProtocolKind::H2) {
            let socket = if ip.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }
                .map_err(|e| e.to_string())?;
            crate::sys::bind_device(SockRef::from(&socket), self.device, ip.is_ipv6()).map_err(|e| e.to_string())?;
            let stream = socket.connect(peer).await.map_err(|e| e.to_string())?;
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let host = rustls::pki_types::ServerName::try_from(host).map_err(|e| e.to_string())?;
            let stream = TlsConnector::from(Arc::new(tls)).connect(host, stream).await.map_err(|e| e.to_string())?;
            if stream.get_ref().1.alpn_protocol() != Some(&b"h2"[..]) { return Err("Resolver did not negotiate HTTP/2.".into()); }
            let (sender, driver) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await.map_err(|e| e.to_string())?;
            tokio::spawn(driver);
            return Ok(Connection::H2(sender));
        }
        let domain = if ip.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
        let address = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let udp = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
        crate::sys::bind_device(SockRef::from(&udp), self.device, ip.is_ipv6()).map_err(|e| e.to_string())?;
        udp.bind(&address.parse::<SocketAddr>().expect("fixed bind address").into()).map_err(|e| e.to_string())?;
        udp.set_nonblocking(true).map_err(|e| e.to_string())?;
        let mut endpoint = Endpoint::new(quinn::EndpointConfig::default(), None, UdpSocket::from(udp),
            Arc::new(quinn::TokioRuntime)).map_err(|e| e.to_string())?;
        tls.alpn_protocols = vec![if port == 853 { b"doq".to_vec() } else { b"h3".to_vec() }];
        let mut client = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).map_err(|e| e.to_string())?));
        // Android refuses a batch of packets for the tunnel's interface, and quinn drops the refused one.
        // Queries are too small to gain from batches anywhere.
        let mut transport = quinn::TransportConfig::default();
        transport.enable_segmentation_offload(false);
        client.transport_config(Arc::new(transport));
        endpoint.set_default_client_config(client);
        let conn = endpoint.connect(peer, host).map_err(|e| e.to_string())?
            .await.map_err(|e| e.to_string())?;
        if port == 853 {
            return Ok(Connection::Doq(conn, Arc::new(endpoint)));
        }
        let quic = conn.clone();
        let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(conn)).await.map_err(|e| e.to_string())?;
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await; });
        Ok(Connection::H3(sender, quic, Arc::new(endpoint)))
    }

    /// A DoH POST for a query of `length` bytes. The length is sent because
    /// Cloudflare answers an HTTP/3 POST without it with 400 or 405.
    fn doh<T>(&self, body: T, length: usize) -> Result<Request<T>, String> {
        Request::post(self.doh_uri.clone())
            .header(header::CONTENT_TYPE, DNS_TYPE).header(header::ACCEPT, DNS_TYPE)
            .header(header::CONTENT_LENGTH, length)
            .body(body).map_err(|e| e.to_string())
    }

    async fn exchange(&self, connection: Connection, query: Query<'_>) -> Result<Vec<u8>, String> {
        let wire = query.wire;
        let reply = match connection {
            Connection::H2(mut sender) => {
                let reply = sender.send_request(self.doh(Full::new(Bytes::copy_from_slice(wire)), wire.len())?)
                    .await.map_err(|e| e.to_string())?;
                check_doh(reply.status(), reply.headers())?;
                let body = Limited::new(reply.into_body(), LIMIT).collect().await.map_err(|e| e.to_string())?;
                body.to_bytes().to_vec()
            }
            Connection::H3(mut sender, _, _endpoint) => {
                let mut stream = sender.send_request(self.doh((), wire.len())?).await.map_err(|e| e.to_string())?;
                stream.send_data(Bytes::copy_from_slice(wire)).await.map_err(|e| e.to_string())?;
                stream.finish().await.map_err(|e| e.to_string())?;
                let reply = stream.recv_response().await.map_err(|e| e.to_string())?;
                check_doh(reply.status(), reply.headers())?;
                let mut body = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await.map_err(|e| e.to_string())? {
                    if chunk.remaining() > LIMIT - body.len() { return Err("Oversized HTTP/3 DNS response.".into()); }
                    let length = chunk.remaining();
                    body.extend_from_slice(&chunk.copy_to_bytes(length));
                }
                body
            }
            Connection::Dot(dot) => dot.query(wire).await?,
            Connection::DnsCrypt(session) => session.query(wire).await?,
            Connection::Doq(connection, _endpoint) => {
                let (mut send, mut recv) = connection.open_bi().await.map_err(|e| e.to_string())?;
                send.write_all(&doq_query(wire)).await.map_err(|e| e.to_string())?;
                send.finish().map_err(|e| e.to_string())?;
                let frame = recv.read_to_end(LIMIT + 2).await.map_err(|e| e.to_string())?;
                doq_reply(frame, [wire[0], wire[1]])?
            }
        };
        (query.validate)(&reply, wire)?;
        Ok(reply)
    }
}

/// Checks a resolver's reply to `query`. A SERVFAIL is the resolver's answer
/// for that one name (Quad9 gives it for names whose DNSSEC fails), so it goes
/// back to the client like any other answer. Treating it as a failed
/// connection dropped the shared connection and reconnected to every address
/// over both protocols for each such name, which stalled the other lookups
/// in flight. A REFUSED says the resolver will not serve this tunnel's
/// address at all, so the next address is tried, and setup fails when none
/// answers.
fn check_reply(reply: &[u8], query: &[u8]) -> Result<(), String> {
    if reply.len() < 12 || query.len() < 2 || reply[..2] != query[..2] || reply[2] & 0x80 == 0 {
        return Err("Invalid encrypted DNS reply.".into());
    }
    if reply[3] & 15 == 5 { return Err(format!("{REFUSED} (DNS rcode 5).")); }
    Ok(())
}

fn doq_query(query: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(query.len() + 2);
    frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
    frame.extend_from_slice(query);
    frame[2..4].fill(0);
    frame
}

fn doq_reply(mut frame: Vec<u8>, id: [u8; 2]) -> Result<Vec<u8>, String> {
    if frame.len() < 14 || frame.len() > LIMIT + 2 ||
        frame[..2] != ((frame.len() - 2) as u16).to_be_bytes() || frame[2..4] != [0, 0] {
        return Err("Invalid DoQ frame.".into());
    }
    frame[2..4].copy_from_slice(&id);
    Ok(frame.split_off(2))
}

fn check_doh(status: StatusCode, headers: &http::HeaderMap) -> Result<(), String> {
    if matches!(status, StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS) {
        return Err(format!("{REFUSED} (HTTP {status})."));
    }
    if status != StatusCode::OK { return Err(format!("DoH resolver returned HTTP {status}.")); }
    if !headers.get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.split(';').next().is_some_and(|kind| kind.trim().eq_ignore_ascii_case(DNS_TYPE))) {
        return Err("DoH resolver returned an invalid content type.".into());
    }
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_working_protocol_until_it_fails() {
        let prefer_h2 = AtomicBool::new(false);
        let primary = ProtocolKind::H3;
        let alternate = ProtocolKind::H2;
        let runtime = crate::control_http::runtime().unwrap();
        for (working, expected) in [
            (alternate, vec![primary, alternate]),
            (alternate, vec![alternate]),
            (primary, vec![alternate, primary]),
            (primary, vec![primary]),
        ] {
            let attempts = std::sync::Mutex::new(Vec::new());
            let reply = runtime.block_on(query_with_fallback(primary, alternate, &prefer_h2, None, |protocol| {
                attempts.lock().unwrap().push(protocol);
                std::future::ready(if protocol == working { Ok(protocol) } else { Err("Unavailable".into()) })
            }));
            assert_eq!(reply.unwrap(), working);
            assert_eq!(attempts.into_inner().unwrap(), expected);
        }
    }

    #[test]
    fn a_refusal_does_not_switch_protocols() {
        let prefer_h2 = AtomicBool::new(false);
        let attempts = std::sync::Mutex::new(Vec::new());
        let runtime = crate::control_http::runtime().unwrap();
        let reply = runtime.block_on(query_with_fallback(ProtocolKind::H3, ProtocolKind::H2, &prefer_h2, None, |protocol| {
            attempts.lock().unwrap().push(protocol);
            std::future::ready(Err::<ProtocolKind, _>(format!("{REFUSED} (HTTP 403 Forbidden).")))
        }));
        assert!(is_refusal(&reply.unwrap_err()));
        assert_eq!(attempts.into_inner().unwrap(), [ProtocolKind::H3]);
        assert!(!prefer_h2.load(Ordering::Relaxed));
    }

    #[test]
    fn a_hedged_probe_keeps_whichever_protocol_answers_first() {
        let runtime = crate::control_http::runtime().unwrap();
        let hedge = Some(Duration::from_millis(20));
        // DoH3 stalls (UDP blocked): HTTP/2 answers well before DoH3's budget runs out.
        let prefer_h2 = AtomicBool::new(false);
        let started = std::time::Instant::now();
        let reply = runtime.block_on(query_with_fallback(ProtocolKind::H3, ProtocolKind::H2, &prefer_h2, hedge, |protocol| async move {
            if protocol == ProtocolKind::H3 { tokio::time::sleep(Duration::from_secs(5)).await; }
            Ok::<_, String>(protocol)
        }));
        assert_eq!(reply.unwrap(), ProtocolKind::H2);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(prefer_h2.load(Ordering::Relaxed));

        // DoH3 is slow but still first: it stays the working protocol.
        let prefer_h2 = AtomicBool::new(false);
        let reply = runtime.block_on(query_with_fallback(ProtocolKind::H3, ProtocolKind::H2, &prefer_h2, hedge, |protocol| async move {
            let delay = if protocol == ProtocolKind::H3 { 40 } else { 400 };
            tokio::time::sleep(Duration::from_millis(delay)).await;
            Ok::<_, String>(protocol)
        }));
        assert_eq!(reply.unwrap(), ProtocolKind::H3);
        assert!(!prefer_h2.load(Ordering::Relaxed));

        // Both fail: the error comes back.
        let prefer_h2 = AtomicBool::new(false);
        let reply = runtime.block_on(query_with_fallback(ProtocolKind::H3, ProtocolKind::H2, &prefer_h2, hedge, |_| async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            Err::<ProtocolKind, _>("Unavailable".to_owned())
        }));
        assert!(reply.is_err());
        assert!(!prefer_h2.load(Ordering::Relaxed));
    }

    #[test]
    fn passes_servfail_through_but_not_refused() {
        let query = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let reply = |rcode: u8| { let mut reply = query; reply[2] = 0x81; reply[3] = 0x80 | rcode; reply };
        assert!(check_reply(&reply(0), &query).is_ok());
        assert!(check_reply(&reply(2), &query).is_ok());
        assert!(check_reply(&reply(3), &query).is_ok());
        assert!(is_refusal(&check_reply(&reply(5), &query).unwrap_err()));
        assert!(is_refusal(&check_doh(StatusCode::FORBIDDEN, &http::HeaderMap::new()).unwrap_err()));
        assert!(is_refusal(&check_doh(StatusCode::TOO_MANY_REQUESTS, &http::HeaderMap::new()).unwrap_err()));
        assert!(!is_refusal(&check_doh(StatusCode::BAD_GATEWAY, &http::HeaderMap::new()).unwrap_err()));
        assert!(check_reply(&query, &query).is_err());
        let mut other = reply(0); other[1] = 0;
        assert!(check_reply(&other, &query).is_err());
    }

    #[test]
    fn doq_enforces_wire_id_and_length() {
        let mut message = [0; 12];
        message[..2].copy_from_slice(&[0x12, 0x34]);
        let mut frame = doq_query(&message);
        assert_eq!(&frame[..4], &[0, 12, 0, 0]);
        assert_eq!(doq_reply(frame.clone(), [0x12, 0x34]).unwrap(), message);
        frame[3] = 1;
        assert!(doq_reply(frame.clone(), [0, 0]).is_err());
        frame[3] = 0;
        frame.pop();
        assert!(doq_reply(frame, [0, 0]).is_err());
    }
}
