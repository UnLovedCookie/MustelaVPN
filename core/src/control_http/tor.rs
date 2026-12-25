//! Tor for setup requests, straight or through a bridge where a network blocks
//! Tor. Only the sockets to relays and bridges receive the offline firewall mark.
use super::bridges::{self, Bridge};
use std::{io, net::SocketAddr, pin::Pin, sync::Arc, task::{Context, Poll}, time::{Duration, Instant}};
use arti_client::{config::{BoolOrAuto, BridgeConfigBuilder, TorClientConfigBuilder}, TorClient};
use futures::io::{AsyncRead, AsyncWrite};
use tokio::{net::TcpSocket, sync::Mutex, time::timeout};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tor_rtcompat::{CompoundRuntime, NetStreamListener, NetStreamProvider, PreferredRuntime,
    RuntimeSubstExt, StreamOps, TcpConnectOptions, TcpListenOptions};

pub(crate) const RELAY_MARK: u32 = 42428;

/// How long the way that worked last gets before the other one is tried too,
/// and how long Tor gets when neither has worked on this network yet.
const PROVEN_HEAD_START: Duration = Duration::from_secs(20);
const HEAD_START: Duration = Duration::from_secs(10);

/// Connects Arti to relays, or only to these bridges when there are any.
#[derive(Clone, Debug)]
struct RelaySockets(Arc<[Bridge]>);

trait Wire: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin> Wire for T {}

struct RelayStream(Compat<Box<dyn Wire>>);

impl RelayStream {
    fn new(wire: impl Wire + 'static) -> Self { Self((Box::new(wire) as Box<dyn Wire>).compat()) }
}

impl StreamOps for RelayStream {}

impl AsyncRead for RelayStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for RelayStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_close(cx)
    }
}

enum NoListener {}
impl NetStreamListener for NoListener {
    type Stream = RelayStream;
    type Incoming = futures::stream::Empty<io::Result<(RelayStream, SocketAddr)>>;
    fn incoming(self) -> Self::Incoming { match self {} }
    fn local_addr(&self) -> io::Result<SocketAddr> { Err(io::ErrorKind::Unsupported.into()) }
}

#[async_trait::async_trait]
impl NetStreamProvider for RelaySockets {
    type Stream = RelayStream;
    type Listener = NoListener;
    type ConnectOptions = TcpConnectOptions;
    type ListenOptions = TcpListenOptions;

    async fn connect(&self, addr: &SocketAddr, options: &Self::ConnectOptions) -> io::Result<Self::Stream> {
        if !self.0.is_empty() {
            let bridge = self.0.iter().find(|bridge| bridge.address == *addr).ok_or(io::ErrorKind::AddrNotAvailable)?;
            return bridge.connect().await.map(RelayStream::new);
        }
        #[cfg(test)]
        if tests::TOR_BLOCKED.load(std::sync::atomic::Ordering::Relaxed) { return std::future::pending().await; }
        let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
        if !cfg!(test) { crate::sys::mark_socket(socket2::SockRef::from(&socket), RELAY_MARK)?; }
        crate::sys::use_bbr(socket2::SockRef::from(&socket));
        if let Some(size) = *options.common().send_buffer_size() {
            socket.set_send_buffer_size(size.min(u32::MAX as usize) as u32)?;
        }
        if let Some(size) = *options.common().recv_buffer_size() {
            socket.set_recv_buffer_size(size.min(u32::MAX as usize) as u32)?;
        }
        socket.connect(*addr).await.map(RelayStream::new)
    }

    async fn listen(&self, _: &SocketAddr, _: &Self::ListenOptions) -> io::Result<Self::Listener> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

type Runtime = CompoundRuntime<PreferredRuntime, PreferredRuntime, PreferredRuntime,
    RelaySockets, PreferredRuntime, PreferredRuntime, PreferredRuntime>;
struct CachedClient {
    client: Arc<TorClient<Runtime>>,
    used: Instant,
    /// The source addresses relay sockets got when the client was made.
    path: RelayPath,
}

/// The source addresses the system picks for a relay socket, per family.
type RelayPath = [Option<std::net::IpAddr>; 2];

/// Where a new relay socket would leave from now. Arti keeps its relay
/// connections and circuits, and a VPN tunnel going up or down moves relay
/// traffic onto a path where the old connections' source address is no longer
/// valid: their packets are dropped, and a request waits for an exit that
/// never answers. Connecting a UDP socket sends nothing; it only routes.
fn relay_path() -> RelayPath {
    let source = |target: SocketAddr| -> Option<std::net::IpAddr> {
        let domain = if target.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
        let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, None).ok()?;
        crate::sys::mark_socket(socket2::SockRef::from(&socket), RELAY_MARK).ok()?;
        socket.connect(&target.into()).ok()?;
        socket.local_addr().ok()?.as_socket().map(|address| address.ip())
    };
    [source(SocketAddr::from(([1, 1, 1, 1], 443))),
        source(SocketAddr::from(([0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111], 443)))]
}
/// How relays are reached.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Way { Straight, Bridged }

impl Way {
    fn other(self) -> Way { match self { Way::Straight => Way::Bridged, Way::Bridged => Way::Straight } }
}

/// One client per `Way`.
static CLIENTS: [Mutex<Option<CachedClient>>; 2] = [const { Mutex::const_new(None) }; 2];
/// The way that last reached a server, and the network path it did so on.
static WORKED: std::sync::Mutex<Option<(RelayPath, Way)>> = std::sync::Mutex::new(None);

fn worked() -> std::sync::MutexGuard<'static, Option<(RelayPath, Way)>> {
    WORKED.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn release_idle() {
    for client in &CLIENTS {
        let Ok(mut cached) = client.try_lock() else { continue };
        // Requests time out within 80 seconds, including Tor bootstrap.
        if cached.as_ref().is_some_and(|state| state.used.elapsed() >= Duration::from_secs(90)) {
            *cached = None;
        }
    }
}

/// Lets the client go, as `release_idle` does during a long download.
#[cfg(test)]
pub(super) fn forget() {
    *CLIENTS[Way::Straight as usize].try_lock().expect("an idle Tor client") = None;
}

/// Where Tor keeps `name`. Unit tests run unprivileged, so they use a temp dir.
pub(super) fn state(name: &str) -> std::path::PathBuf {
    if !cfg!(test) { return crate::sys::path(&format!("/usr/local/mustela/state/{name}")); }
    let folder = std::env::temp_dir().join("mustela-test-state");
    let _ = std::fs::create_dir_all(&folder);
    folder.join(name)
}

/// A client that knows the Tor network. Only one that finished its setup is
/// kept: Arti cannot resume a setup cut off by a timeout or a cancel, and every
/// later request on that client fails. A new one reads what was already
/// downloaded from Arti's cache.
async fn client(way: Way) -> Result<Arc<TorClient<Runtime>>, String> {
    let mut cached = CLIENTS[way as usize].lock().await;
    let path = relay_path();
    if let Some(state) = cached.as_mut() {
        if state.path == path {
            state.used = Instant::now();
            return Ok(Arc::clone(&state.client));
        }
        // A tunnel went up or down since the client was made: start afresh
        // rather than send the request over relay connections that are dead.
        crate::diagnostic("INFO", "The network path changed; Tor setup starts a new client.");
        *cached = None;
    }
    let runtime = PreferredRuntime::current().map_err(|error| error.to_string())?;
    // Both ways can run at once, and Arti locks its folders.
    let (state_dir, cache_dir, bridges) = match way {
        Way::Straight => ("arti-state", "arti-cache", Vec::new()),
        Way::Bridged => ("arti-bridge-state", "arti-bridge-cache", bridges::take().await?),
    };
    let mut builder = TorClientConfigBuilder::from_directories(state(state_dir), state(cache_dir));
    // Android keeps these in the app's private storage, which Arti cannot
    // check the way it checks a desktop path: only this app can read it.
    #[cfg(target_os = "android")]
    builder.storage().permissions().dangerously_trust_everyone();
    for bridge in &bridges {
        let line: BridgeConfigBuilder = format!("{} {}", bridge.address, bridge.fingerprint).parse()
            .map_err(|error| format!("Invalid Tor bridge: {error}"))?;
        builder.bridges().bridges().push(line);
    }
    builder.bridges().enabled(BoolOrAuto::Explicit(!bridges.is_empty()));
    let config = builder.build().map_err(|error| error.to_string())?;
    let client = TorClient::with_runtime(runtime.with_tcp_provider(RelaySockets(bridges.as_slice().into())))
        .config(config).create_unbootstrapped().map_err(|error| error.to_string())?;
    client.bootstrap().await.map_err(|error| format!("Tor bootstrap failed: {error}"))?;
    if way == Way::Bridged { bridges::keep(&bridges); }
    *cached = Some(CachedClient {client: Arc::clone(&client), used: Instant::now(), path});
    Ok(client)
}

type TorStream = Compat<arti_client::DataStream>;

async fn connect_by(way: Way, host: &str) -> Result<TorStream, String> {
    let client = client(way).await?;
    // Each setup connection gets its own circuit, so two registrations never
    // share an exit address, even when they run within minutes of each other.
    let mut prefs = arti_client::StreamPrefs::new();
    prefs.isolate_every_stream();
    let stream = client.connect_with_prefs((host, 443), &prefs).await
        .map_err(|error| format!("Tor connection to {host} failed: {error}"))?;
    *worked() = Some((relay_path(), way));
    Ok(FuturesAsyncReadCompatExt::compat(stream))
}

/// Connects to `host` over Tor. On a network that blocks Tor the first try
/// hangs or fails, and a bridge is tried beside it. Whichever connects first is
/// used, and goes first next time.
pub(crate) async fn connect(host: &str) -> Result<TorStream, String> {
    let path = relay_path();
    let proven = worked().filter(|(on, _)| *on == path).map(|(_, way)| way);
    let way = proven.unwrap_or(Way::Straight);
    let mut first = std::pin::pin!(connect_by(way, host));
    let failed = match timeout(if proven.is_some() { PROVEN_HEAD_START } else { HEAD_START }, &mut first).await {
        Ok(Ok(stream)) => return Ok(stream),
        // Tor works on this network, so a bridge would fail to reach this host too.
        Ok(Err(error)) if proven == Some(Way::Straight) => return Err(error),
        Ok(Err(error)) => Some(error),
        Err(_) => None,
    };
    crate::diagnostic("INFO", match way.other() {
        Way::Bridged => "Tor did not connect; trying a bridge.",
        Way::Straight => "The Tor bridge did not connect; trying Tor without one.",
    });
    let mut second = std::pin::pin!(connect_by(way.other(), host));
    let (first, second) = match failed {
        Some(error) => (error, second.await),
        None => tokio::select! {
            result = &mut first => match result { Ok(stream) => return Ok(stream), Err(error) => (error, second.await) },
            result = &mut second => match result {
                Ok(stream) => return Ok(stream),
                Err(error) => {
                    crate::diagnostic("INFO", &error);
                    (error, first.await)
                }
            },
        },
    };
    second.map_err(|second| format!("{first}; {second}"))
}

#[cfg(test)]
mod tests {
    pub(super) static TOR_BLOCKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// Over real bridges: `cargo test -p mustela-core --lib live_bridge_when -- --ignored --nocapture`.
    #[test]
    #[ignore = "needs the Internet"]
    fn live_bridge_when_tor_is_blocked() {
        TOR_BLOCKED.store(true, std::sync::atomic::Ordering::Relaxed);
        for name in ["arti-bridge-state", "arti-bridge-cache"] { let _ = std::fs::remove_dir_all(super::state(name)); }
        let _ = std::fs::remove_file(super::state("tor-bridges"));
        for limit in [80, 20] {
            let start = std::time::Instant::now();
            let result = crate::control_http::wait(std::time::Duration::from_secs(limit), super::connect("www.torproject.org"));
            println!("{:?} after {:?}", result.as_ref().map(drop), start.elapsed());
            result.expect("the bridge");
        }
        assert!(super::state("tor-bridges").exists());
        TOR_BLOCKED.store(false, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn relay_path_is_stable_while_routes_stay_put() {
        assert_eq!(super::relay_path(), super::relay_path());
    }

    /// Over the real Tor network: `cargo test -p mustela-core --lib retry_after_a_timeout -- --ignored`.
    #[test]
    #[ignore]
    fn a_retry_after_a_timeout_connects() {
        let _ = std::fs::remove_dir_all(super::state("arti-cache"));
        let connect = |limit| crate::control_http::wait(std::time::Duration::from_secs(limit), async {
            super::connect("www.torproject.org").await.map(drop)
        });
        // Too short to learn the Tor network from an empty cache.
        connect(1).expect_err("the first try was not cut off");
        connect(40).expect("the retry");
    }
}
