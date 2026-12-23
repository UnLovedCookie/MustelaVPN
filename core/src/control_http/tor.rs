//! Only Arti's relay sockets receive the offline firewall mark.
use std::{io, net::SocketAddr, pin::Pin, sync::Arc, task::{Context, Poll}, time::{Duration, Instant}};
use arti_client::{config::TorClientConfigBuilder, TorClient};
use futures::io::{AsyncRead, AsyncWrite};
use tokio::{net::{TcpSocket, TcpStream}, sync::Mutex};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tor_rtcompat::{CompoundRuntime, NetStreamListener, NetStreamProvider, PreferredRuntime,
    RuntimeSubstExt, StreamOps, TcpConnectOptions, TcpListenOptions};

pub(crate) const RELAY_MARK: u32 = 42428;

#[derive(Clone, Debug)]
struct RelaySockets;

struct RelayStream(Compat<TcpStream>);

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
        let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
        if !cfg!(test) { crate::sys::mark_socket(socket2::SockRef::from(&socket), RELAY_MARK)?; }
        crate::sys::use_bbr(socket2::SockRef::from(&socket));
        if let Some(size) = *options.common().send_buffer_size() {
            socket.set_send_buffer_size(size.min(u32::MAX as usize) as u32)?;
        }
        if let Some(size) = *options.common().recv_buffer_size() {
            socket.set_recv_buffer_size(size.min(u32::MAX as usize) as u32)?;
        }
        Ok(RelayStream(socket.connect(*addr).await?.compat()))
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
static CLIENT: Mutex<Option<CachedClient>> = Mutex::const_new(None);

pub(crate) fn release_idle() {
    if let Ok(mut cached) = CLIENT.try_lock() {
        // Requests time out after 40 seconds, including Tor bootstrap.
        if cached.as_ref().is_some_and(|state| state.used.elapsed() >= Duration::from_secs(60)) {
            *cached = None;
        }
    }
}

/// A client that knows the Tor network. Only one that finished its setup is
/// kept: Arti cannot resume a setup cut off by a timeout or a cancel, and every
/// later request on that client fails. A new one reads what was already
/// downloaded from Arti's cache.
async fn client() -> Result<Arc<TorClient<Runtime>>, String> {
    let mut cached = CLIENT.lock().await;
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
    // Unit tests run unprivileged, so they keep Tor's state in a temp dir.
    let (state_dir, cache_dir) = if cfg!(test) {
        (std::env::temp_dir().join("mustela-test-arti-state"), std::env::temp_dir().join("mustela-test-arti-cache"))
    } else {
        (crate::sys::path("/usr/local/mustela/state/arti-state"), crate::sys::path("/usr/local/mustela/state/arti-cache"))
    };
    #[cfg_attr(not(target_os = "android"), allow(unused_mut))]
    let mut builder = TorClientConfigBuilder::from_directories(state_dir, cache_dir);
    // Android keeps these in the app's private storage, which Arti cannot
    // check the way it checks a desktop path: only this app can read it.
    #[cfg(target_os = "android")]
    builder.storage().permissions().dangerously_trust_everyone();
    let config = builder.build().map_err(|error| error.to_string())?;
    let client = TorClient::with_runtime(runtime.with_tcp_provider(RelaySockets))
        .config(config).create_unbootstrapped().map_err(|error| error.to_string())?;
    client.bootstrap().await.map_err(|error| format!("Tor bootstrap failed: {error}"))?;
    *cached = Some(CachedClient {client: Arc::clone(&client), used: Instant::now(), path});
    Ok(client)
}

pub(crate) async fn connect(host: &str) -> Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin, String> {
    let client = client().await?;
    // Each setup connection gets its own circuit, so two registrations never
    // share an exit address, even when they run within minutes of each other.
    let mut prefs = arti_client::StreamPrefs::new();
    prefs.isolate_every_stream();
    client.connect_with_prefs((host, 443), &prefs).await.map(FuturesAsyncReadCompatExt::compat)
        .map_err(|error| format!("Tor connection to {host} failed: {error}"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn relay_path_is_stable_while_routes_stay_put() {
        assert_eq!(super::relay_path(), super::relay_path());
    }

    /// Over the real Tor network: `cargo test -p mustela-core --lib retry_after_a_timeout -- --ignored`.
    #[test]
    #[ignore]
    fn a_retry_after_a_timeout_connects() {
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("mustela-test-arti-cache"));
        let connect = |limit| crate::control_http::wait(std::time::Duration::from_secs(limit), async {
            super::connect("www.torproject.org").await.map(drop)
        });
        // Too short to learn the Tor network from an empty cache.
        connect(1).expect_err("the first try was not cut off");
        connect(40).expect("the retry");
    }
}
