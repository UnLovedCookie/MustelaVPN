//! Fixed HTTPS endpoints used by the privileged service for setup and metadata.
mod bridges;
pub(crate) mod chrome_tls;
pub(crate) mod tor;
use crate::kill_switch::SetupRoute;
use bytes::Bytes;
use http::{Request, Method, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::TokioIo;
use std::{cell::RefCell, future::Future, net::Ipv4Addr, sync::{atomic::{AtomicBool, Ordering}, Arc, OnceLock}, thread::LocalKey, time::Duration};
use tokio::{io::{AsyncRead, AsyncWrite}, net::TcpStream, runtime::Runtime};
use tokio_rustls::TlsConnector;

pub(crate) const WARP_HOST: &str = "api.cloudflareclient.com";
pub(crate) const SETUP_MARK: u32 = 42429;
pub(crate) const LIMIT: usize = 65_536;
/// The User-Agent of an Android app that sets none of its own, for requests
/// to providers. A name of Mustela's would tell its users apart.
pub(crate) const APP_AGENT: &str = "okhttp/4.12.0";

pub(crate) fn runtime() -> Result<&'static Runtime, String> {
    static RUNTIME: OnceLock<Result<Runtime, String>> = OnceLock::new();
    RUNTIME.get_or_init(|| tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2).enable_all().build().map_err(|error| error.to_string()))
        .as_ref().map_err(Clone::clone)
}

/// Setup requests are one-shot, so they never resume a TLS session. A
/// resumption ticket would let the server link two connections, such as two
/// WARP registrations made over different Tor circuits.
fn oneshot_tls() -> Arc<rustls::ClientConfig> {
    static TLS: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    TLS.get_or_init(|| {
        let mut config = (*tls()).clone();
        config.resumption = rustls::client::Resumption::disabled();
        Arc::new(config)
    }).clone()
}

pub(crate) fn tls() -> Arc<rustls::ClientConfig> {
    static TLS: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    TLS.get_or_init(|| {
        let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions().expect("AWS-LC supports TLS 1.2 and 1.3")
            .with_root_certificates(roots).with_no_client_auth())
    }).clone()
}

pub(crate) struct Reply {
    pub status: u16,
    pub body: String,
}

struct Driver(tokio::task::AbortHandle);
impl Drop for Driver {
    fn drop(&mut self) { self.0.abort(); }
}

async fn exchange(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    host: &str,
    request: Request<Full<Bytes>>,
) -> Result<(http::Response<hyper::body::Incoming>, Driver), String> {
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| "Invalid setup host")?;
    let stream = TlsConnector::from(oneshot_tls()).connect(name, stream).await
        .map_err(|error| format!("TLS handshake failed: {error}"))?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await
        .map_err(|error| format!("HTTPS setup failed: {error}"))?;
    let driver = Driver(tokio::spawn(connection).abort_handle());
    let response = sender.send_request(request).await.map_err(|_| "HTTPS request failed")?;
    Ok((response, driver))
}

pub(crate) async fn send(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    host: &str,
    request: Request<Full<Bytes>>,
    limit: usize,
) -> Result<Reply, String> {
    let (response, _driver) = exchange(stream, host, request).await?;
    let status = response.status().as_u16();
    let bytes = Limited::new(response.into_body(), limit).collect().await
        .map_err(|_| "Invalid or oversized HTTPS response")?.to_bytes();
    let body = String::from_utf8(bytes.to_vec()).map_err(|_| "HTTPS response was not UTF-8")?;
    Ok(Reply { status, body })
}

/// A setup connection, direct or through Tor.
trait Io: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Io for T {}

/// One request for `request_like_app`.
struct AppCall { host: String, path: String, method: Method, headers: Vec<(String, String)>, body: String }

/// The request `call` describes, for HTTP/2 (`:authority` from the URI, no
/// connection headers) or HTTP/1.1 (a Host header and a closed connection).
fn app_request(call: &AppCall, http2: bool) -> Result<Request<Full<Bytes>>, String> {
    let mut builder = Request::builder().method(call.method.clone());
    builder = if http2 {
        builder.version(http::Version::HTTP_2).uri(format!("https://{}{}", call.host, call.path))
    } else {
        builder.uri(&call.path).header(header::HOST, &call.host)
    };
    for (name, value) in &call.headers { builder = builder.header(name, value); }
    // OkHttp adds gzip after the app's headers; an app whose client sends its
    // own (curl, earlier in its order) names it in `headers` instead.
    if !call.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("accept-encoding")) {
        builder = builder.header(header::ACCEPT_ENCODING, "gzip");
    }
    if !http2 { builder = builder.header(header::CONNECTION, "close"); }
    builder.body(Full::new(Bytes::copy_from_slice(call.body.as_bytes())))
        .map_err(|_| "Invalid HTTPS setup request headers.".to_owned())
}

/// Sends requests on an open connection: one, or with HTTP/2 many, also at once.
enum Sender { One(http1::SendRequest<Full<Bytes>>), Many(http2::SendRequest<Full<Bytes>>) }

/// An open connection to a provider's API.
struct AppConnection {
    sender: Sender,
    /// Set once a request on it failed or was cut off.
    broken: Arc<AtomicBool>,
    driver: Arc<Driver>,
}

impl AppConnection {
    /// Opens it with a TLS handshake shaped like the `client` app's (see `chrome_tls`) instead of rustls'.
    async fn open(stream: impl Io, client: chrome_tls::Profile, host: &str) -> Result<Self, String> {
        let stream = chrome_tls::connect_as(client, stream, host).await
            .map_err(|error| format!("TLS handshake failed: {error}"))?;
        let http2 = stream.alpn().as_deref() == Some(&b"h2"[..]);
        Self::start(stream, http2).await.map_err(|error| format!("HTTPS setup failed: {error}"))
    }

    async fn start(stream: impl Io, http2: bool) -> hyper::Result<Self> {
        let (sender, driver) = if http2 {
            let (sender, connection) = http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                // OkHttp's window sizes.
                .initial_stream_window_size(1 << 24).initial_connection_window_size(1 << 24)
                .handshake(TokioIo::new(stream)).await?;
            (Sender::Many(sender), tokio::spawn(connection))
        } else {
            let (sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
            (Sender::One(sender), tokio::spawn(connection))
        };
        Ok(Self { sender, broken: Arc::default(), driver: Arc::new(Driver(driver.abort_handle())) })
    }

    /// The same connection for another request, when it can carry one.
    fn share(&self) -> Option<Self> {
        let Sender::Many(sender) = &self.sender else { return None };
        if sender.is_closed() || self.broken.load(Ordering::Relaxed) { return None; }
        Some(Self { sender: Sender::Many(sender.clone()), broken: self.broken.clone(), driver: self.driver.clone() })
    }

    /// Sends `call` and reads the (possibly compressed) reply.
    async fn exchange(mut self, call: AppCall, limit: usize) -> Result<Reply, String> {
        /// A timeout or a cancel drops the exchange midway, so only a finished one clears this.
        struct Unfinished(Option<Arc<AtomicBool>>);
        impl Drop for Unfinished {
            fn drop(&mut self) { if let Some(broken) = &self.0 { broken.store(true, Ordering::Relaxed); } }
        }
        let mut unfinished = Unfinished(Some(self.broken.clone()));
        let request = app_request(&call, matches!(self.sender, Sender::Many(_)))?;
        let response = match &mut self.sender {
            Sender::One(sender) => sender.send_request(request).await,
            Sender::Many(sender) => sender.send_request(request).await,
        }.map_err(|_| "HTTPS request failed")?;
        let reply = app_reply(response, limit).await?;
        unfinished.0 = None;
        Ok(reply)
    }
}

/// The connection that the requests of one `session` share.
type Session = Arc<tokio::sync::Mutex<Option<(Route, AppConnection)>>>;

thread_local! { static SESSION: RefCell<Option<Session>> = const { RefCell::new(None) }; }

/// Runs `work` with its app requests to one host (`request_like_app`, `request_like_curl`) on one
/// connection, as the providers' own apps do. Each connection of its own costs a Tor circuit and a
/// TLS handshake, seconds each. Use it only for requests that name the same account or device
/// anyway: a new identity needs a session, and so a circuit, of its own.
pub(crate) fn session<T>(work: impl FnOnce() -> T) -> T { with_local(&SESSION, Some(Session::default()), work) }

/// Makes the current `session` open a new connection for its next request, before it sends another identity's.
pub(crate) fn new_connection() { SESSION.with_borrow_mut(|slot| if slot.is_some() { *slot = Some(Session::default()); }); }

/// Runs `work` with the thread's `slot` set to `value`, and restores it afterwards.
fn with_local<V: 'static, T>(slot: &'static LocalKey<RefCell<V>>, value: V, work: impl FnOnce() -> T) -> T {
    struct Restore<V: 'static>(&'static LocalKey<RefCell<V>>, Option<V>);
    impl<V> Drop for Restore<V> {
        fn drop(&mut self) { if let Some(value) = self.1.take() { self.0.replace(value); } }
    }
    let _restore = Restore(slot, Some(slot.replace(value)));
    work()
}

/// Runs `first`, and `second` beside it on another thread, with the same session, route and
/// cancellation.
pub(crate) fn both<A, B: Send>(first: impl FnOnce() -> A, second: impl FnOnce() -> B + Send) -> (A, B) {
    let source = crate::attempt::source();
    let (session, pin, tunnel) = (SESSION.with_borrow(Clone::clone), PIN.with_borrow(Clone::clone), TUNNEL.with_borrow(Clone::clone));
    std::thread::scope(|scope| {
        let second = scope.spawn(move || {
            SESSION.set(session);
            PIN.set(pin);
            TUNNEL.set(tunnel);
            crate::attempt::scoped(source, second)
        });
        let first = first();
        (first, second.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic)))
    })
}

/// Sends `call` on the `session`'s connection when it has one for this `route`, else on a new one,
/// which the session keeps.
async fn app_send(session: Option<Session>, route: Route, client: chrome_tls::Profile, call: AppCall, limit: usize) -> Result<Reply, String> {
    let Some(session) = session else {
        return AppConnection::open(route.connect().await?, client, &call.host).await?.exchange(call, limit).await;
    };
    // Held while connecting, so that requests made at once share the connection.
    let mut kept = session.lock().await;
    let shared = kept.as_ref().filter(|(on, _)| *on == route).and_then(|(_, connection)| connection.share());
    let connection = match shared {
        Some(connection) => connection,
        None => {
            let connection = AppConnection::open(route.connect().await?, client, &call.host).await?;
            *kept = connection.share().map(|shared| (route, shared));
            connection
        }
    };
    drop(kept);
    connection.exchange(call, limit).await
}

async fn app_reply(response: http::Response<hyper::body::Incoming>, limit: usize) -> Result<Reply, String> {
    let status = response.status().as_u16();
    let encoding = response.headers().get(header::CONTENT_ENCODING).map(|value| value.as_bytes().to_ascii_lowercase());
    let bytes = Limited::new(response.into_body(), limit).collect().await
        .map_err(|_| "Invalid or oversized HTTPS response")?.to_bytes();
    let bytes = match encoding.as_deref() {
        Some(b"gzip") => gunzip(&bytes, limit)?,
        Some(b"deflate") => inflate(&bytes, limit)?,
        _ => bytes.to_vec(),
    };
    let body = String::from_utf8(bytes).map_err(|_| "HTTPS response was not UTF-8")?;
    Ok(Reply { status, body })
}

/// Unpack a `deflate` (zlib) body of up to `limit` bytes once unpacked.
fn inflate(packed: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut body = Vec::new();
    flate2::read::ZlibDecoder::new(packed).take(limit as u64 + 1).read_to_end(&mut body)
        .map_err(|_| "Invalid deflated HTTPS response")?;
    if body.len() > limit { return Err("Invalid or oversized HTTPS response".into()); }
    Ok(body)
}

/// Unpack a gzipped body of up to `limit` bytes once unpacked.
fn gunzip(packed: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut body = Vec::new();
    flate2::read::GzDecoder::new(packed).take(limit as u64 + 1).read_to_end(&mut body)
        .map_err(|_| "Invalid gzipped HTTPS response")?;
    if body.len() > limit { return Err("Invalid or oversized HTTPS response".into()); }
    Ok(body)
}

pub(crate) fn wait<T>(limit: Duration, future: impl Future<Output = Result<T, String>>) -> Result<T, String> {
    crate::attempt::check()?;
    runtime()?.block_on(async {
        tokio::select! {
            result = tokio::time::timeout(limit, future) => result.map_err(|_| "HTTPS setup request timed out".to_owned())?,
            () = async {
                while !crate::attempt::cancelled() { tokio::time::sleep(Duration::from_millis(50)).await; }
            } => Err(crate::attempt::CANCELLED.into()),
        }
    })
}

async fn connect_ipv4(address: Ipv4Addr, port: u16, mark: Option<u32>) -> std::io::Result<TcpStream> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    if let Some(mark) = mark { crate::sys::mark_socket(socket2::SockRef::from(&socket), mark)?; }
    crate::sys::use_bbr(socket2::SockRef::from(&socket));
    socket.connect((address, port).into()).await
}

async fn connect_pinned(host: &str, addresses: &[Ipv4Addr]) -> Result<TcpStream, String> {
    let mut last = format!("No address to reach {host}.");
    for address in addresses {
        match tokio::time::timeout(Duration::from_secs(4), connect_ipv4(*address, 443, None)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last = format!("Could not reach {host}: {error}"),
            Err(_) => last = format!("Could not reach {host}: timed out"),
        }
    }
    Err(last)
}

/// The firewall mark of a direct setup request, which only one the kill switch would block needs.
fn setup_mark(route: SetupRoute) -> Option<u32> { matches!(route, SetupRoute::Direct).then_some(SETUP_MARK) }

/// Connects to `host` on port 443. Sockets with a `mark` never use system DNS.
async fn direct_connect(host: &str, mark: Option<u32>) -> Result<TcpStream, String> {
    let mut last = match lookup(host, mark).await {
        Ok(addresses) => {
            let mut last = String::from("it has no public address");
            for address in addresses {
                match tokio::time::timeout(Duration::from_secs(3), connect_ipv4(address, 443, mark)).await {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(error)) => last = error.to_string(),
                    Err(_) => last = "timed out".into(),
                }
            }
            last
        }
        Err(error) => error,
    };
    // A network can block both resolvers. The kill switch blocks system DNS.
    if mark.is_none() {
        match TcpStream::connect((host, 443)).await {
            Ok(stream) => {
                // Linux switches an open connection's congestion control too.
                crate::sys::use_bbr(socket2::SockRef::from(&stream));
                return Ok(stream);
            }
            Err(error) => last = error.to_string(),
        }
    }
    Err(last)
}

/// DNS over HTTPS resolvers with a JSON API, asked in this order.
const RESOLVERS: [(Ipv4Addr, &str, &str); 2] = [
    (Ipv4Addr::new(1, 1, 1, 1), "cloudflare-dns.com", "/dns-query"),
    (Ipv4Addr::new(8, 8, 8, 8), "dns.google", "/resolve"),
];
/// How long a resolver gets before the next one is asked.
const RESOLVER_WAIT: Duration = Duration::from_millis(1500);

/// The public IPv4 addresses of `host`, asked directly over HTTPS: censoring
/// networks forge answers to plain DNS, and the kill switch blocks it.
async fn lookup(host: &str, mark: Option<u32>) -> Result<Vec<Ipv4Addr>, String> {
    let mut last = String::new();
    for (address, resolver, path) in RESOLVERS {
        let answer = tokio::time::timeout(RESOLVER_WAIT, async {
            let query = Request::get(format!("{path}?name={host}&type=A"))
                .header(header::HOST, resolver).header(header::CONNECTION, "close")
                .header(header::ACCEPT, "application/dns-json")
                .body(Full::new(Bytes::new())).map_err(|error| error.to_string())?;
            let stream = connect_ipv4(address, 443, mark).await.map_err(|error| error.to_string())?;
            let reply = send(stream, resolver, query, LIMIT).await?;
            if reply.status != 200 { return Err(format!("HTTP {}", reply.status)); }
            answers(&reply.body)
        }).await.unwrap_or_else(|_| Err("timed out".into()));
        match answer {
            Ok(addresses) if !addresses.is_empty() => return Ok(addresses),
            Ok(_) => last = format!("{resolver} found no address for it"),
            Err(error) => last = format!("the setup resolver {resolver} failed: {error}"),
        }
    }
    Err(last)
}

/// The hosts of update checks and release downloads.
pub(crate) fn github_host(host: &str) -> bool {
    host == "github.com" || host.ends_with(".githubusercontent.com")
}

/// Windscribe's API refuses Tor exit relays: its edge closes their connections
/// during the TLS handshake. It always connects directly, even with the Tor
/// setting on, and account calls go through an entry layer instead
/// (`windscribe::routed`).
pub(crate) fn refuses_tor(host: &str) -> bool { host == crate::windscribe::HOST }

thread_local! {
    /// The in-process tunnel a pinned host is reached through, when the entry layer is one
    /// (see `setup_tunnel`), instead of the system's routes.
    static TUNNEL: RefCell<Option<std::sync::Arc<crate::tunnel_stream::Dialer>>> = const { RefCell::new(None) };
}

/// Reaches pinned hosts through `tunnel` from now on (None: through the system's routes).
pub(crate) fn set_tunnel(tunnel: Option<std::sync::Arc<crate::tunnel_stream::Dialer>>) { TUNNEL.with(|slot| *slot.borrow_mut() = tunnel); }

async fn connect_tunnel(tunnel: &crate::tunnel_stream::Dialer, host: &str, addresses: &[Ipv4Addr]) -> Result<tokio::io::DuplexStream, String> {
    let mut last = format!("No address to reach {host}.");
    for address in addresses {
        match tunnel.dial(*address, 443).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = format!("Could not reach {host}: {error}"),
        }
    }
    Err(last)
}

thread_local! {
    /// Addresses the current thread's setup requests must connect to instead of
    /// looking their host up (see `pinned`).
    static PIN: RefCell<Option<(String, Vec<Ipv4Addr>)>> = const { RefCell::new(None) };
}

/// Runs `work` with every setup request to `host` made on this thread
/// connecting only to `addresses`. A route into an entry layer is by address,
/// so a request that looked its host up again could be given another address
/// and go around the layer.
pub(crate) fn pinned<T>(host: &str, addresses: &[Ipv4Addr], work: impl FnOnce() -> T) -> T {
    with_local(&PIN, Some((host.to_owned(), addresses.to_vec())), work)
}

fn pin_for(host: &str) -> Option<Vec<Ipv4Addr>> {
    PIN.with(|pin| pin.borrow().as_ref().filter(|(pinned, _)| pinned == host).map(|(_, addresses)| addresses.clone()))
}

/// The IPv4 addresses of `host`, asked of Cloudflare's DNS over HTTPS through
/// the usual setup route (Tor when the setting is on), so the lookup does not
/// go to the network's own resolver.
pub(crate) fn resolve_ipv4(host: &str) -> Result<Vec<Ipv4Addr>, String> {
    if host.is_empty() || !host.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-') {
        return Err("Invalid host name.".into());
    }
    let reply = request("cloudflare-dns.com", &format!("/dns-query?name={host}&type=A"), Method::GET,
        &[("accept", "application/dns-json")], "")?;
    if reply.status != 200 { return Err(format!("The setup resolver returned HTTP {}.", reply.status)); }
    let addresses = answers(&reply.body)?;
    if addresses.is_empty() { return Err(format!("The setup resolver found no address for {host}.")); }
    Ok(addresses)
}

fn answers(body: &str) -> Result<Vec<Ipv4Addr>, String> {
    let data = crate::json::parse(body)?;
    if !matches!(data.get("Status"), Some(crate::json::Json::Number(code)) if *code == 0.0) {
        return Err("The setup resolver could not resolve the host.".into());
    }
    let mut found = Vec::new();
    for answer in data.get("Answer").and_then(crate::json::Json::array).unwrap_or_default() {
        if !matches!(answer.get("type"), Some(crate::json::Json::Number(kind)) if *kind == 1.0) { continue; }
        let Some(address) = answer.get("data").and_then(crate::json::Json::text)
            .and_then(|value| value.parse::<Ipv4Addr>().ok()) else { continue; };
        if crate::riseup_servers::directory::public_ipv4(address) && !found.contains(&address) { found.push(address); }
    }
    Ok(found)
}

/// With the Tor setting on, everything the app fetches itself (provider
/// registration, server and region lists) uses Tor, except the hosts that
/// refuse it (`refuses_tor`), whether or not the kill switch blocks traffic.
fn uses_tor(route: SetupRoute, host: &str) -> bool {
    if refuses_tor(host) { return false; }
    match route {
        SetupRoute::Tor => true,
        SetupRoute::Normal => crate::kill_switch::tor_setup_enabled(),
        SetupRoute::Direct => false,
    }
}

pub(crate) fn request(
    host: &str, path: &str, method: Method, headers: &[(&str, &str)], body: &str,
) -> Result<Reply, String> {
    request_limited(host, path, method, headers, body, LIMIT)
}

/// As `request`, for a response of up to `limit` bytes.
pub(crate) fn request_limited(
    host: &str, path: &str, method: Method, headers: &[(&str, &str)], body: &str, limit: usize,
) -> Result<Reply, String> {
    if !path.starts_with('/') || path.starts_with("//") || path.len() > 2048 || body.len() > LIMIT {
        return Err("Invalid HTTPS setup request.".into());
    }
    let mut builder = Request::builder().method(method).uri(path)
        .header(header::HOST, host).header(header::CONNECTION, "close");
    for (name, value) in headers {
        if !value.is_empty() { builder = builder.header(*name, *value); }
    }
    let request = builder.body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
        .map_err(|_| "Invalid HTTPS setup request headers.")?;
    routed(host, extra(limit), |route| async move { send(route.connect().await?, host, request, limit).await })
}

/// As `request_limited`, shaped the way a phone app's HTTP client (OkHttp)
/// sends it rather than as a bare setup request: HTTP/2 when the server offers
/// it (ALPN h2, falling back to HTTP/1.1), the headers in the order given and
/// nothing else but the gzip `accept-encoding` OkHttp adds, and a gzipped
/// reply unpacked here, over Android's TLS handshake. Used for the providers
/// with an Android app (Proton, WARP, Riseup), so requests do not stand out
/// from that app's.
pub(crate) fn request_like_app(
    host: &str, path: &str, method: Method, headers: &[(&str, &str)], body: &str, limit: usize,
) -> Result<Reply, String> {
    app_exchange(chrome_tls::Profile::Android, app_call(host, path, method, headers, body)?, limit)
}

/// `request_like_app` for an app whose client is curl on OpenSSL
/// (Windscribe's): the same request, over a TLS handshake shaped like that
/// client's rather than rustls'. The certificate is checked as usual.
pub(crate) fn request_like_curl(
    host: &str, path: &str, method: Method, headers: &[(&str, &str)], body: &str, limit: usize,
) -> Result<Reply, String> {
    app_exchange(chrome_tls::Profile::Curl, app_call(host, path, method, headers, body)?, limit)
}

fn app_exchange(client: chrome_tls::Profile, call: AppCall, limit: usize) -> Result<Reply, String> {
    let session = SESSION.with_borrow(Clone::clone);
    routed(&call.host.clone(), extra(limit), |route| app_send(session, route, client, call, limit))
}

fn app_call(host: &str, path: &str, method: Method, headers: &[(&str, &str)], body: &str) -> Result<AppCall, String> {
    if !path.starts_with('/') || path.starts_with("//") || path.len() > 2048 || body.len() > LIMIT {
        return Err("Invalid HTTPS setup request.".into());
    }
    let headers: Vec<(String, String)> = headers.iter().filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect();
    Ok(AppCall { host: host.to_owned(), path: path.to_owned(), method, headers, body: body.to_owned() })
}

/// A long list needs more time than an API reply.
fn extra(limit: usize) -> Duration { Duration::from_secs(if limit > LIMIT { 20 } else { 0 }) }

/// The way a setup request reaches its host.
#[derive(Clone, PartialEq)]
struct Route {
    host: String,
    /// An entry layer's addresses for the host (see `pinned`). They are never reached over Tor.
    pinned: Option<Vec<Ipv4Addr>>,
    tunnel: Option<Arc<crate::tunnel_stream::Dialer>>,
    tor: bool,
    mark: Option<u32>,
}

impl Route {
    async fn connect(&self) -> Result<Box<dyn Io>, String> {
        let host = &self.host;
        Ok(match (&self.pinned, &self.tunnel) {
            (Some(addresses), Some(tunnel)) => Box::new(connect_tunnel(tunnel, host, addresses).await?),
            (Some(addresses), None) => Box::new(connect_pinned(host, addresses).await?),
            _ if self.tor => Box::new(tor::connect(host).await?),
            _ => Box::new(direct_connect(host, self.mark).await.map_err(|error| format!("Could not reach {host}: {error}"))?),
        })
    }
}

/// Runs one setup exchange, `send`, with `host`, over Tor or direct as
/// the kill switch and the Tor setting decide.
/// `extra` is the time it gets beyond that of an API reply.
fn routed<T, S, F>(host: &str, extra: Duration, send: S) -> Result<T, String>
where
    S: FnOnce(Route) -> F,
    F: Future<Output = Result<T, String>>,
{
    crate::kill_switch::with_control_https(host, |setup| {
        let pinned = pin_for(host);
        let tor = pinned.is_none() && uses_tor(setup, host);
        let deadline = if tor {
            crate::diagnostic("INFO", &format!("Mustela VPN setup HTTPS to {host} via Tor."));
            60
        } else { 10 };
        let route = Route { host: host.to_owned(), pinned, tunnel: TUNNEL.with_borrow(Clone::clone), tor, mark: setup_mark(setup) };
        wait(Duration::from_secs(deadline) + extra, send(route)).map_err(|error| {
            if tor && error != crate::attempt::CANCELLED {
                format!("Tor setup for {host}: {error}. This network may block Tor; \
                    the Tor setting can be turned off, and {host} then sees your address.")
            } else { error }
        })
    })
}

/// Downloads a release file of up to `limit` bytes. Release links redirect to GitHub's asset servers. Each
/// request over Tor has its own exit, and one that fails is tried once more, as some exits are dead or refused.
pub(crate) fn download(url: &str, file: &mut impl std::io::Write, limit: usize) -> Result<(), String> {
    let (mut url, mut started, mut retried) = (url.to_owned(), false, false);
    for _ in 0..5 {
        match download_step(&url, file, limit, &mut started) {
            Ok(Some(redirect)) => url = redirect,
            Ok(None) => return Ok(()),
            Err(error) if started || retried || error == crate::attempt::CANCELLED => return Err(error),
            Err(error) => {
                crate::diagnostic("WARN", &format!("Release download: {error}. Trying once more."));
                retried = true;
            }
        }
    }
    Err("Too many release redirects.".into())
}

/// One request of `download`: the redirect it got, or None once the body is in `file`, streamed so the
/// installer is never held in memory. `started` tells that some of it was written.
fn download_step(url: &str, file: &mut impl std::io::Write, limit: usize, started: &mut bool) -> Result<Option<String>, String> {
    let (host, path) = url.strip_prefix("https://").and_then(|value| value.split_once('/'))
        .ok_or("Invalid release download address.")?;
    if !github_host(host) || path.len() > 8_192 { return Err("The release redirected outside GitHub's asset servers.".into()); }
    let request = Request::get(format!("/{path}")).header(header::HOST, host)
        .header(header::CONNECTION, "close").header(header::USER_AGENT, "Mustela VPN")
        .body(Full::new(Bytes::new())).map_err(|error| error.to_string())?;
    // Tor can take minutes for an installer.
    let extra = Duration::from_secs(if limit > LIMIT { 540 } else { 0 });
    routed(host, extra, |route| async move {
        let (response, _driver) = exchange(route.connect().await?, host, request).await?;
        if response.status().is_redirection() {
            return response.headers().get(header::LOCATION).and_then(|value| value.to_str().ok())
                .map(|url| Some(url.to_owned())).ok_or_else(|| "Missing release redirect.".into());
        }
        if response.status() != http::StatusCode::OK {
            return Err(format!("Release download returned HTTP {}.", response.status()));
        }
        let mut body = Limited::new(response.into_body(), limit);
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|error| format!("Release download failed: {error}"))?;
            if let Some(bytes) = frame.data_ref() {
                *started = true;
                file.write_all(bytes).map_err(|error| error.to_string())?;
            }
        }
        Ok(None)
    })
}

/// The fixed provider and release resources the service fetches for the desktop
/// (`https <resource>` requests).
pub(crate) fn control_url(resource: &str) -> Option<&'static str> {
    Some(match resource {
        "riseup-gateways" => "https://api.black.riseup.net/3/config/eip-service.json",
        "riseup-cert" => "https://api.black.riseup.net/3/cert",
        "riseup-ca" => "https://black.riseup.net/ca.crt",
        "vpngate-servers" => "https://www.vpngate.net/api/iphone/",
        "release-mustela" => {
            static RELEASE_URL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
            RELEASE_URL.get_or_init(crate::release::latest_url).as_str()
        }
        _ => return None,
    })
}

pub(crate) fn control_get(resource: &str) -> Result<String, String> {
    let url = control_url(resource).ok_or("Unknown VPN control request.")?;
    let (host, path) = url.strip_prefix("https://").and_then(|url| url.split_once('/')).ok_or("Invalid VPN control address.")?;
    let limit = if resource == crate::vpngate::RESOURCE { crate::vpngate::LIST_LIMIT } else { crate::control_http::LIMIT };
    if github_host(host) {
        let mut body = Vec::new();
        download(url, &mut body, limit)?;
        return String::from_utf8(body).map_err(|error| error.to_string());
    }
    let reply = if resource == crate::vpngate::RESOURCE {
        // VPN Gate's server offers only older ciphers, which curl's TLS profile accepts.
        request_like_curl(host, &format!("/{path}"), http::Method::GET, &[("accept", "*/*"),
            ("accept-encoding", "deflate, gzip"), ("user-agent", "curl/8.17.0")], "", limit)?
    } else {
        request_like_app(host, &format!("/{path}"), http::Method::GET, &[("user-agent", APP_AGENT)], "", limit)?
    };
    if reply.status != 200 { return Err(format!("VPN control endpoint returned HTTP {}", reply.status)); }
    Ok(reply.body)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    /// The providers' real servers answer the Android and curl requests. Direct, without Tor.
    #[test]
    #[ignore = "needs the Internet"]
    fn live_provider_apis_accept_the_app_handshakes() {
        use crate::control_http::chrome_tls::Profile;
        let status = |host: &str, path: &str, profile| {
            let call = super::app_call(host, path, http::Method::GET, &[("user-agent", super::APP_AGENT)], "").unwrap();
            let reply = super::wait(std::time::Duration::from_secs(10), async {
                super::AppConnection::open(super::direct_connect(host, None).await?, profile, host).await?.exchange(call, 4 << 20).await
            }).map(|reply| reply.status);
            println!("{host} as {profile:?}: {reply:?}");
            reply.is_ok_and(|status| status == 200)
        };
        let answers = [status("www.vpngate.net", "/api/iphone/", Profile::Curl),
            status("api.black.riseup.net", "/3/config/eip-service.json", Profile::Android),
            status("vpn-api.proton.me", "/tests/ping", Profile::Android),
            status(super::WARP_HOST, "/v0a5641/client_config", Profile::Android)];
        assert_eq!(answers, [true; 4]);
    }

    #[test]
    fn a_connection_carries_requests_at_once_until_one_is_cut_off() {
        let call = |path: &str| super::app_call("example.com", path, http::Method::GET, &[], "").unwrap();
        super::runtime().unwrap().block_on(async {
            let (client, server) = tokio::io::duplex(1 << 16);
            // Answers "/a" only once "/b" has come too, and "/lost" never.
            tokio::spawn(async move {
                let mut server = h2::server::handshake(server).await.unwrap();
                let mut waiting = Vec::new();
                while let Some(Ok((request, mut respond))) = server.accept().await {
                    let path = request.uri().path().to_owned();
                    waiting.push((path.clone(), respond.send_response(http::Response::new(()), false)));
                    if path != "/b" { continue; }
                    for (path, stream) in waiting.drain(..) { stream.unwrap().send_data(path.into(), true).unwrap(); }
                }
            });
            let connection = super::AppConnection::start(client, true).await.unwrap();
            let (a, b) = tokio::join!(connection.share().unwrap().exchange(call("/a"), 99), async {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                connection.share().unwrap().exchange(call("/b"), 99).await
            });
            assert_eq!((a.unwrap().body.as_str(), b.unwrap().body.as_str()), ("/a", "/b"));
            let lost = connection.share().unwrap().exchange(call("/lost"), 99);
            assert!(tokio::time::timeout(std::time::Duration::from_millis(50), lost).await.is_err());
            assert!(connection.share().is_none());
        });
    }

    #[test]
    fn requests_beside_each_other_share_the_session_and_route() {
        let address: Ipv4Addr = "104.18.1.1".parse().unwrap();
        let session = || super::SESSION.with_borrow(Clone::clone);
        super::session(|| super::pinned("example.com", &[address], || {
            let ours = session().unwrap();
            let ((), (theirs, pin)) = super::both(|| (), || (session(), super::pin_for("example.com")));
            assert!(std::sync::Arc::ptr_eq(&ours, &theirs.unwrap()));
            assert_eq!(pin, Some(vec![address]));
            super::new_connection();
            assert!(!std::sync::Arc::ptr_eq(&ours, &session().unwrap()));
        }));
        assert!(session().is_none());
    }

    /// Registers with every provider as a first connect does. The service's state folder must be writable:
    /// `unshare -rm sh -c 'mount -t tmpfs none /usr/local/mustela; <test binary> live_registrations --ignored --nocapture'`.
    #[test]
    #[ignore = "needs the Internet"]
    fn live_registrations() {
        let state = crate::sys::path("/usr/local/mustela/state/test");
        std::fs::create_dir_all(&state).unwrap();
        super::wait(std::time::Duration::from_secs(60), async { super::tor::connect("www.torproject.org").await.map(drop) }).unwrap();
        let only = std::env::var("MUSTELA_PROVIDERS").unwrap_or_default();
        let time = |name: &str, register: &dyn Fn() -> Result<String, String>| {
            if !only.is_empty() && !only.split(',').any(|chosen| chosen == name) { return; }
            let start = std::time::Instant::now();
            let result = register();
            println!("RESULT {name} {:.2} {}", start.elapsed().as_secs_f64(), result.map_or_else(|error| error, |_| "ok".into()));
        };
        time("warp", &|| crate::warp::enroll(&state));
        time("masque", &crate::warp::enroll_masque);
        time("proton", &crate::proton::regions);
        time("riseup", &|| crate::riseup_servers::state::prepare_credentials(&state, super::control_get).map(|()| String::new()));
        time("windscribe", &|| crate::setup_tunnel::alone(crate::windscribe::HOST, || super::session(|| {
            crate::windscribe::signed_in_again(&crate::windscribe::sign_up()?)?;
            crate::windscribe::regions()
        })));
    }

    #[test]
    fn resolver_answers_keep_public_ipv4_addresses_once() {
        let body = r#"{"Status":0,"Answer":[{"type":5,"data":"alias."},{"type":1,"data":"104.18.1.1"},{"type":1,"data":"104.18.1.1"},{"type":1,"data":"10.0.0.1"},{"type":1,"data":"104.18.1.2"}]}"#;
        assert_eq!(super::answers(body).unwrap(), vec!["104.18.1.1".parse::<Ipv4Addr>().unwrap(), "104.18.1.2".parse().unwrap()]);
        assert!(super::answers(r#"{"Status":3}"#).is_err());
    }

    #[test]
    fn a_pin_applies_to_its_host_on_its_thread_only_and_is_restored() {
        let address: Ipv4Addr = "104.18.1.1".parse().unwrap();
        assert!(super::pin_for("api.windscribe.com").is_none());
        super::pinned("api.windscribe.com", &[address], || {
            assert_eq!(super::pin_for("api.windscribe.com"), Some(vec![address]));
            assert!(super::pin_for("example.com").is_none());
            assert!(std::thread::spawn(|| super::pin_for("api.windscribe.com")).join().unwrap().is_none());
        });
        assert!(super::pin_for("api.windscribe.com").is_none());
    }

    #[test]
    fn everything_but_windscribe_uses_tor() {
        assert!(super::refuses_tor("api.windscribe.com"));
        for host in ["windscribe.com.example", "api.black.riseup.net", "github.com"] { assert!(!super::refuses_tor(host), "{host}"); }
    }

    #[test]
    fn releases_come_only_from_github() {
        for host in ["github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"] {
            assert!(super::github_host(host), "{host}");
        }
        for host in ["api.black.riseup.net", "notgithub.com", "github.com.example", "evilgithubusercontent.com"] {
            assert!(!super::github_host(host), "{host}");
        }
        let mut file = Vec::new();
        assert!(super::download("https://github.com.example/file", &mut file, 1).unwrap_err().contains("outside GitHub"));
        assert!(super::download("http://github.com/file", &mut file, 1).is_err());
    }

    /// An update as the app fetches it, over Tor, while the idle Tor client is let go:
    /// `cargo test -p mustela-core --lib live_update -- --ignored --nocapture`.
    #[test]
    #[ignore = "needs the Internet"]
    fn live_update_over_tor() {
        struct Update(Vec<u8>);
        impl std::io::Write for Update {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.0.is_empty() { super::tor::forget(); }
                self.0.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        assert!(crate::kill_switch::tor_setup_enabled());
        let start = std::time::Instant::now();
        let signatures = super::control_get("release-mustela").unwrap();
        let tag = crate::release::latest_tag(&signatures).unwrap();
        println!("{tag} after {:?}", start.elapsed());
        let name = format!("MustelaVPN-{tag}-linux-x64.tar.gz");
        let mut update = Update(Vec::new());
        super::download(&crate::release::url(tag, &name), &mut update, 150_000_000).unwrap();
        println!("{} bytes after {:?}", update.0.len(), start.elapsed());
        let digest: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &update.0).as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
        crate::signing::verify(&signatures, &name, &digest).unwrap();
    }

    #[test]
    fn control_requests_use_only_fixed_provider_resources() {
        assert!(super::control_url("riseup-gateways").unwrap().ends_with("/3/config/eip-service.json"));
        assert!(super::control_url("vpngate-servers").unwrap().starts_with("https://www.vpngate.net/"));
        for target in ["https://example.com/", "riseup-cert/other", "release-mustela\nanything"] {
            assert!(super::control_url(target).is_none());
        }
    }
}
