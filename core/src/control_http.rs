//! Fixed HTTPS endpoints used by the privileged service for setup and metadata.
use crate::kill_switch::SetupRoute;
use bytes::Bytes;
use http::{Request, Method, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::{future::Future, sync::{Arc, OnceLock}, time::Duration};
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

/// Sends `call` after a TLS handshake shaped like the `client` app's (see
/// `chrome_tls`) instead of rustls'.
async fn app_send(stream: Box<dyn Io>, client: crate::chrome_tls::Profile, call: AppCall, limit: usize) -> Result<Reply, String> {
    let stream = crate::chrome_tls::connect_as(client, stream, &call.host).await
        .map_err(|error| format!("TLS handshake failed: {error}"))?;
    let http2 = stream.alpn().as_deref() == Some(&b"h2"[..]);
    app_exchange(stream, http2, call, limit).await
}

/// Sends `call` on an open TLS stream and reads the (possibly compressed) reply.
async fn app_exchange(stream: impl Io, http2: bool, call: AppCall, limit: usize) -> Result<Reply, String> {
    let request = app_request(&call, http2)?;
    let (response, _driver) = if http2 {
        let (mut sender, connection) = hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            // OkHttp's window sizes.
            .initial_stream_window_size(1 << 24).initial_connection_window_size(1 << 24)
            .handshake(TokioIo::new(stream)).await
            .map_err(|error| format!("HTTPS setup failed: {error}"))?;
        let driver = Driver(tokio::spawn(connection).abort_handle());
        (sender.send_request(request).await.map_err(|_| "HTTPS request failed")?, driver)
    } else {
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await
            .map_err(|error| format!("HTTPS setup failed: {error}"))?;
        let driver = Driver(tokio::spawn(connection).abort_handle());
        (sender.send_request(request).await.map_err(|_| "HTTPS request failed")?, driver)
    };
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

async fn connect_ipv4(address: std::net::Ipv4Addr, port: u16, guarded: bool) -> std::io::Result<TcpStream> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    if guarded { crate::sys::mark_socket(socket2::SockRef::from(&socket), SETUP_MARK)?; }
    crate::sys::use_bbr(socket2::SockRef::from(&socket));
    socket.connect((address, port).into()).await
}

async fn connect_pinned(host: &str, addresses: &[std::net::Ipv4Addr]) -> Result<TcpStream, String> {
    let mut last = format!("No address to reach {host}.");
    for address in addresses {
        match tokio::time::timeout(Duration::from_secs(4), connect_ipv4(*address, 443, false)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last = format!("Could not reach {host}: {error}"),
            Err(_) => last = format!("Could not reach {host}: timed out"),
        }
    }
    Err(last)
}

async fn direct_connect(host: &str, guarded: bool) -> Result<TcpStream, String> {
    direct_connect_port(host, 443, guarded).await
}

async fn direct_connect_port(host: &str, port: u16, guarded: bool) -> Result<TcpStream, String> {
    let mut last = match lookup(host, guarded).await {
        Ok(addresses) => {
            let mut last = String::from("it has no public address");
            for address in addresses {
                match tokio::time::timeout(Duration::from_secs(3), connect_ipv4(address, port, guarded)).await {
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
    if !guarded {
        match TcpStream::connect((host, port)).await {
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
const RESOLVERS: [(std::net::Ipv4Addr, &str, &str); 2] = [
    (std::net::Ipv4Addr::new(1, 1, 1, 1), "cloudflare-dns.com", "/dns-query"),
    (std::net::Ipv4Addr::new(8, 8, 8, 8), "dns.google", "/resolve"),
];
/// How long a resolver gets before the next one is asked.
const RESOLVER_WAIT: Duration = Duration::from_millis(1500);

/// The public IPv4 addresses of `host`, asked directly over HTTPS: censoring
/// networks forge answers to plain DNS, and the kill switch blocks it.
async fn lookup(host: &str, guarded: bool) -> Result<Vec<std::net::Ipv4Addr>, String> {
    let mut last = String::new();
    for (address, resolver, path) in RESOLVERS {
        let answer = tokio::time::timeout(RESOLVER_WAIT, async {
            let query = Request::get(format!("{path}?name={host}&type=A"))
                .header(header::HOST, resolver).header(header::CONNECTION, "close")
                .header(header::ACCEPT, "application/dns-json")
                .body(Full::new(Bytes::new())).map_err(|error| error.to_string())?;
            let stream = connect_ipv4(address, 443, guarded).await.map_err(|error| error.to_string())?;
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

/// GitHub blocks Tor exit relays, so update checks and release downloads
/// always connect directly, even with the Tor setting on.
pub(crate) fn github_host(host: &str) -> bool {
    host == "github.com" || host.ends_with(".github.com") || host.ends_with(".githubusercontent.com")
}

/// Hosts that refuse Tor exit relays, which always connect directly, even
/// with the Tor setting on: GitHub (update checks and release downloads) and
/// Windscribe's API, whose edge closes connections from Tor exits during the
/// TLS handshake. Windscribe's account calls go through an entry layer
/// instead (`windscribe::routed`).
pub(crate) fn refuses_tor(host: &str) -> bool {
    github_host(host) || host == crate::windscribe::HOST
}

thread_local! {
    /// The in-process tunnel a pinned host is reached through, when the entry layer is one
    /// (the Android app's), instead of the system's routes.
    static TUNNEL: std::cell::RefCell<Option<std::sync::Arc<crate::tunnel_stream::Dialer>>> = const { std::cell::RefCell::new(None) };
}

/// Reaches pinned hosts through `tunnel` from now on (None: through the system's routes).
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn set_tunnel(tunnel: Option<std::sync::Arc<crate::tunnel_stream::Dialer>>) { TUNNEL.with(|slot| *slot.borrow_mut() = tunnel); }

async fn connect_tunnel(tunnel: &crate::tunnel_stream::Dialer, host: &str, addresses: &[std::net::Ipv4Addr]) -> Result<tokio::io::DuplexStream, String> {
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
    static PIN: std::cell::RefCell<Option<(String, Vec<std::net::Ipv4Addr>)>> = const { std::cell::RefCell::new(None) };
}

/// Runs `work` with every setup request to `host` made on this thread
/// connecting only to `addresses`. A route into an entry layer is by address,
/// so a request that looked its host up again could be given another address
/// and go around the layer.
pub(crate) fn pinned<T>(host: &str, addresses: &[std::net::Ipv4Addr], work: impl FnOnce() -> T) -> T {
    struct Restore(Option<(String, Vec<std::net::Ipv4Addr>)>);
    impl Drop for Restore { fn drop(&mut self) { PIN.with(|pin| *pin.borrow_mut() = self.0.take()); } }
    let _restore = Restore(PIN.with(|pin| pin.borrow_mut().replace((host.to_owned(), addresses.to_vec()))));
    work()
}

fn pin_for(host: &str) -> Option<Vec<std::net::Ipv4Addr>> {
    PIN.with(|pin| pin.borrow().as_ref().filter(|(pinned, _)| pinned == host).map(|(_, addresses)| addresses.clone()))
}

/// The IPv4 addresses of `host`, asked of Cloudflare's DNS over HTTPS through
/// the usual setup route (Tor when the setting is on), so the lookup does not
/// go to the network's own resolver.
pub(crate) fn resolve_ipv4(host: &str) -> Result<Vec<std::net::Ipv4Addr>, String> {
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

fn answers(body: &str) -> Result<Vec<std::net::Ipv4Addr>, String> {
    let data = crate::json::parse(body)?;
    if !matches!(data.get("Status"), Some(crate::json::Json::Number(code)) if *code == 0.0) {
        return Err("The setup resolver could not resolve the host.".into());
    }
    let mut found = Vec::new();
    for answer in data.get("Answer").and_then(crate::json::Json::array).unwrap_or_default() {
        if !matches!(answer.get("type"), Some(crate::json::Json::Number(kind)) if *kind == 1.0) { continue; }
        let Some(address) = answer.get("data").and_then(crate::json::Json::text)
            .and_then(|value| value.parse::<std::net::Ipv4Addr>().ok()) else { continue; };
        if crate::riseup_directory::public_ipv4(address) && !found.contains(&address) { found.push(address); }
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
    routed(host, |stream| send(stream, host, request, limit))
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
    let call = app_call(host, path, method, headers, body)?;
    routed(host, |stream| app_send(stream, crate::chrome_tls::Profile::Android, call, limit))
}

/// `request_like_app` for an app whose client is curl on OpenSSL
/// (Windscribe's): the same request, over a TLS handshake shaped like that
/// client's rather than rustls'. The certificate is checked as usual.
pub(crate) fn request_like_curl(
    host: &str, path: &str, method: Method, headers: &[(&str, &str)], body: &str, limit: usize,
) -> Result<Reply, String> {
    let call = app_call(host, path, method, headers, body)?;
    routed(host, |stream| app_send(stream, crate::chrome_tls::Profile::Curl, call, limit))
}

fn app_call(host: &str, path: &str, method: Method, headers: &[(&str, &str)], body: &str) -> Result<AppCall, String> {
    if !path.starts_with('/') || path.starts_with("//") || path.len() > 2048 || body.len() > LIMIT {
        return Err("Invalid HTTPS setup request.".into());
    }
    let headers: Vec<(String, String)> = headers.iter().filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect();
    Ok(AppCall { host: host.to_owned(), path: path.to_owned(), method, headers, body: body.to_owned() })
}

/// Runs one setup exchange on a connection to `host`, over Tor or direct as
/// the kill switch and the Tor setting decide.
fn routed<S, F>(host: &str, send: S) -> Result<Reply, String>
where
    S: FnOnce(Box<dyn Io>) -> F,
    F: Future<Output = Result<Reply, String>>,
{
    let pinned = pin_for(host);
    crate::kill_switch::with_control_https(host, |route| {
        // A pinned address is never reached over Tor: it is an entry layer's.
        let use_tor = pinned.is_none() && uses_tor(route, host);
        let deadline = if use_tor {
            crate::diagnostic("INFO", &format!("Mustela VPN setup HTTPS to {host} via Tor."));
            40
        } else { 10 };
        wait(Duration::from_secs(deadline), async {
            let tunnel = TUNNEL.with(|slot| slot.borrow().clone());
            let stream: Box<dyn Io> = if let (Some(addresses), Some(tunnel)) = (&pinned, &tunnel) {
                Box::new(connect_tunnel(tunnel, host, addresses).await?)
            } else if let Some(addresses) = &pinned {
                Box::new(connect_pinned(host, addresses).await?)
            } else if use_tor {
                Box::new(crate::tor_setup::connect(host).await?)
            } else {
                Box::new(direct_connect(host, matches!(route, SetupRoute::Direct)).await
                    .map_err(|error| format!("Could not reach {host}: {error}"))?)
            };
            send(stream).await
        }).map_err(|error| {
            if use_tor && error != crate::attempt::CANCELLED {
                format!("Tor setup for {host}: {error}. This network may block Tor; \
                    the Tor setting can be turned off, and {host} then sees your address.")
            } else { error }
        })
    })
}

async fn plain_send(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    request: Request<Full<Bytes>>,
    limit: usize,
) -> Result<Reply, String> {
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await
        .map_err(|error| format!("HTTP setup failed: {error}"))?;
    let _driver = Driver(tokio::spawn(connection).abort_handle());
    let response = sender.send_request(request).await.map_err(|_| "HTTP request failed")?;
    let status = response.status().as_u16();
    let bytes = Limited::new(response.into_body(), limit).collect().await
        .map_err(|_| "Invalid or oversized HTTP response")?.to_bytes();
    let body = String::from_utf8(bytes.to_vec()).map_err(|_| "HTTP response was not UTF-8")?;
    Ok(Reply { status, body })
}

/// A plain HTTP GET, for a public list whose HTTPS server offers only
/// ciphers rustls refuses (VPN Gate). The list is public and every server in
/// it is untrusted anyway. It uses Tor whenever the Tor setting is on.
pub(crate) fn plain_get(host: &str, path: &str, limit: usize) -> Result<Reply, String> {
    if !path.starts_with('/') || path.starts_with("//") || path.len() > 2048 {
        return Err("Invalid HTTP request.".into());
    }
    let request = Request::get(path).header(header::HOST, host).header(header::CONNECTION, "close")
        .header(header::USER_AGENT, APP_AGENT).body(Full::new(Bytes::new()))
        .map_err(|_| "Invalid HTTP request headers.")?;
    crate::kill_switch::with_control_https(host, |route| {
        let use_tor = uses_tor(route, host);
        if use_tor { crate::diagnostic("INFO", &format!("Mustela VPN HTTP to {host} via Tor.")); }
        wait(Duration::from_secs(if use_tor { 60 } else { 20 }), async {
            if use_tor {
                plain_send(crate::tor_setup::connect_port(host, 80).await?, request, limit).await
            } else {
                let stream = direct_connect_port(host, 80, matches!(route, SetupRoute::Direct)).await
                    .map_err(|error| format!("Could not reach {host}: {error}"))?;
                plain_send(stream, request, limit).await
            }
        }).map_err(|error| if use_tor && error != crate::attempt::CANCELLED { format!("Tor HTTP for {host}: {error}") } else { error })
    })
}

/// Release links can redirect to GitHub's asset servers. Restrict redirects
/// before opening a socket and stream the body without buffering the installer.
pub(crate) fn download(url: &str, file: &mut std::fs::File, limit: usize) -> Result<(), String> {
    // Releases come from GitHub, which blocks Tor, so downloads never use it.
    crate::kill_switch::with_control_https("github.com", |route| {
        wait(Duration::from_secs(300), async {
            use std::io::Write;
            let mut url = url.to_owned();
            for _ in 0..4 {
                let (host, path) = url.strip_prefix("https://").and_then(|value| value.split_once('/'))
                    .ok_or("Invalid release download address.")?;
                if !matches!(host, "github.com" | "release-assets.githubusercontent.com" | "objects.githubusercontent.com")
                    || path.len() > 8_192 {
                    return Err("The release redirected outside GitHub's asset servers.".into());
                }
                let request = Request::get(format!("/{path}")).header(header::HOST, host)
                    .header(header::CONNECTION, "close").header(header::USER_AGENT, "Mustela VPN")
                    .body(Full::new(Bytes::new())).map_err(|error| error.to_string())?;
                let (response, _driver) =
                    exchange(direct_connect(host, matches!(route, SetupRoute::Direct)).await?, host, request).await?;
                if response.status().is_redirection() {
                    url = response.headers().get(header::LOCATION)
                        .and_then(|value| value.to_str().ok()).ok_or("Missing release redirect.")?.to_owned();
                    continue;
                }
                if response.status() != http::StatusCode::OK {
                    return Err(format!("Release download returned HTTP {}.", response.status()));
                }
                let mut body = Limited::new(response.into_body(), limit);
                while let Some(frame) = body.frame().await {
                    let frame = frame.map_err(|error| format!("Release download failed: {error}"))?;
                    if let Some(bytes) = frame.data_ref() {
                        file.write_all(bytes).map_err(|error| error.to_string())?;
                    }
                }
                return Ok(());
            }
            Err("Too many release redirects.".into())
        })
    })
}

/// The fixed provider and release resources the service fetches for the desktop
/// (`https <resource>` requests).
pub(crate) fn control_url(resource: &str) -> Option<&'static str> {
    Some(match resource {
        "riseup-gateways" => "https://api.black.riseup.net/3/config/eip-service.json",
        "riseup-cert" => "https://api.black.riseup.net/3/cert",
        "riseup-ca" => "https://black.riseup.net/ca.crt",
        // Fetched over plain HTTP: see control_get.
        "vpngate-servers" => "http://www.vpngate.net/api/iphone/",
        "release-mustela" => {
            static RELEASE_URL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
            RELEASE_URL.get_or_init(|| format!("https://api.github.com/repos/{}/releases/latest",
                option_env!("MUSTELA_RELEASE_REPOSITORY").unwrap_or("UnLovedCookie/MustelaVPN"))).as_str()
        }
        _ => return None,
    })
}

pub(crate) fn control_get(resource: &str) -> Result<String, String> {
    let (host, path) = control_url(resource).and_then(|url| url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")))
        .and_then(|url| url.split_once('/')).ok_or("Unknown VPN control request.")?;
    let limit = if resource == crate::vpngate::RESOURCE { crate::vpngate::LIST_LIMIT } else { crate::control_http::LIMIT };
    // VPN Gate's HTTPS server offers only ciphers rustls refuses, so its
    // list comes over plain HTTP (through Tor when the Tor setting is on).
    let reply = if resource == crate::vpngate::RESOURCE {
        crate::control_http::plain_get(host, &format!("/{path}"), limit)?
    } else if github_host(host) {
        // GitHub's API refuses a request without a User-Agent.
        request_limited(host, &format!("/{path}"), http::Method::GET, &[("user-agent", "Mustela VPN")], "", limit)?
    } else {
        request_like_app(host, &format!("/{path}"), http::Method::GET, &[("user-agent", APP_AGENT)], "", limit)?
    };
    if reply.status != 200 { return Err(format!("VPN control endpoint returned HTTP {}", reply.status)); }
    Ok(reply.body)
}

#[cfg(test)]
mod tests {
    /// The providers' real servers answer the Android and curl requests. Direct, without Tor.
    #[test]
    #[ignore = "needs the Internet"]
    fn live_provider_apis_accept_the_app_handshakes() {
        use crate::chrome_tls::Profile;
        let status = |host: &str, path: &str, profile| {
            let call = super::app_call(host, path, http::Method::GET, &[("user-agent", super::APP_AGENT)], "").unwrap();
            let reply = super::wait(std::time::Duration::from_secs(10), async {
                super::app_send(Box::new(super::direct_connect(host, false).await?), profile, call, 4 << 20).await
            }).map(|reply| reply.status);
            println!("{host} as {profile:?}: {reply:?}");
            reply.is_ok_and(|status| status == 200)
        };
        // VPN Gate is only reported: its list still comes over plain HTTP.
        status("www.vpngate.net", "/", Profile::Curl);
        let answers = [status("api.black.riseup.net", "/3/config/eip-service.json", Profile::Android),
            status("vpn-api.proton.me", "/tests/ping", Profile::Android),
            status(super::WARP_HOST, "/v0a5641/client_config", Profile::Android)];
        assert_eq!(answers, [true; 3]);
    }

    #[test]
    fn resolver_answers_keep_public_ipv4_addresses_once() {
        let body = r#"{"Status":0,"Answer":[{"type":5,"data":"alias."},{"type":1,"data":"104.18.1.1"},{"type":1,"data":"104.18.1.1"},{"type":1,"data":"10.0.0.1"},{"type":1,"data":"104.18.1.2"}]}"#;
        assert_eq!(super::answers(body).unwrap(), vec!["104.18.1.1".parse::<std::net::Ipv4Addr>().unwrap(), "104.18.1.2".parse().unwrap()]);
        assert!(super::answers(r#"{"Status":3}"#).is_err());
    }

    #[test]
    fn a_pin_applies_to_its_host_on_its_thread_only_and_is_restored() {
        let address: std::net::Ipv4Addr = "104.18.1.1".parse().unwrap();
        assert!(super::pin_for("api.windscribe.com").is_none());
        super::pinned("api.windscribe.com", &[address], || {
            assert_eq!(super::pin_for("api.windscribe.com"), Some(vec![address]));
            assert!(super::pin_for("example.com").is_none());
            assert!(std::thread::spawn(|| super::pin_for("api.windscribe.com")).join().unwrap().is_none());
        });
        assert!(super::pin_for("api.windscribe.com").is_none());
    }

    #[test]
    fn github_requests_never_use_tor() {
        for host in ["api.github.com", "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"] {
            assert!(super::github_host(host), "{host}");
        }
        for host in ["api.black.riseup.net", "www.vpngate.net", "notgithub.com", "github.com.example"] {
            assert!(!super::github_host(host), "{host}");
        }
        assert!(super::refuses_tor("api.windscribe.com") && super::refuses_tor("api.github.com"));
        assert!(!super::refuses_tor("windscribe.com.example") && !super::refuses_tor("api.black.riseup.net"));
    }
    #[test]
    fn control_requests_use_only_fixed_provider_resources() {
        assert!(super::control_url("riseup-gateways").unwrap().ends_with("/3/config/eip-service.json"));
        assert!(super::control_url("vpngate-servers").unwrap().starts_with("http://www.vpngate.net/"));
        for target in ["https://example.com/", "riseup-cert/other", "release-mustela\nanything"] {
            assert!(super::control_url(target).is_none());
        }
    }
}
