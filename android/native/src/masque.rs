//! Cloudflare WARP over MASQUE (CONNECT-IP), on the desktop's own transport
//! (core/src/connect_ip.rs and connect_ip_h2.rs): HTTP/3 over QUIC, or
//! HTTP/2 over TCP 443 where UDP does not get through.
//!
//! The desktop feeds the tunnel from a tun device; here it is the VPN
//! interface Android gave the app. The transport's sockets are protected, so
//! they reach WARP directly. On a network change a QUIC tunnel moves to a new
//! socket without reconnecting, as the desktop does when its uplink changes.
use crate::connect_ip::{self, Identity, Sent};
use crate::tun::{Config, FdSink, Interface};
use crate::tunnel_dns::Resolver;
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{mpsc, Arc};
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::sync::Notify;

const PROVIDER_DNS: [&str; 2] = ["1.1.1.1", "2606:4700:4700::1111"];
/// As on the desktop: how long a handshake may take, and the head start
/// HTTP/3 gets before HTTP/2 over TCP is tried beside it.
const HANDSHAKE: Duration = Duration::from_secs(12);
const TCP_HEAD_START: Duration = Duration::from_millis(1500);
const TCP_CONNECT: Duration = Duration::from_secs(6);

/// Saves a MASQUE identity, enrolling with Cloudflare the first time.
pub(crate) fn prepare() -> Result<(), String> { crate::warp::prepare_masque() }

/// The interface WARP's MASQUE identity needs.
pub(crate) fn interface(encrypted: bool) -> Result<Config, String> {
    let identity = Identity::load()?;
    let (ipv4, ipv6) = (identity.ipv4, identity.ipv6);
    let addresses = vec![ipnetwork::IpNetwork::new(ipv4.into(), 32).map_err(|e| e.to_string())?,
        ipnetwork::IpNetwork::new(ipv6.into(), 128).map_err(|e| e.to_string())?];
    let provider: Vec<IpAddr> = PROVIDER_DNS.iter().map(|ip| ip.parse().expect("fixed resolver")).collect();
    Ok(Config::full("Mustela VPN · WARP MASQUE", connect_ip::MTU, addresses, crate::tun::resolvers(encrypted, &provider)))
}

pub(crate) struct Session {
    runtime: Option<tokio::runtime::Runtime>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    done: mpsc::Receiver<()>,
    network: Arc<Notify>,
    pub(crate) resolver: Option<Arc<Resolver>>,
    pub(crate) exit: (String, String),
}

/// A UDP socket for QUIC, protected so it reaches WARP outside the VPN.
fn quic_socket() -> Result<std::net::UdpSocket, String> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
        .map_err(|error| error.to_string())?;
    crate::sys::protect(socket.as_raw_fd()).map_err(|error| error.to_string())?;
    socket.bind(&std::net::SocketAddr::from(([0, 0, 0, 0], 0)).into()).map_err(|error| error.to_string())?;
    socket.set_nonblocking(true).map_err(|error| error.to_string())?;
    crate::sys::grow_udp_buffers(socket2::SockRef::from(&socket));
    Ok(socket.into())
}

async fn open_quic(identity: &Identity) -> Result<connect_ip::Tunnel, String> {
    let socket = quic_socket()?;
    tokio::time::timeout(HANDSHAKE, connect_ip::connect(identity, socket)).await
        .map_err(|_| "Timed out connecting to WARP over MASQUE".to_owned())?
}

async fn open_tcp_once(identity: &Identity) -> Result<connect_ip::Tunnel, String> {
    let socket = tokio::net::TcpSocket::new_v4().map_err(|error| error.to_string())?;
    crate::sys::protect(socket.as_raw_fd()).map_err(|error| error.to_string())?;
    crate::sys::use_bbr(socket2::SockRef::from(&socket));
    let peer = identity.tcp_peer();
    let tcp = tokio::time::timeout(TCP_CONNECT, socket.connect(peer)).await
        .map_err(|_| format!("TCP connect to {peer} timed out"))?.map_err(|error| format!("TCP connect to {peer}: {error}"))?;
    crate::connect_ip_h2::connect(identity, tcp).await
}

async fn open_tcp(identity: &Identity) -> Result<connect_ip::Tunnel, String> {
    tokio::time::timeout(HANDSHAKE, async {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match open_tcp_once(identity).await {
                Err(error) if crate::connect_ip_h2::other_server(&error) && attempt < crate::connect_ip_h2::ATTEMPTS => {
                    crate::log::info(&format!("MASQUE over HTTP/2 reached a server without MASQUE ({error}); trying another."));
                }
                result => return result,
            }
        }
    }).await.map_err(|_| "Timed out opening CONNECT-IP over HTTP/2".to_owned())?
}

/// Opens the tunnel over HTTP/3, or over HTTP/2 when HTTP/3 has not
/// connected within `TCP_HEAD_START`, whichever connects first.
async fn open(identity: &Identity) -> Result<connect_ip::Tunnel, String> {
    let quic = open_quic(identity);
    let tcp = async { tokio::time::sleep(TCP_HEAD_START).await; open_tcp(identity).await };
    tokio::pin!(quic, tcp);
    let (mut quic_error, mut tcp_error) = (None::<String>, None::<String>);
    loop {
        tokio::select! {
            result = &mut quic, if quic_error.is_none() => match result {
                Ok(tunnel) => return Ok(tunnel),
                Err(error) => quic_error = Some(error),
            },
            result = &mut tcp, if tcp_error.is_none() => match result {
                Ok(tunnel) => {
                    crate::log::info(&format!("HTTP/3 had not connected ({}), so MASQUE uses HTTP/2 over TCP.",
                        quic_error.as_deref().unwrap_or("still waiting")));
                    return Ok(tunnel);
                }
                Err(error) => tcp_error = Some(error),
            },
        }
        if let (Some(quic), Some(tcp)) = (&quic_error, &tcp_error) {
            return Err(format!("{quic} (over HTTP/2: {tcp})"));
        }
    }
}

/// Packets from the interface to WARP. Queries for the tunnel's resolver are
/// answered here; a packet too big for the path gets an ICMP reply so its
/// sender lowers its size.
async fn upload(tunnel: &connect_ip::Tunnel, fd: &AsyncFd<OwnedFd>, resolver: Option<&Resolver>) -> Result<(), String> {
    let mut packet = vec![0u8; 65535];
    loop {
        let size = read(fd, &mut packet).await.map_err(|error| error.to_string())?;
        if size == 0 { return Err("The VPN interface closed.".into()); }
        if resolver.is_some_and(|resolver| resolver.intercept(&packet[..size])) { continue; }
        match tunnel.send(&mut packet[..size]) {
            Sent::Ok => {}
            Sent::TooLarge => if let Some(reply) = connect_ip::too_big(&packet[..size], tunnel.largest_packet()) {
                write(fd, &reply).await.map_err(|error| error.to_string())?;
            },
            Sent::Closed(error) => return Err(error),
        }
    }
}

/// Packets from WARP to the interface.
async fn download(tunnel: &connect_ip::Tunnel, fd: &AsyncFd<OwnedFd>) -> Result<(), String> {
    loop {
        let packet = tunnel.receive().await?;
        write(fd, &packet).await.map_err(|error| error.to_string())?;
    }
}

async fn read(fd: &AsyncFd<OwnedFd>, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut ready = fd.readable().await?;
        match ready.try_io(|fd| {
            let count = unsafe { libc::read(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
            if count < 0 { Err(io::Error::last_os_error()) } else { Ok(count as usize) }
        }) {
            Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
            Ok(result) => return result,
            Err(_would_block) => continue,
        }
    }
}

async fn write(fd: &AsyncFd<OwnedFd>, packet: &[u8]) -> io::Result<()> {
    loop {
        let mut ready = fd.writable().await?;
        match ready.try_io(|fd| {
            let count = unsafe { libc::write(fd.as_raw_fd(), packet.as_ptr().cast(), packet.len()) };
            if count < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
        }) {
            Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
            Ok(result) => return result,
            Err(_would_block) => continue,
        }
    }
}

/// Waits for a network change, then moves a QUIC tunnel onto a new socket
/// on the new network. Returns only to end the tunnel: an HTTP/2 tunnel's
/// TCP connection cannot move, and a move WARP never confirms means
/// reconnecting.
async fn roam(tunnel: &connect_ip::Tunnel, network: &Notify) -> String {
    loop {
        network.notified().await;
        if matches!(tunnel, connect_ip::Tunnel::Http2(_)) { return "the network changed".into(); }
        match tunnel.migrate(quic_socket).await {
            Ok(attempt) => crate::log::info(&format!("MASQUE moved to the new network without reconnecting (attempt {attempt}).")),
            Err(error) => return format!("could not move to the new network: {error}"),
        }
    }
}

pub(crate) fn start(mode: &str, interface: &Interface) -> Result<Session, String> {
    crate::attempt::check()?;
    let identity = Identity::load()?;
    let resolver = if mode != "default" {
        let sink = Arc::new(FdSink::new(interface.duplicate().map_err(|e| e.to_string())?));
        Some(Resolver::start(mode, sink, usize::from(connect_ip::MTU))?)
    } else { None };
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("mustela-masque")
        .enable_all().build().map_err(|error| error.to_string())?;
    // The app can abandon the handshake.
    let source = crate::attempt::source();
    let tunnel = runtime.block_on(async {
        let cancelled = async {
            while !crate::attempt::scoped(source, crate::attempt::cancelled) { tokio::time::sleep(Duration::from_millis(80)).await; }
        };
        tokio::select! {
            result = open(&identity) => result,
            () = cancelled => Err(crate::attempt::CANCELLED.to_owned()),
        }
    })?;
    crate::log::info(&format!("MASQUE connected over {}.", tunnel.transport()));
    let fd = interface.duplicate().map_err(|e| e.to_string())?;
    crate::tun::set_nonblocking(fd.as_raw_fd(), true).map_err(|e| e.to_string())?;
    // SAFETY: the AsyncFd owns this OwnedFd, which stays open and is the same
    // descriptor until the AsyncFd drops it.
    let fd = { let _context = runtime.enter(); unsafe { AsyncFd::register(fd) }.map_err(|e| e.to_string())? };
    let network = Arc::new(Notify::new());
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let (finished, done) = mpsc::channel::<()>();
    {
        let resolver = resolver.clone();
        let network = Arc::clone(&network);
        runtime.spawn(async move {
            let _finished = finished;
            let mut tunnel = tunnel;
            tokio::pin!(stopped);
            loop {
                let error = tokio::select! {
                    Err(error) = upload(&tunnel, &fd, resolver.as_deref()) => error,
                    Err(error) = download(&tunnel, &fd) => error,
                    error = roam(&tunnel, &network) => error,
                    _ = &mut stopped => return,
                };
                // WARP closes a connection now and then, and a network change
                // can end one. The interface stays, so traffic waits inside
                // the VPN while only the connection is opened again.
                crate::log::warn(&format!("The MASQUE tunnel ended: {error}; reconnecting."));
                let mut delay = Duration::from_millis(500);
                tunnel = loop {
                    let attempt = async { open(&Identity::load()?).await };
                    tokio::select! {
                        result = attempt => match result {
                            Ok(tunnel) => {
                                crate::log::info(&format!("MASQUE reconnected over {}.", tunnel.transport()));
                                break tunnel;
                            }
                            Err(error) => crate::log::warn(&format!("MASQUE reconnect failed: {error}")),
                        },
                        _ = &mut stopped => return,
                    }
                    // A network change is worth trying again at once.
                    tokio::select! {
                        () = tokio::time::sleep(delay) => {}
                        () = network.notified() => {}
                        _ = &mut stopped => return,
                    }
                    delay = (delay * 2).min(Duration::from_secs(10));
                };
            }
        });
    }
    let mut session = Session { runtime: Some(runtime), stop: Some(stop), done, network, resolver, exit: Default::default() };
    let verified = crate::egress::trace_with_retry()
        .and_then(|trace| if crate::wireguard_profile::confirms_egress(crate::wireguard_profile::Provider::Warp, &trace) { Ok(trace) }
            else { Err("WARP egress verification failed.".into()) });
    match verified {
        Ok(trace) => {
            session.exit = crate::egress::location(&trace);
            crate::log::info("MASQUE tunnel egress verified.");
            Ok(session)
        }
        Err(error) => { session.stop(); Err(error) }
    }
}

impl Session {
    /// The device moved to another network: a QUIC tunnel follows it.
    pub(crate) fn network_changed(&self) { self.network.notify_one(); }

    pub(crate) fn stop(mut self) {
        // The resolver first, while the tunnel still carries its
        // connections' last packets.
        if let Some(resolver) = self.resolver.take() { resolver.stop(); }
        if let Some(stop) = self.stop.take() { let _ = stop.send(()); }
        let _ = self.done.recv_timeout(Duration::from_secs(5));
        if let Some(runtime) = self.runtime.take() { runtime.shutdown_timeout(Duration::from_secs(1)); }
    }
}
