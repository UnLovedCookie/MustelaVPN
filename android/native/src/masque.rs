//! Cloudflare WARP over MASQUE (CONNECT-IP), on the transport and tunnel loop
//! the desktop uses (core/src/connect_ip/open.rs and connect_ip/session.rs).
//!
//! The desktop feeds the tunnel from a tun device; here it is the VPN
//! interface Android gave the app, and the transport's sockets are protected,
//! so they reach WARP directly.
use crate::connect_ip::{self, Identity, Tunnel};
use crate::connect_ip::session::{connect, Host};
use crate::tun::{Config, FdSink, Interface};
use crate::tunnel_dns::Resolver;
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use tokio::io::unix::AsyncFd;
use tokio::sync::Notify;

const PROVIDER_DNS: [&str; 2] = ["1.1.1.1", "2606:4700:4700::1111"];

/// Whether a tunnel is up, which the shared code never replaces a key under.
pub(crate) fn active() -> Option<()> { crate::controller::tunnel_up().then_some(()) }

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
    tunnel: crate::connect_ip::session::Session,
    network: Arc<Notify>,
    pub(crate) resolver: Option<Arc<Resolver>>,
    pub(crate) exit: (String, String),
}

/// Opens the tunnel with its sockets protected, so they reach WARP outside the VPN.
pub(crate) async fn open() -> Result<Tunnel, String> { crate::connect_ip::open::open(&Identity::load()?, true, &exempt).await }

fn exempt(socket: socket2::SockRef<'_>, _: crate::connect_ip::open::Transport) -> Result<(), String> {
    crate::sys::protect(socket.as_raw_fd()).map_err(|error| error.to_string())
}

/// This app's side of the tunnel.
struct App {
    fd: AsyncFd<OwnedFd>,
    resolver: Option<Arc<Resolver>>,
    network: Arc<Notify>,
}

impl Host for App {
    async fn open(&self) -> Result<Tunnel, String> { open().await }
    async fn read(&self, packet: &mut [u8]) -> io::Result<usize> {
        match read(&self.fd, packet).await? { 0 => Err(io::Error::other("The VPN interface closed.")), size => Ok(size) }
    }
    async fn write(&self, packet: &[u8]) -> io::Result<()> { write(&self.fd, packet).await }
    /// Queries for the tunnel's resolver are answered here, and the tailnet's packets go to it.
    fn intercept(&self, packet: &[u8]) -> bool { crate::tailnet::intercept(packet) || self.resolver.as_ref().is_some_and(|resolver| resolver.intercept(packet)) }
    async fn network_returned(&self) { self.network.notified().await; }
    async fn roam(&self, tunnel: &Tunnel) -> String { follow_network(tunnel, &self.network).await }
}

/// Moves a QUIC tunnel onto a new socket whenever `network` changes. An HTTP/2
/// tunnel's TCP connection cannot move, and a move WARP never confirms
/// means reconnecting.
pub(crate) async fn follow_network(tunnel: &Tunnel, network: &Notify) -> String {
    loop {
        network.notified().await;
        if matches!(tunnel, Tunnel::Http2(_)) { return "the network changed".into(); }
        match tunnel.migrate(|| crate::connect_ip::open::quic_socket(&exempt)).await {
            Ok(attempt) => crate::log::info(&format!("MASQUE moved to the new network without reconnecting (attempt {attempt}).")),
            Err(error) => return format!("could not move to the new network: {error}"),
        }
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

pub(crate) fn start(mode: &str, interface: &Interface) -> Result<Session, String> {
    crate::attempt::check()?;
    let resolver = if mode != "default" {
        let sink = Arc::new(FdSink::new(interface.duplicate().map_err(|e| e.to_string())?));
        Some(Resolver::start(mode, sink, usize::from(connect_ip::MTU))?)
    } else { None };
    let (runtime, tunnel) = connect(open())?;
    let fd = interface.duplicate().map_err(|e| e.to_string())?;
    crate::tun::set_nonblocking(fd.as_raw_fd(), true).map_err(|e| e.to_string())?;
    // SAFETY: the AsyncFd owns this OwnedFd, which stays open and is the same
    // descriptor until the AsyncFd drops it.
    let fd = { let _context = runtime.enter(); unsafe { AsyncFd::register(fd) }.map_err(|e| e.to_string())? };
    let network = Arc::new(Notify::new());
    let app = App { fd, resolver: resolver.clone(), network: network.clone() };
    let tunnel = crate::connect_ip::session::Session::start(runtime, tunnel, app);
    let mut session = Session { tunnel, network, resolver, exit: Default::default() };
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
        self.tunnel.end();
    }
}
