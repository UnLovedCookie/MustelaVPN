//! The VPN interface Android creates for a tunnel, and GotaTun's view of it.
use crate::tunnel_dns::{Resolver, Sink};
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use ipnetwork::IpNetwork;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex, RwLock, Weak};
use tokio::io::unix::AsyncFd;

/// What the service passes to VpnService.Builder.
pub(crate) struct Config {
    pub(crate) session: String,
    pub(crate) mtu: u16,
    pub(crate) addresses: Vec<IpNetwork>,
    pub(crate) routes: Vec<IpNetwork>,
    pub(crate) dns: Vec<IpAddr>,
}

impl Config {
    /// Every IPv4 and IPv6 destination goes into the tunnel. A family the
    /// tunnel cannot carry is left without an address or route, and Android
    /// then blocks it instead of sending it outside the VPN.
    pub(crate) fn full(session: &str, mtu: u16, addresses: Vec<IpNetwork>, dns: Vec<IpAddr>) -> Self {
        let mut routes = Vec::new();
        if addresses.iter().any(IpNetwork::is_ipv4) { routes.push("0.0.0.0/0".parse().expect("fixed route")); }
        if addresses.iter().any(IpNetwork::is_ipv6) { routes.push("::/0".parse().expect("fixed route")); }
        Self { session: session.to_owned(), mtu, addresses, routes, dns }
    }

    pub(crate) fn json(&self) -> String {
        let list = |items: Vec<String>| format!("[{}]", items.iter().map(|item| crate::quote(item)).collect::<Vec<_>>().join(","));
        crate::object(&[
            ("session", crate::quote(&self.session)),
            ("mtu", self.mtu.to_string()),
            ("addresses", list(self.addresses.iter().map(ToString::to_string).collect())),
            ("routes", list(self.routes.iter().map(ToString::to_string).collect())),
            ("dns", list(self.dns.iter().map(ToString::to_string).collect())),
        ])
    }

    /// Asks Android for the interface. With `guard`, closing it later puts
    /// the service's blocking interface in its place first.
    pub(crate) fn establish(&self, guard: bool) -> Result<Interface, String> {
        let started = std::time::Instant::now();
        let fd = crate::bridge::establish(&self.json())?;
        crate::timing("VPN interface", started);
        // SAFETY: the service detached this descriptor for us; we own it now.
        let fd = Arc::new(unsafe { OwnedFd::from_raw_fd(fd) });
        let address = self.addresses.iter().find_map(|network| match network.ip() { IpAddr::V4(ip) => Some(ip), IpAddr::V6(_) => None });
        if let Ok(mut resolvers) = RESOLVERS.write() { resolvers.clone_from(&self.dns); }
        if let Ok(mut current) = CURRENT.lock() { *current = address.map(|address| (Arc::downgrade(&fd), address)); }
        Ok(Interface { fd: Some(fd), guard })
    }
}

/// The newest interface and its IPv4 address, for the tailnet (tailnet.rs),
/// which outlives an interface that OpenVPN replaces. Weak, so it never keeps one open.
static CURRENT: Mutex<Option<(Weak<OwnedFd>, Ipv4Addr)>> = Mutex::new(None);

/// The resolvers Android uses on the newest interface.
static RESOLVERS: RwLock<Vec<IpAddr>> = RwLock::new(Vec::new());

pub(crate) fn is_resolver(address: Ipv4Addr) -> bool { RESOLVERS.read().is_ok_and(|resolvers| resolvers.contains(&address.into())) }

pub(crate) fn current() -> Option<(Arc<OwnedFd>, Ipv4Addr)> {
    let current = CURRENT.lock().ok()?;
    let (fd, address) = current.as_ref()?;
    Some((fd.upgrade()?, *address))
}

/// The newest interface's device name, such as "tun0".
pub(crate) fn current_name() -> io::Result<String> {
    let (fd, _) = current().ok_or_else(|| io::Error::other("The tunnel closed"))?;
    // SAFETY: TUNGETIFF fills the request it is given, which is zeroed and lives through the call.
    unsafe {
        let mut request: libc::ifreq = std::mem::zeroed();
        if libc::ioctl(fd.as_raw_fd(), libc::TUNGETIFF as _, &mut request) < 0 { return Err(io::Error::last_os_error()); }
        Ok(std::ffi::CStr::from_ptr(request.ifr_name.as_ptr()).to_string_lossy().into_owned())
    }
}

/// The VPN interface's original descriptor. Engines work on duplicates, so
/// the interface lasts exactly as long as this value: Android removes the
/// VPN when the last descriptor closes.
///
/// With the kill switch on, dropping it first asks the service for its
/// blocking interface, which replaces this one without a moment in which
/// traffic could leave outside a VPN.
pub(crate) struct Interface { fd: Option<Arc<OwnedFd>>, guard: bool }

impl Interface {
    pub(crate) fn duplicate(&self) -> io::Result<OwnedFd> {
        duplicate(self.fd.as_ref().map_or(-1, |fd| fd.as_raw_fd()))
    }
    /// Closes an interface that a newer one already replaced, so there is
    /// nothing to block.
    pub(crate) fn release(mut self) { self.guard = false; }
}

impl Drop for Interface {
    fn drop(&mut self) {
        if self.guard && !crate::bridge::block() {
            crate::log::warn("The blocking interface could not replace the tunnel.");
        }
        drop(self.fd.take());
    }
}

/// The resolvers Android should use: the tunnel's own encrypted resolver,
/// or the provider's servers.
pub(crate) fn resolvers(encrypted: bool, provider: &[IpAddr]) -> Vec<IpAddr> {
    if encrypted { vec![crate::packet::DNS_V4.into()] } else { provider.to_vec() }
}

pub(crate) fn set_nonblocking(fd: RawFd, nonblocking: bool) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 { return Err(io::Error::last_os_error()); }
    let flags = if nonblocking { flags | libc::O_NONBLOCK } else { flags & !libc::O_NONBLOCK };
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags) } < 0 { return Err(io::Error::last_os_error()); }
    Ok(())
}

pub(crate) fn duplicate(fd: RawFd) -> io::Result<OwnedFd> {
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if copy < 0 { return Err(io::Error::last_os_error()); }
    // SAFETY: fcntl returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

fn write_packet(fd: RawFd, packet: &[u8]) -> io::Result<usize> {
    let written = unsafe { libc::write(fd, packet.as_ptr().cast(), packet.len()) };
    if written < 0 { Err(io::Error::last_os_error()) } else { Ok(written as usize) }
}

/// Writes a packet into the interface. Its queue is full only under heavy
/// load; a lost packet is sent again by the other side, like a lost datagram.
pub(crate) fn deliver(fd: &OwnedFd, packet: &[u8]) {
    for _ in 0..3 {
        match write_packet(fd.as_raw_fd(), packet) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(std::time::Duration::from_millis(2)),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            _ => return,
        }
    }
}

/// Writes resolver replies into the interface. It holds its own descriptor,
/// which [`Sink::close`] releases when the tunnel stops: an open descriptor
/// would keep Android's interface alive.
pub(crate) struct FdSink(std::sync::Mutex<Option<OwnedFd>>);
impl FdSink {
    pub(crate) fn new(fd: OwnedFd) -> Self { Self(std::sync::Mutex::new(Some(fd))) }
    /// Moves replies to a new interface that replaced the old one.
    pub(crate) fn replace(&self, fd: OwnedFd) {
        if let Ok(mut current) = self.0.lock() { *current = Some(fd); }
    }
}
impl Sink for FdSink {
    fn send(&self, packet: &[u8]) {
        let Ok(fd) = self.0.lock() else { return };
        if let Some(fd) = fd.as_ref() { deliver(fd, packet); }
    }
    fn close(&self) {
        if let Ok(mut fd) = self.0.lock() { *fd = None; }
    }
}

/// The interface as GotaTun's IP device, with the resolver in its read path.
#[derive(Clone)]
pub(crate) struct Tun {
    fd: Arc<AsyncFd<OwnedFd>>,
    mtu: u16,
    resolver: Option<Arc<Resolver>>,
}

impl Tun {
    /// Must be called inside the Tokio runtime that will drive the device.
    pub(crate) fn new(fd: OwnedFd, mtu: u16, resolver: Option<Arc<Resolver>>) -> io::Result<Self> {
        set_nonblocking(fd.as_raw_fd(), true)?;
        // SAFETY: the descriptor is owned here and stays open while registered.
        let fd = unsafe { AsyncFd::register(fd) }?;
        Ok(Self { fd: Arc::new(fd), mtu, resolver })
    }
}

impl IpSend for Tun {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        let packet = packet.into_bytes();
        loop {
            let mut ready = self.fd.writable().await?;
            match ready.try_io(|fd| write_packet(fd.as_raw_fd(), &packet)) {
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(result) => return result.map(drop),
                Err(_would_block) => continue,
            }
        }
    }
}

impl IpRecv for Tun {
    async fn recv<'a>(&'a mut self, pool: &mut PacketBufPool) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        loop {
            let mut packet = pool.get();
            let read = loop {
                let mut ready = self.fd.readable().await?;
                match ready.try_io(|fd| {
                    let count = unsafe { libc::read(fd.as_raw_fd(), packet.as_mut_ptr().cast(), packet.len()) };
                    if count < 0 { Err(io::Error::last_os_error()) } else { Ok(count as usize) }
                }) {
                    Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(result) => break result?,
                    Err(_would_block) => continue,
                }
            };
            if read == 0 { return Err(io::Error::from(io::ErrorKind::UnexpectedEof)); }
            packet.truncate(read);
            if crate::tailnet::intercept(&packet) { continue; }
            if let Some(resolver) = &self.resolver {
                if resolver.intercept(&packet) { continue; }
            }
            // A malformed packet from the interface is dropped, not fatal.
            if let Ok(packet) = packet.try_into_ip() { return Ok(std::iter::once(packet)); }
        }
    }

    fn mtu(&self) -> MtuWatcher { MtuWatcher::new(self.mtu) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn routes_follow_the_families_the_tunnel_carries() {
        let both = Config::full("Mustela VPN", 1280, vec!["172.16.0.2/32".parse().unwrap(), "fd00::2/128".parse().unwrap()],
            resolvers(true, &[]));
        assert_eq!(both.routes.len(), 2);
        assert!(both.json().contains(r#""dns":["198.18.53.53"]"#));
        let ipv4 = Config::full("Mustela VPN", 1500, vec!["10.41.0.2/16".parse().unwrap()], resolvers(false, &["10.41.0.1".parse().unwrap()]));
        assert_eq!(ipv4.json(), r#"{"session":"Mustela VPN","mtu":1500,"addresses":["10.41.0.2/16"],"routes":["0.0.0.0/0"],"dns":["10.41.0.1"]}"#);
    }

    #[test]
    fn duplicate_descriptors_are_independent() {
        let (a, b) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let copy = duplicate(a.as_raw_fd()).unwrap();
        drop(a);
        let sink = FdSink::new(copy);
        sink.send(b"ping");
        let mut buffer = [0u8; 8];
        assert_eq!(b.recv(&mut buffer).unwrap(), 4);
        sink.close();
        sink.send(b"late");
        b.set_nonblocking(true).unwrap();
        assert!(b.recv(&mut buffer).is_err());
    }
}
