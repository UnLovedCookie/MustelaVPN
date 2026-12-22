//! Linux implementation. Paths, sockets and credentials are used as before.
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

extern "C" { fn geteuid() -> u32; fn flock(fd: i32, operation: i32) -> i32; }

/// Maps a system path to this platform. On Linux every path is used as is.
pub(crate) fn path(path: &str) -> PathBuf { PathBuf::from(path) }

/// The identity the service compares with the authorized desktop user.
/// Gives freed memory back to the system. A probe's tunnels allocate a few MB each on
/// threads of their own, and glibc keeps that in per-thread arenas otherwise.
pub(crate) fn release_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        extern "C" { fn malloc_trim(pad: usize) -> i32; fn mallopt(parameter: i32, value: i32) -> i32; }
        // glibc raises its mmap threshold as big blocks are freed, after which later big
        // blocks (a WireGuard device's 26 MB receive buffers) stay in the heap for good.
        // A fixed threshold keeps them mmapped, so freeing returns them at once.
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| { unsafe { mallopt(-3, 128 * 1024) }; });
        unsafe { malloc_trim(0) };
    }
}

pub(crate) fn user_id() -> String { unsafe { geteuid() }.to_string() }
pub(crate) fn is_admin() -> bool { (unsafe { geteuid() }) == 0 }

pub(crate) fn random_uuid() -> Result<String, String> {
    fs::read_to_string("/proc/sys/kernel/random/uuid").map(|uuid| uuid.trim().to_owned())
        .map_err(|error| error.to_string())
}

pub(crate) fn random(buffer: &mut [u8]) -> io::Result<()> {
    File::open("/dev/urandom").and_then(|mut rng| rng.read_exact(buffer))
}

pub(crate) fn interface_exists(name: &str) -> bool { Path::new("/sys/class/net").join(name).exists() }
/// The network this computer is on, as its default gateway's address and
/// hardware address, which also tells whether there is a network at all.
/// Mustela's own tunnels are left out.
pub(crate) fn network_id() -> Option<String> {
    let routes = fs::read_to_string("/proc/net/route").ok()?;
    let arp = fs::read_to_string("/proc/net/arp").unwrap_or_default();
    network_from(&routes, &arp)
}
pub(crate) fn network_from(routes: &str, arp: &str) -> Option<String> {
    let (device, gateway) = routes.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (device, destination, gateway, mask) = (*fields.first()?, *fields.get(1)?, *fields.get(2)?, *fields.get(7)?);
        (destination == "00000000" && mask == "00000000" && gateway != "00000000" && !device.starts_with("mustela"))
            .then(|| Some((device, std::net::Ipv4Addr::from(u32::from_str_radix(gateway, 16).ok()?.swap_bytes()))))?
    })?;
    let gateway = gateway.to_string();
    let hardware = arp.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.first() == Some(&gateway.as_str()) && fields.get(5) == Some(&device)).then(|| fields.get(3).copied()).flatten()
    }).filter(|mac| *mac != "00:00:00:00:00:00");
    Some(format!("{gateway} {}", hardware.unwrap_or(device)))
}
/// Linux links do not outlive their owner, so a lingering one is still in use.
pub(crate) fn remove_stale_tunnel(_: &str) -> Result<bool, String> { Ok(false) }

pub(crate) fn owned_by_user(metadata: &Metadata) -> bool { metadata.uid() == unsafe { geteuid() } }
pub(crate) fn shared_writable(metadata: &Metadata) -> bool { metadata.mode() & 0o022 != 0 }
pub(crate) fn restrict_dir(path: &Path) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())
}
/// Service credential files are already private to root.
pub(crate) fn restrict_file(_: &Path) -> Result<(), String> { Ok(()) }
pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> { fs::DirBuilder::new().mode(0o700).create(path) }
pub(crate) fn create_private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().create_new(true).write(true).mode(0o600).open(path)
}
pub(crate) fn lock_file(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new().create(true).truncate(false).read(true).write(true).mode(0o600).custom_flags(0x20000)
        .open(path).map_err(|e| e.to_string())?;
    if unsafe { flock(file.as_raw_fd(), 2 | 4) } != 0 { return Err("Another app operation is in progress.".into()); }
    Ok(file)
}

/// The IANA time zone name, such as "Europe/Paris", from TZ or /etc/localtime.
pub(crate) fn time_zone() -> Option<String> {
    if let Ok(zone) = std::env::var("TZ") {
        let zone = zone.trim_start_matches(':');
        if zone.contains('/') { return zone.rsplit("zoneinfo/").next().map(str::to_owned); }
    }
    std::fs::read_link("/etc/localtime").ok()
        .and_then(|target| Some(target.to_str()?.rsplit_once("zoneinfo/")?.1.to_owned()))
        .or_else(|| std::fs::read_to_string("/etc/timezone").ok().map(|zone| zone.trim().to_owned()))
}
pub(crate) fn mark_socket(socket: socket2::SockRef<'_>, mark: u32) -> io::Result<()> { socket.set_mark(mark) }
/// Asks for BBR congestion control on a TCP socket. Kernels that carry BBRv3,
/// such as CachyOS's, serve it under the same name. The system default is left
/// alone: without BBR, or without the right to load it (only root may load the
/// module or use an algorithm outside net.ipv4.tcp_allowed_congestion_control),
/// the socket keeps the default.
pub(crate) fn use_bbr(socket: socket2::SockRef<'_>) { let _ = socket.set_tcp_congestion(b"bbr"); }
/// Gives a tunnel's UDP socket room for bursts. The default (about 208 KiB)
/// fills within milliseconds at a few hundred Mbit/s, and every datagram
/// dropped there is a lost tunnel packet. The service runs as root, so the
/// FORCE options pass net.core.rmem_max; without root the plain options
/// apply, capped by the kernel. Failure leaves the default.
/// Server timing (fastest.rs) runs only while no tunnel is up.
pub(crate) fn probe_socket(socket: socket2::SockRef<'_>) -> io::Result<()> {
    // The service's probes carry the tunnels' mark, which the offline kill switch admits for a comparison.
    if is_admin() { mark_socket(socket, crate::gota::MARK.parse().expect("numeric mark")) } else { Ok(()) }
}

pub(crate) fn grow_udp_buffers(socket: socket2::SockRef<'_>) {
    extern "C" { fn setsockopt(fd: i32, level: i32, name: i32, value: *const std::ffi::c_void, length: u32) -> i32; }
    const SOL_SOCKET: i32 = 1;
    const SO_SNDBUFFORCE: i32 = 32;
    const SO_RCVBUFFORCE: i32 = 33;
    let size = super::UDP_BUFFER as i32;
    for (force, plain) in [(SO_RCVBUFFORCE, true), (SO_SNDBUFFORCE, false)] {
        let forced = unsafe { setsockopt(socket.as_raw_fd(), SOL_SOCKET, force, (&size as *const i32).cast(), 4) } == 0;
        if !forced {
            let _ = if plain { socket.set_recv_buffer_size(super::UDP_BUFFER) } else { socket.set_send_buffer_size(super::UDP_BUFFER) };
        }
    }
}
/// Sends an ICMP echo `request` out of `device` with DF set, at its size even
/// above the route's MTU (IP_PMTUDISC_PROBE), and waits up to `wait` for a
/// reply that `accept` takes. A request larger than the device is a no.
pub(crate) fn echo_unfragmented(device: &str, target: std::net::Ipv4Addr, request: &[u8], wait: Duration,
    accept: impl Fn(&[u8]) -> bool) -> io::Result<bool> {
    use socket2::{Domain, Protocol, Socket, Type};
    extern "C" { fn setsockopt(fd: i32, level: i32, name: i32, value: *const std::ffi::c_void, length: u32) -> i32; }
    const IPPROTO_IP: i32 = 0;
    const IP_MTU_DISCOVER: i32 = 10;
    const IP_PMTUDISC_PROBE: i32 = 3;
    const EMSGSIZE: i32 = 90;
    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
    socket.bind_device(Some(device.as_bytes()))?;
    if unsafe { setsockopt(socket.as_raw_fd(), IPPROTO_IP, IP_MTU_DISCOVER, (&IP_PMTUDISC_PROBE as *const i32).cast(), 4) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // A raw socket reads and writes like a datagram socket.
    let socket = std::net::UdpSocket::from(socket);
    match socket.send_to(request, (target, 0)) {
        Err(error) if error.raw_os_error() == Some(EMSGSIZE) => return Ok(false),
        result => { result?; }
    }
    let deadline = std::time::Instant::now() + wait;
    let mut buffer = [0u8; 4096];
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() { return Ok(false); }
        socket.set_read_timeout(Some(left))?;
        match socket.recv(&mut buffer) {
            Ok(read) => if accept(&buffer[..read]) { return Ok(true); },
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => return Ok(false),
            Err(error) => return Err(error),
        }
    }
}
pub(crate) fn bind_device(socket: socket2::SockRef<'_>, device: &str, _ipv6: bool) -> io::Result<()> {
    socket.bind_device(Some(device.as_bytes()))
}

/// The installer that the administrator approved at setup. The service hands
/// it a verified service package to apply.
const INSTALLER: &str = "/usr/local/mustela/install-service";
const UNIT: &str = "/usr/local/mustela/mustela.service";

/// Starts the approved installer as a transient systemd unit. It runs outside
/// this service's sandbox, which cannot write /usr/local/mustela, and outlives
/// the service when the installer stops it to replace its files.
pub(crate) fn start_service_update(package: &Path, owner: &str) -> Result<(), String> {
    let installer = fs::symlink_metadata(INSTALLER)
        .map_err(|_| "This service was installed without its updater. Update it once from the desktop.")?;
    if !installer.is_file() || installer.uid() != 0 || installer.mode() & 0o022 != 0 {
        return Err("The Mustela VPN service updater is not owned by root.".into());
    }
    if owner.parse::<u32>().map_or(true, |uid| uid == 0) { return Err("Invalid Mustela VPN service owner.".into()); }
    let package = package.to_str().ok_or("Invalid service package path.")?;
    crate::checked(&crate::System, "systemd-run", &["--quiet", "--no-block", "--collect",
        "--unit=mustela-service-update", "--description=Mustela VPN service update", "--",
        INSTALLER, package, UNIT, owner, "disconnect"], 10).map(drop)
}

/// Calls `on_stop` once, on a thread of its own, when SIGTERM arrives.
pub(crate) fn install_stop_handler(on_stop: fn()) -> Result<(), String> {
    use std::sync::atomic::{AtomicI32, Ordering};
    extern "C" {
        fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
        fn write(fd: i32, buffer: *const std::ffi::c_void, length: usize) -> isize;
    }
    static WAKE: AtomicI32 = AtomicI32::new(-1);
    // A signal handler may not take locks or wake a condition variable, but it may write.
    extern "C" fn stop(_: i32) { unsafe { write(WAKE.load(Ordering::Relaxed), [1u8].as_ptr().cast(), 1) }; }
    let (mut woken, wake) = UnixStream::pair().map_err(|error| error.to_string())?;
    WAKE.store(std::os::fd::IntoRawFd::into_raw_fd(wake), Ordering::Relaxed);
    std::thread::spawn(move || if woken.read_exact(&mut [0]).is_ok() { on_stop() });
    if unsafe { signal(15, stop) } == usize::MAX {
        return Err("Could not install the shutdown handler.".into());
    }
    Ok(())
}

/// Desktop-to-service requests over a local socket with kernel-checked peers.
pub(crate) mod ipc {
    use super::*;
    const SOCKET: &str = "/run/mustela-firewall.sock";

    pub(crate) fn available() -> bool { Path::new(SOCKET).exists() }

    pub(crate) struct Client(UnixStream);
    impl Client {
        pub(crate) fn connect() -> io::Result<Self> { UnixStream::connect(SOCKET).map(Self) }
        /// Sends one request and half-closes, so the service sees its end.
        pub(crate) fn send(&mut self, message: &[u8]) -> io::Result<()> {
            self.0.set_read_timeout(Some(Duration::from_millis(100)))?;
            self.0.set_write_timeout(Some(Duration::from_secs(2)))?;
            self.0.write_all(message)?;
            self.0.shutdown(std::net::Shutdown::Write)
        }
        /// Returns WouldBlock or TimedOut after about 100 ms without data.
        pub(crate) fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> { self.0.read(buffer) }
    }

    pub(crate) struct Listener(UnixListener);
    pub(crate) struct Connection(pub(super) UnixStream);

    impl Listener {
        pub(crate) fn bind(_owner: &str) -> Result<Self, String> {
            match fs::remove_file(SOCKET) {
                Ok(()) => {},
                Err(e) if e.kind() == io::ErrorKind::NotFound => {},
                Err(e) => return Err(e.to_string()),
            }
            let listener = UnixListener::bind(SOCKET).map_err(|e| e.to_string())?;
            fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o666)).map_err(|e| e.to_string())?;
            Ok(Self(listener))
        }
        pub(crate) fn accept(&self) -> io::Result<Connection> { self.0.accept().map(|(stream, _)| Connection(stream)) }
    }
    impl Drop for Listener { fn drop(&mut self) { let _ = fs::remove_file(SOCKET); } }

    /// Unblocks a pending accept so the listener thread can observe shutdown.
    pub(crate) fn wake() { let _ = UnixStream::connect(SOCKET); }

    impl Connection {
        /// Linux SO_PEERCRED provides the UID assigned by the kernel.
        fn peer(&self) -> Option<String> {
            #[repr(C)]
            struct Credentials { pid: i32, uid: u32, gid: u32 }
            extern "C" { fn getsockopt(fd: i32, level: i32, name: i32,
                value: *mut Credentials, length: *mut u32) -> i32; }
            let mut credentials = Credentials { pid: 0, uid: 0, gid: 0 };
            let mut size = std::mem::size_of::<Credentials>() as u32;
            let rc = unsafe { getsockopt(self.0.as_raw_fd(), 1, 17, &mut credentials, &mut size) };
            (rc == 0 && size as usize == std::mem::size_of::<Credentials>()).then(|| credentials.uid.to_string())
        }
        /// The request, or None when someone other than `owner` sent it. The peer is checked before
        /// anything is read: the socket is open to every local user, and one who sends slowly would
        /// otherwise hold up the owner's requests. The inner None is a malformed request.
        pub(crate) fn request_from(&mut self, owner: &str, limit: u64) -> Option<Option<String>> {
            (self.peer().as_deref() == Some(owner)).then(|| self.read_request(limit))
        }
        fn read_request(&mut self, limit: u64) -> Option<String> {
            self.0.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
            self.0.set_write_timeout(Some(Duration::from_secs(2))).ok()?;
            let mut message = String::new();
            ((&mut self.0).take(limit + 1).read_to_string(&mut message).is_ok() && message.len() as u64 <= limit)
                .then_some(message)
        }
        /// The cancellation source for requests handled on this connection.
        pub(crate) fn source(&self) -> std::ffi::c_int { self.0.as_raw_fd() }
        pub(crate) fn reply(mut self, response: &[u8]) { let _ = self.0.write_all(response); }
    }

    /// True when the desktop closed both sides of a request and abandoned it.
    pub(crate) fn abandoned(fd: std::ffi::c_int) -> bool {
        #[repr(C)]
        struct PollFd { fd: std::ffi::c_int, events: i16, revents: i16 }
        extern "C" { fn poll(fds: *mut PollFd, count: usize, timeout: std::ffi::c_int) -> std::ffi::c_int; }
        // A request normally half-closes its write side. POLLHUP indicates
        // the desktop closed both sides and has abandoned the attempt.
        let mut poll_fd = PollFd { fd, events: 0, revents: 0 };
        (unsafe { poll(&mut poll_fd, 1, 0) }) > 0 && poll_fd.revents & (8 | 16 | 32) != 0
    }
}

/// The WARP MASQUE transport's tunnel device and outer socket.
// Unit tests replace the live transport.
/// Plain UDP for WireGuard: GotaTun's own sockets.
pub(crate) mod udp { pub(crate) type Factory = gotatun::udp::socket::UdpSocketFactory; }

#[cfg_attr(test, allow(dead_code))]
pub(crate) mod transport {
    use std::{io, net::Ipv4Addr};
    pub(crate) use crate::sys::netlink::Changes;

    pub(crate) struct Tun { pub(crate) device: tun::AsyncDevice }

    /// Creates the tun device. Call inside a Tokio runtime.
    pub(crate) fn open_tun(name: &str) -> Result<Tun, String> {
        let mut config = tun::Configuration::default();
        config.tun_name(name);
        tun::create_as_async(&config).map(|device| Tun { device }).map_err(|error| format!("Could not open {name}: {error}"))
    }

    /// The physical link that reaches the WARP server: the main table's
    /// IPv4 default route with the lowest metric, leaving out Mustela's own
    /// adapters. `ip route get` would name the tunnel once its routes exist,
    /// so a reconnect used to bind its socket to the tunnel itself.
    pub(crate) fn uplink(_peer: Ipv4Addr) -> Result<String, String> {
        let routes = std::fs::read_to_string("/proc/net/route").map_err(|_| "no route to WARP")?;
        uplink_from(&routes).ok_or_else(|| "No network connection reaches WARP.".into())
    }

    /// Reads /proc/net/route: Iface, Destination, Gateway, Flags, RefCnt,
    /// Use, Metric, Mask, ... in hex. A default route is up (flag 1) with
    /// destination and mask 0.
    pub(crate) fn uplink_from(routes: &str) -> Option<String> {
        routes.lines().skip(1).filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let flags = u32::from_str_radix(fields.get(3)?, 16).ok()?;
            let default = fields.get(1) == Some(&"00000000") && fields.get(7) == Some(&"00000000") && flags & 1 != 0;
            if !default || fields[0].starts_with("mustela") { return None; }
            Some((fields.get(6)?.parse::<u32>().ok()?, fields[0]))
        }).min_by_key(|(metric, _)| *metric).map(|(_, device)| device.to_owned())
    }

    /// The uplink and the source address packets to `peer` leave it with.
    /// Either changes when the computer joins another network. Connecting a
    /// UDP socket only picks the route and sends nothing.
    pub(crate) fn path(peer: Ipv4Addr) -> Option<(String, std::net::IpAddr)> {
        let device = uplink(peer).ok()?;
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).ok()?;
        socket.bind_device(Some(device.as_bytes())).ok()?;
        socket.connect(&std::net::SocketAddr::from((peer, 443)).into()).ok()?;
        let source = socket.local_addr().ok()?.as_socket()?.ip();
        Some((device, source))
    }

    /// Keeps the outer QUIC packets on that link once full-tunnel routes are
    /// installed. The service's routing mark is set only after the handshake,
    /// so the kill switch admits the server by socket owner (root), as it
    /// does for an entry layer, rather than by mark.
    pub(crate) fn bind_uplink(socket: socket2::SockRef<'_>, uplink: &str) -> io::Result<()> {
        socket.set_mark(crate::gota::MARK.parse().expect("numeric mark"))?;
        socket.bind_device(Some(uplink.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    /// Another user's request is dropped unread, so sending it slowly holds nothing up.
    #[test]
    fn only_the_owner_is_read() {
        use std::{io::Write, os::unix::net::UnixStream, time::{Duration, Instant}};
        let (_silent, service) = UnixStream::pair().unwrap();
        let started = Instant::now();
        assert_eq!(super::ipc::Connection(service).request_from("not-a-user", 64), None);
        assert!(started.elapsed() < Duration::from_secs(1));
        let (mut client, service) = UnixStream::pair().unwrap();
        client.write_all(b"sync").unwrap();
        drop(client);
        assert_eq!(super::ipc::Connection(service).request_from(&super::user_id(), 64), Some(Some("sync".into())));
    }

    #[test]
    fn network_is_the_physical_default_gateway() {
        let routes = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            mustela0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
            wlan0\t00000000\t01FEA8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n";
        let arp = "IP address       HW type     Flags       HW address            Mask     Device\n\
            192.168.254.1    0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlan0\n";
        assert_eq!(super::network_from(routes, arp).as_deref(), Some("192.168.254.1 aa:bb:cc:dd:ee:ff"));
        assert_eq!(super::network_from(routes, "").as_deref(), Some("192.168.254.1 wlan0"));
        assert!(super::network_from("Iface\n", "").is_none());
    }

    #[test]
    fn the_uplink_is_the_lowest_metric_physical_default_route() {
        let routes = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            mustela0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n\
            wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            eth0\t0000000A\t00000000\t0001\t0\t0\t100\t0000FFFF\t0\t0\t0\n\
            down0\t00000000\t0100000A\t0002\t0\t0\t1\t00000000\t0\t0\t0\n";
        assert_eq!(super::transport::uplink_from(routes).as_deref(), Some("eth0"));
        assert_eq!(super::transport::uplink_from("Iface\tDestination\n"), None);
    }
}
