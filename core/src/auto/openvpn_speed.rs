//! Measures Riseup's download speed in process: OpenVPN 3 connects with a tun that is only
//! a pair of functions (`service/openvpn3_speed.hpp`), and the userspace TCP/IP stack of
//! `crate::auto::tunnel_speed` downloads through it. There is no adapter, route or DNS change,
//! so it runs beside the other providers' tests, on Android, and with the kill switch on.
//!
//! OpenVPN 3 is C++ that only the service and Android's library link, so they hand its
//! functions over with `install`. Without them Riseup has no speed.
use super::tunnel_speed::{self, Deliver};
use std::{ffi::{c_char, c_int, c_void, CStr, CString}, net::{Ipv4Addr, SocketAddr}, sync::{mpsc, Mutex, OnceLock}, time::{Duration, Instant}};

/// The service request: `riseup-speed <udp|tcp> <address:port>`. The reply is the time to
/// connect and the speed, `{"ms":..,"mbps":..}`, or `{"none":true}`.
pub(crate) const REQUEST: &str = "riseup-speed ";
/// How long the server gets to bring the tunnel up. OpenVPN takes many round trips.
const CONNECT: Duration = Duration::from_secs(4);

/// What OpenVPN 3 calls during a test, all on the thread in `Engine::run`. Mirrors `MustelaSpeedCalls`.
#[repr(C)]
pub struct Calls {
    context: *const c_void,
    protect: unsafe extern "C" fn(*const c_void, isize) -> c_int,
    up: unsafe extern "C" fn(*const c_void, *const c_char),
    packet: unsafe extern "C" fn(*const c_void, *const u8, usize),
    log: unsafe extern "C" fn(*const c_void, *const c_char),
}

/// The functions of `service/openvpn3_speed.hpp`, where each is described. `linked_engine!` fills it in.
pub struct Engine {
    pub new: unsafe extern "C" fn(*const Calls) -> *mut c_void,
    pub run: unsafe extern "C" fn(*mut c_void, *const c_char, c_int),
    pub send: unsafe extern "C" fn(*mut c_void, *const u8, usize),
    pub stop: unsafe extern "C" fn(*mut c_void),
    pub free: unsafe extern "C" fn(*mut c_void),
}

/// The `Engine` of the OpenVPN 3 that the calling crate links; `$module` is the path to this module.
#[macro_export]
macro_rules! linked_engine {
    ($($module:tt)*) => {{
        use $($module)*::{Calls, Engine};
        use std::ffi::{c_char, c_int, c_void};
        extern "C" {
            fn mustela_openvpn3_speed_new(calls: *const Calls) -> *mut c_void;
            fn mustela_openvpn3_speed_run(test: *mut c_void, profile: *const c_char, seconds: c_int);
            fn mustela_openvpn3_speed_send(test: *mut c_void, data: *const u8, length: usize);
            fn mustela_openvpn3_speed_stop(test: *mut c_void);
            fn mustela_openvpn3_speed_free(test: *mut c_void);
        }
        Engine { new: mustela_openvpn3_speed_new, run: mustela_openvpn3_speed_run, send: mustela_openvpn3_speed_send,
            stop: mustela_openvpn3_speed_stop, free: mustela_openvpn3_speed_free }
    }};
}

static ENGINE: OnceLock<Engine> = OnceLock::new();
#[allow(dead_code)] // Android's tests on Linux link no OpenVPN 3.
pub fn install(engine: Engine) { let _ = ENGINE.set(engine); }

/// Where the tunnel's packets and its address go. Emptied when the session ends, so whoever
/// waits for either stops waiting.
struct Wire { deliver: Deliver, up: mpsc::Sender<Ipv4Addr> }
struct Context { wire: Mutex<Option<Wire>> }

impl Context {
    /// SAFETY: `context` must be the `Calls::context` of a test that has not been freed.
    unsafe fn with(context: *const c_void, work: impl FnOnce(&Wire)) {
        let context = unsafe { &*context.cast::<Self>() };
        if let Some(wire) = context.wire.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref() { work(wire); }
    }
}

/// Keeps the connection off any VPN's routes and lets it through the kill switch's opening for tests.
unsafe extern "C" fn protect(_: *const c_void, socket: isize) -> c_int {
    #[cfg(unix)]
    {
        // SAFETY: OpenVPN 3 owns the socket and keeps it open for this call.
        let socket = unsafe { std::os::fd::BorrowedFd::borrow_raw(socket as c_int) };
        let marked = crate::sys::mark_socket(socket2::SockRef::from(&socket), crate::gota::MARK.parse().expect("numeric mark"));
        if let Err(error) = &marked { eprintln!("Mustela VPN speed test over OpenVPN: could not mark its socket: {error}"); }
        c_int::from(marked.is_ok())
    }
    // Windows admits the service by its executable.
    #[cfg(windows)]
    { let _ = socket; 1 }
}
unsafe extern "C" fn up(context: *const c_void, address: *const c_char) {
    // SAFETY: OpenVPN 3 passes this test's context and a string that lasts for the call.
    unsafe {
        let Some(address) = CStr::from_ptr(address).to_str().ok().and_then(|text| text.parse().ok()) else { return };
        Context::with(context, |wire| { let _ = wire.up.send(address); });
    }
}
unsafe extern "C" fn packet(context: *const c_void, data: *const u8, length: usize) {
    // SAFETY: as in `up`, with `length` readable bytes.
    unsafe { Context::with(context, |wire| { wire.deliver.push(std::slice::from_raw_parts(data, length).to_vec()); }); }
}
unsafe extern "C" fn log(_: *const c_void, text: *const c_char) {
    // SAFETY: OpenVPN 3 passes a string that lasts for the call.
    eprintln!("OpenVPN 3 speed test: {}", unsafe { CStr::from_ptr(text) }.to_string_lossy().trim_end());
}

/// OpenVPN 3's test object. It must not outlive the `Context` its calls point to.
struct Test<'a> { engine: &'a Engine, pointer: *mut c_void }
// SAFETY: the C++ side locks what `send` and `stop` share with the thread in `run`.
unsafe impl Sync for Test<'_> {}
impl<'a> Test<'a> {
    fn new(engine: &'a Engine, context: &'a Context) -> Option<Self> {
        let calls = Calls { context: (context as *const Context).cast(), protect, up, packet, log };
        // SAFETY: the C++ side copies `calls`.
        let pointer = unsafe { (engine.new)(&calls) };
        (!pointer.is_null()).then_some(Self { engine, pointer })
    }
    /// Blocks until the session ends.
    fn run(&self, profile: &CStr) { unsafe { (self.engine.run)(self.pointer, profile.as_ptr(), CONNECT.as_secs() as c_int) } }
    fn send(&self, packet: &[u8]) { unsafe { (self.engine.send)(self.pointer, packet.as_ptr(), packet.len()) } }
    fn stop(&self) { unsafe { (self.engine.stop)(self.pointer) } }
}
impl Drop for Test<'_> { fn drop(&mut self) { unsafe { (self.engine.free)(self.pointer) } } }

/// The service's answer to `REQUEST`.
pub(crate) fn service(request: &str) -> Result<String, String> {
    let (protocol, endpoint) = request.split_once(' ').ok_or("Invalid Riseup speed request.")?;
    let endpoint: SocketAddr = endpoint.parse().map_err(|_| "Invalid OpenVPN endpoint")?;
    let public = matches!(endpoint, SocketAddr::V4(v4) if crate::riseup_servers::directory::public_ipv4(*v4.ip()));
    if !matches!(protocol, "udp" | "tcp") || !public || endpoint.port() == 0 { return Err("Invalid Riseup speed request.".into()); }
    let credentials = crate::openvpn_profile::riseup_credentials(&crate::riseup::prepare_credentials()?)?;
    let profile = format!("client\ndev tun\nnobind\n{credentials}{}", crate::openvpn_profile::remotes(protocol, &[endpoint]));
    let found = download(&format!("Riseup {protocol} to {endpoint}"), &profile, tunnel_speed::servers);
    crate::sys::release_memory();
    Ok(crate::object(&match found {
        Some((connect, mbps)) => std::iter::once(("ms", format!("{:.1}", connect.as_secs_f64() * 1000.0)))
            .chain(mbps.map(|mbps| ("mbps", format!("{mbps:.1}")))).collect::<Vec<_>>(),
        None => vec![("none", "true".into())],
    }))
}

/// How long `profile`'s tunnel took to come up and the speed through it. None when it did not.
fn download(tunnel: &str, profile: &str, servers: impl FnOnce() -> Vec<tunnel_speed::Target> + Send) -> Option<(Duration, Option<f64>)> {
    let engine = ENGINE.get()?;
    let profile = CString::new(profile).ok()?;
    let (link, deliver, mut collect) = tunnel_speed::wire();
    let (up, ready) = mpsc::channel();
    let context = Context { wire: Mutex::new(Some(Wire { deliver, up })) };
    let test = Test::new(engine, &context)?;
    std::thread::scope(|scope| {
        // Ends the session however this returns; the scope then waits for its thread.
        struct Stop<'a>(&'a Test<'a>);
        impl Drop for Stop<'_> { fn drop(&mut self) { self.0.stop(); } }
        let _stop = Stop(&test);
        let started = Instant::now();
        let servers = scope.spawn(servers);
        scope.spawn(|| {
            test.run(&profile);
            *context.wire.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        });
        let Ok(local) = ready.recv_timeout(CONNECT) else {
            eprintln!("Mustela VPN speed test over {tunnel}: no tunnel after {} ms", started.elapsed().as_millis());
            return None;
        };
        let connect = started.elapsed();
        scope.spawn(|| while let Some(packet) = collect.blocking_next() { test.send(&packet); });
        // `link` goes with the download, which ends the thread above.
        Some((connect, tunnel_speed::download(tunnel, link, local, &servers.join().ok()?, false)))
    })
}

#[cfg(all(test, openvpn3))]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
    use std::{fs, io::{Read, Write}, net::TcpListener, process::{Command, Stdio}, sync::Arc};

    /// A real OpenVPN server on this computer, with an HTTPS server behind it. See "Tests" in docs/ARCHITECTURE.md.
    #[test]
    #[ignore = "needs OpenVPN 3 linked in, root, /dev/net/tun and the openvpn command"]
    fn a_tunnel_without_an_adapter_downloads() {
        install(crate::linked_engine!(crate::auto::openvpn_speed));
        let dir = std::env::temp_dir().join(format!("mustela-openvpn-speed-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new([]).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
        let issuer = Issuer::new(ca, ca_key);
        let leaf = |usage| {
            let key = KeyPair::generate().unwrap();
            let mut leaf = CertificateParams::new([]).unwrap();
            // Another name than the CA's, or OpenVPN takes the certificate for a self-signed one.
            leaf.distinguished_name.push(DnType::CommonName, "Mustela VPN test");
            leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            leaf.extended_key_usages = vec![usage];
            (leaf.signed_by(&key, &issuer).unwrap().pem(), key.serialize_pem())
        };
        let (server_cert, server_key) = leaf(ExtendedKeyUsagePurpose::ServerAuth);
        let (cert, key) = leaf(ExtendedKeyUsagePurpose::ClientAuth);
        for (name, text) in [("ca.crt", &ca_pem), ("server.crt", &server_cert), ("server.key", &server_key)] { fs::write(dir.join(name), text).unwrap(); }
        let config = tunnel_speed::tests::server_config();
        for (protocol, mode) in [("udp", "udp4"), ("tcp", "tcp4-server")] {
            let log = dir.join(format!("{protocol}.log"));
            let mut server = Command::new("openvpn").current_dir(&dir).stdout(fs::File::create(&log).unwrap()).stdin(Stdio::null())
                .args(["--local", "127.0.0.1", "--port", "11940", "--proto", mode, "--dev", "speed-test", "--dev-type", "tun", "--topology", "subnet",
                    "--server", "10.67.0.0", "255.255.255.0", "--dh", "none", "--ca", "ca.crt", "--cert", "server.crt", "--key", "server.key",
                    "--disable-dco", "--push", "redirect-gateway def1", "--push", "dhcp-option DNS 10.67.0.1", "--verb", "3"]).spawn().unwrap();
            let up = (0..50).any(|_| { std::thread::sleep(Duration::from_millis(100)); fs::read_to_string(&log).unwrap().contains("Initialization Sequence Completed") });
            assert!(up, "{}", fs::read_to_string(&log).unwrap());
            let listener = TcpListener::bind("10.67.0.1:443").unwrap();
            let config = Arc::clone(&config);
            let web = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket.set_write_timeout(Some(Duration::from_secs(1))).unwrap();
                socket.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                let mut tls = rustls::ServerConnection::new(config).unwrap();
                let mut stream = rustls::Stream::new(&mut tls, &mut socket);
                let _ = stream.read(&mut [0; 1024]);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 900000000\r\n\r\n");
                while stream.write_all(&[0; 16 << 10]).is_ok() {}
            });
            let routes = fs::read_to_string("/proc/net/route").unwrap();
            let links = || fs::read_dir("/sys/class/net").unwrap().count();
            let before = links();
            let remote = crate::openvpn_profile::remotes(protocol, &["127.0.0.1:11940".parse().unwrap()]);
            let profile = format!("client\ndev tun\nnobind\nremote-cert-tls server\n<ca>\n{ca_pem}</ca>\n<cert>\n{cert}</cert>\n<key>\n{key}</key>\n{remote}");
            let started = Instant::now();
            let found = download(protocol, &profile, || vec![tunnel_speed::Target { host: "speed.test", path: "/file", ip: Ipv4Addr::new(10, 67, 0, 1) }]);
            println!("{protocol}: {found:?} in {:?}", started.elapsed());
            assert_eq!((before, routes), (links(), fs::read_to_string("/proc/net/route").unwrap()));
            server.kill().unwrap();
            server.wait().unwrap();
            assert!(found.and_then(|(_, mbps)| mbps).is_some_and(|mbps| mbps > 20.0), "{}", fs::read_to_string(&log).unwrap());
            web.join().unwrap();
            // Nobody answers now: the test gives up in time.
            let started = Instant::now();
            assert!(download(protocol, &profile, Vec::new).is_none());
            assert!(started.elapsed() < CONNECT + Duration::from_secs(1));
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
