//! The OpenVPN 3 client process. The service starts its own executable with
//! `--openvpn3-client` (see `openvpn.rs`) and writes the profile to standard
//! input, ending with `PROFILE_END`. The client reports the tunnel in
//! `READY` once it connects. Closing standard input, or SIGTERM on Linux,
//! asks it to disconnect cleanly.
//!
//! OpenVPN 3 Core itself is C++ (`service/openvpn3.cpp`), linked only into
//! the service executable, which passes its two entry points in as `Engine`.
use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::io::BufRead;
use std::sync::{atomic::{AtomicBool, Ordering}, OnceLock};

pub(crate) const PROFILE_END: &str = "</mustela-profile>";
pub(crate) const READY: &str = "/run/mustela-openvpn/core-ready";
const PROFILE_LIMIT: usize = 65_536;

/// Called with the tunnel report once connected, or with null once disconnected.
pub type Ready = unsafe extern "C" fn(context: *mut c_void, report: *const c_char);

/// OpenVPN 3 Core's entry points, from `service/openvpn3.cpp`.
pub struct Engine {
    /// Connects with `profile` and blocks until the session ends; 0 means a clean end.
    /// On Linux its sockets carry the firewall `mark`.
    pub run: unsafe extern "C" fn(profile: *const c_char, dco: c_int, mark: c_uint, ready: Ready, context: *mut c_void) -> c_int,
    /// Asks a running session to disconnect. Safe from any thread.
    pub stop: unsafe extern "C" fn(),
    /// Drops the connection and makes it again, from any thread.
    pub reconnect: unsafe extern "C" fn(),
}

static STOPPING: AtomicBool = AtomicBool::new(false);
static ENGINE_STOP: OnceLock<unsafe extern "C" fn()> = OnceLock::new();

/// Asks the session to end, on SIGTERM or when standard input closes.
fn request_stop() {
    STOPPING.store(true, Ordering::Relaxed);
    if let Some(stop) = ENGINE_STOP.get() { unsafe { stop() }; }
}

/// The engine's report is `tun <name>`, `remote <address>`, `gateway <address>`
/// and one `dns <address>` per pushed resolver. The service reads `READY` as
/// the server line, then the resolvers: the pushed ones, or else the gateway
/// (Riseup's gateway is its resolver, and the Windows client ignores pushed DNS).
fn ready_file(report: &str) -> Result<String, String> {
    let field = |name: &'static str| report.lines().filter_map(move |line| line.strip_prefix(name)?.strip_prefix(' '));
    if cfg!(unix) && field("tun").next() != Some(crate::TUNNEL) {
        return Err("OpenVPN 3 created an unexpected tunnel interface".into());
    }
    let remote = field("remote").next().ok_or("OpenVPN 3 reported no server")?;
    let mut servers: Vec<&str> = field("dns").collect();
    if servers.is_empty() { servers.extend(field("gateway").next()); }
    Ok(std::iter::once(format!("remote {remote}")).chain(servers.into_iter().map(String::from))
        .map(|line| line + "\n").collect())
}

unsafe extern "C" fn on_ready(context: *mut c_void, report: *const c_char) {
    let engine = unsafe { &*context.cast::<Engine>() };
    let ready = crate::sys::path(READY);
    if report.is_null() {
        let _ = std::fs::remove_file(&ready);
        return;
    }
    let report = unsafe { CStr::from_ptr(report) }.to_string_lossy();
    // A reconnect can recreate the tunnel, which takes its routes with it.
    #[cfg(unix)]
    let carried = crate::route_guard::carry("-4", crate::TUNNEL, None);
    #[cfg(windows)]
    let carried = Ok::<_, String>(());
    let written = carried.and_then(|()| ready_file(&report)).and_then(|text| crate::atomic::write(&ready, text).map_err(|error| error.to_string()));
    if let Err(error) = written {
        eprintln!("OpenVPN 3: {error}");
        unsafe { (engine.stop)() };
        return;
    }
    #[cfg(unix)]
    {
        if let Err(error) = crate::openvpn::restore_dns() { eprintln!("OpenVPN 3: could not restore the tunnel's DNS: {error}"); }
        static FOLLOWING: std::sync::Once = std::sync::Once::new();
        let server = report.lines().find_map(|line| line.strip_prefix("remote ")?.parse::<std::net::Ipv4Addr>().ok());
        SERVER.store(server.map_or(0, u32::from), Ordering::Relaxed);
        let reconnect = engine.reconnect;
        FOLLOWING.call_once(|| { std::thread::spawn(move || follow_network(reconnect)); });
    }
}

/// The connected server's IPv4 address, or 0 while there is none.
#[cfg(unix)]
static SERVER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Reconnects when the network comes back. A lost link takes the server's host route with it, so
/// OpenVPN's own packets would then enter the tunnel, and nothing arrives until its ping timeout
/// minutes later. Inside an entry layer the server's packets have a route of their own.
#[cfg(unix)]
fn follow_network(reconnect: unsafe extern "C" fn()) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return };
    runtime.block_on(async {
        let changes = crate::sys::transport::Changes::watch();
        loop {
            changes.next().await;
            let server = SERVER.load(Ordering::Relaxed);
            if server != 0 && crate::sys::network_id().is_some() && crate::sys::netlink::routes_via(crate::TUNNEL, server.into()) {
                SERVER.store(0, Ordering::Relaxed);
                eprintln!("OpenVPN 3: the network changed; reconnecting");
                unsafe { reconnect() };
            }
        }
    });
}

/// Reads the profile, up to its end marker, from standard input.
fn read_profile(input: &mut impl BufRead) -> Option<String> {
    let mut profile = String::new();
    for line in input.lines() {
        let line = line.ok()?;
        let line = line.strip_suffix('\r').unwrap_or(&line);
        if line == PROFILE_END { return (!profile.is_empty()).then_some(profile); }
        profile.push_str(line);
        profile.push('\n');
        if profile.len() > PROFILE_LIMIT { return None; }
    }
    None
}

/// The `--openvpn3-client` process.
pub fn run(engine: Engine) -> i32 {
    // Only the privileged service may start this internal entry.
    #[cfg(unix)]
    let service = crate::sys::is_admin();
    #[cfg(windows)]
    let service = crate::sys::is_local_system();
    if !service { return 1; }
    let mut input = std::io::stdin().lock();
    let Some(profile) = read_profile(&mut input) else { return 1; };
    drop(input);
    // The Linux kernel offload (ovpn) carries both UDP and TCP sessions.
    // Servers that push no peer-id (VPN Gate's SoftEther) cannot use it.
    let dco = cfg!(unix) && !profile.lines().any(|line| line == crate::openvpn::NO_OFFLOAD);
    let Ok(profile) = CString::new(profile) else { return 1; };
    let _ = ENGINE_STOP.set(engine.stop);
    if crate::sys::install_stop_handler(request_stop).is_err() { return 1; }
    // Standard input reaches its end when the service disconnects or exits.
    std::thread::spawn(|| {
        std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).ok();
        request_stop();
    });
    #[cfg(unix)]
    let mark = crate::gota::MARK.parse().expect("numeric mark");
    #[cfg(windows)]
    let mark = 0;
    let context = (&engine as *const Engine).cast_mut().cast();
    let failed = unsafe { (engine.run)(profile.as_ptr(), c_int::from(dco), mark, on_ready, context) } != 0;
    let _ = std::fs::remove_file(crate::sys::path(READY));
    // Leave without waiting for the standard input reader.
    std::process::exit(i32::from(failed && !STOPPING.load(Ordering::Relaxed)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_profile_ends_at_its_marker() {
        let mut input = "client\r\nremote 192.0.2.1 443 udp4\n</mustela-profile>\nignored\n".as_bytes();
        assert_eq!(read_profile(&mut input).as_deref(), Some("client\nremote 192.0.2.1 443 udp4\n"));
        assert_eq!(read_profile(&mut "client\n".as_bytes()), None);
        assert_eq!(read_profile(&mut "</mustela-profile>\n".as_bytes()), None);
    }

    #[test]
    fn pushed_resolvers_win_over_the_gateway() {
        let tun = format!("tun {}\n", crate::TUNNEL);
        assert_eq!(ready_file(&format!("{tun}remote 192.0.2.1\ngateway 10.0.0.1\ndns 10.0.0.2\ndns 10.0.0.3\n")).unwrap(),
            "remote 192.0.2.1\n10.0.0.2\n10.0.0.3\n");
        assert_eq!(ready_file(&format!("{tun}remote 192.0.2.1\ngateway 10.0.0.1\n")).unwrap(), "remote 192.0.2.1\n10.0.0.1\n");
        assert!(ready_file(&format!("{tun}gateway 10.0.0.1\n")).is_err());
        #[cfg(unix)]
        assert!(ready_file("tun other0\nremote 192.0.2.1\n").is_err());
    }
}
