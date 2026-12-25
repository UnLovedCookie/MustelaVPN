//! Riseup's OpenVPN sessions through OpenVPN 3 Core (openvpn/client.cpp).
//!
//! The core asks for the VPN interface through its TunBuilder callbacks.
//! This module keeps the interface's original descriptor and gives the core
//! a duplicate, so the interface outlives the core's reconnects and, with
//! the kill switch on, is replaced by the blocking interface when the
//! session ends. The core reads packets from the interface; its read path
//! calls [`mustela_tun_intercept`] first, so lookups sent to the tunnel's
//! encrypted resolver never reach the Riseup gateway.
use crate::tunnel_dns::Resolver;
use crate::tun::{Config, FdSink, Interface};
use ipnetwork::IpNetwork;
use std::ffi::{c_char, c_int, CStr, CString};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::IntoRawFd;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

const SESSION: &str = "Mustela VPN · Riseup";

#[cfg(target_os = "android")]
mod native {
    use std::ffi::{c_char, c_int};
    extern "C" {
        pub fn mustela_ovpn_start(profile: *const c_char, seconds: c_int) -> *mut c_char;
        pub fn mustela_ovpn_stop();
        pub fn mustela_ovpn_network_changed();
        pub fn mustela_ovpn_resume();
        pub fn mustela_ovpn_free(value: *mut c_char);
    }
    /// Gives Automatic's speed test of Riseup (core/src/auto/openvpn_speed.rs) its OpenVPN 3.
    pub fn install_speed_test() {
        crate::auto::openvpn_speed::install(crate::linked_engine!(crate::auto::openvpn_speed));
    }
}
/// Builds without Android do not link OpenVPN 3.
#[cfg(not(target_os = "android"))]
mod native {
    use std::ffi::{c_char, c_int};
    pub unsafe fn mustela_ovpn_start(_: *const c_char, _: c_int) -> *mut c_char { c"No OpenVPN 3 in this build".as_ptr().cast_mut() }
    pub unsafe fn mustela_ovpn_stop() {}
    pub unsafe fn mustela_ovpn_network_changed() {}
    pub unsafe fn mustela_ovpn_resume() {}
    pub unsafe fn mustela_ovpn_free(_: *mut c_char) {}
    pub fn install_speed_test() {}
}
pub(crate) use native::install_speed_test;

#[derive(Clone, PartialEq, Eq, Debug)]
enum Phase { Idle, Connecting, Connected, Failed(String) }

struct Shared {
    phase: Phase,
    /// Counts sessions, so a late callback from an old one is ignored.
    generation: u64,
    mode: String,
    guard: bool,
    stopping: bool,
    /// Set while a connected session is reconnecting or paused, so the app
    /// stops calling it connected; cleared when the core connects again.
    reconnecting: bool,
    interface: Option<Interface>,
    sink: Option<Arc<FdSink>>,
    resolver: Option<Arc<Resolver>>,
    server: Option<Ipv4Addr>,
    error: Option<String>,
}

static STATE: Mutex<Shared> = Mutex::new(Shared {
    phase: Phase::Idle, generation: 0, mode: String::new(), guard: false, stopping: false, reconnecting: false,
    interface: None, sink: None, resolver: None, server: None, error: None,
});
static CHANGED: Condvar = Condvar::new();
/// Read for every packet the core takes from the interface, so it is kept
/// apart from the session state.
static RESOLVER: RwLock<Option<Arc<Resolver>>> = RwLock::new(None);

fn state() -> MutexGuard<'static, Shared> { STATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner) }

fn text(value: *const c_char) -> String {
    if value.is_null() { return String::new(); }
    // SAFETY: the core passes a NUL-terminated string valid for this call.
    unsafe { CStr::from_ptr(value) }.to_string_lossy().into_owned()
}

/// A running session. The interface and resolver stay in this module.
pub(crate) struct Session {
    pub(crate) resolver: Option<Arc<Resolver>>,
    pub(crate) server: Option<Ipv4Addr>,
}

/// A connected OpenVPN session and what to tell the user about it.
pub(crate) struct Connected {
    pub(crate) session: Session,
    /// "udp" or "tcp".
    pub(crate) protocol: &'static str,
    pub(crate) message: String,
}

/// Starts OpenVPN 3 with `profile` and waits up to `wait` until it is connected.
/// A session that loses its server pauses after trying as long to reconnect.
/// `mode` is "default" for Riseup's resolver, or an encrypted DNS mode.
pub(crate) fn start(profile: &str, mode: &str, guard: bool, wait: Duration) -> Result<Session, String> {
    let profile = CString::new(profile).map_err(|_| "Invalid OpenVPN profile.")?;
    let generation = {
        let mut shared = state();
        shared.generation += 1;
        shared.phase = Phase::Connecting;
        shared.mode = mode.to_owned();
        shared.guard = guard;
        shared.stopping = false;
        shared.reconnecting = false;
        shared.server = None;
        shared.error = None;
        shared.generation
    };
    let error = unsafe { native::mustela_ovpn_start(profile.as_ptr(), wait.as_secs() as c_int) };
    if !error.is_null() {
        let message = text(error);
        if cfg!(target_os = "android") { unsafe { native::mustela_ovpn_free(error) }; }
        stop();
        return Err(message);
    }
    let deadline = Instant::now() + wait;
    let mut shared = state();
    let result = loop {
        if shared.generation != generation { break Err("Another connection replaced this one.".to_owned()); }
        match &shared.phase {
            Phase::Connected => break Ok(Session { resolver: shared.resolver.clone(), server: shared.server }),
            Phase::Failed(error) => break Err(error.clone()),
            Phase::Idle => break Err("OpenVPN stopped during activation.".into()),
            Phase::Connecting => {}
        }
        if crate::attempt::cancelled() { break Err(crate::attempt::CANCELLED.into()); }
        if Instant::now() >= deadline { break Err(format!("OpenVPN did not connect within {} seconds.", wait.as_secs())); }
        shared = CHANGED.wait_timeout(shared, Duration::from_millis(100))
            .unwrap_or_else(std::sync::PoisonError::into_inner).0;
    };
    drop(shared);
    if result.is_err() { stop(); }
    result
}

/// Ends the session and closes the interface. With the kill switch on, the
/// blocking interface takes its place first (see tun::Interface).
pub(crate) fn stop() {
    state().stopping = true;
    // The resolver first, while the tunnel still carries its connections'
    // last packets.
    if let Ok(mut current) = RESOLVER.write() { *current = None; }
    let resolver = state().resolver.take();
    if let Some(resolver) = resolver { resolver.stop(); }
    // Not under the lock: the core's thread may be in a callback that takes it.
    unsafe { native::mustela_ovpn_stop() };
    let interface = {
        let mut shared = state();
        shared.phase = Phase::Idle;
        shared.sink = None;
        shared.interface.take()
    };
    drop(interface);
    CHANGED.notify_all();
}

/// Some while an OpenVPN session is starting or running. The shared DNS
/// code asks, because OpenVPN tunnels here carry no IPv6.
pub(crate) fn active() -> Option<()> {
    matches!(state().phase, Phase::Connecting | Phase::Connected).then_some(())
}

/// True while the session is connected (or reconnecting after a pause).
/// The server of the session that is up, which the shared code asks for by session id.
pub(crate) fn connected_gateway(_session: &str) -> Option<Ipv4Addr> { state().server }

/// Names the server behind the loopback relay that the session connected to.
pub(crate) fn connected_through(server: Ipv4Addr) { state().server = Some(server); }

pub(crate) fn alive() -> bool { state().phase == Phase::Connected }

/// True while a session that had connected is reconnecting or paused.
pub(crate) fn reconnecting() -> bool {
    let shared = state();
    shared.phase == Phase::Connected && shared.reconnecting
}

pub(crate) fn resolver() -> Option<Arc<Resolver>> { state().resolver.clone() }

pub(crate) fn network_changed() { unsafe { native::mustela_ovpn_network_changed() }; }

/// The interface settings the core reports, as tun::Config.
fn interface_config(text: &str, encrypted: bool) -> Result<Config, String> {
    let mut addresses = Vec::new();
    let mut gateway = None;
    let mut dns = Vec::new();
    let mut mtu = 1500u16;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(' ') else { continue };
        match key {
            "address" => {
                // Riseup sessions carry IPv4 only (the profile says block-ipv6),
                // as on the desktop. Without an IPv6 address Android blocks IPv6.
                let address: IpNetwork = value.parse().map_err(|_| "OpenVPN reported an invalid address.")?;
                if address.is_ipv4() { addresses.push(address); }
            }
            "gateway" => gateway = value.parse::<Ipv4Addr>().ok(),
            "dns" => if let Ok(IpAddr::V4(server)) = value.parse() { dns.push(IpAddr::V4(server)); },
            "mtu" => mtu = value.parse::<u16>().map_err(|_| "OpenVPN reported an invalid MTU.")?.clamp(crate::masque_entry::MTU, 1500),
            _ => {}
        }
    }
    if addresses.is_empty() { return Err("OpenVPN did not assign an IPv4 tunnel address.".into()); }
    // Riseup advertises its gateway as the resolver, as the desktop assumes.
    if dns.is_empty() { dns.extend(gateway.map(IpAddr::V4)); }
    if !encrypted && dns.is_empty() { return Err("OpenVPN did not report a Riseup IPv4 DNS server.".into()); }
    Ok(Config::full(SESSION, mtu, addresses, crate::tun::resolvers(encrypted, &dns)))
}

/// Called by the core to create the interface. Returns a descriptor the
/// core owns, or -1.
#[no_mangle]
pub extern "C" fn mustela_ovpn_establish(settings: *const c_char) -> c_int {
    let settings = text(settings);
    std::panic::catch_unwind(|| {
        let mut shared = state();
        if shared.stopping { return -1; }
        let encrypted = shared.mode != "default";
        let result = interface_config(&settings, encrypted).and_then(|config| {
            let interface = config.establish(shared.guard)?;
            let core = interface.duplicate().map_err(|error| error.to_string())?;
            if encrypted {
                let reply = interface.duplicate().map_err(|error| error.to_string())?;
                match &shared.sink {
                    Some(sink) => sink.replace(reply),
                    None => {
                        let sink = Arc::new(FdSink::new(reply));
                        let resolver = Resolver::start(&shared.mode, sink.clone(), usize::from(config.mtu))?;
                        *RESOLVER.write().map_err(|_| "DNS state unavailable")? = Some(Arc::clone(&resolver));
                        shared.sink = Some(sink);
                        shared.resolver = Some(resolver);
                    }
                }
            }
            // Android already replaced the old interface with the new one.
            if let Some(old) = shared.interface.replace(interface) { old.release(); }
            Ok(core.into_raw_fd())
        });
        result.unwrap_or_else(|error| {
            crate::log::warn(&error);
            shared.error = Some(error);
            -1
        })
    }).unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn mustela_ovpn_protect(fd: c_int) -> c_int { c_int::from(crate::bridge::protect(fd)) }

#[no_mangle]
pub extern "C" fn mustela_ovpn_connected(server: *const c_char) {
    // Through an entry layer the core sees only the loopback relay; `connected_through` names the server.
    let server = text(server).parse().ok().filter(|server: &Ipv4Addr| !server.is_loopback());
    let mut shared = state();
    let mut returned = false;
    if shared.phase == Phase::Connecting || shared.phase == Phase::Connected {
        shared.server = server.or(shared.server);
        shared.phase = Phase::Connected;
        returned = std::mem::take(&mut shared.reconnecting);
    }
    drop(shared);
    CHANGED.notify_all();
    if returned { crate::bridge::status_changed(); }
}

#[no_mangle]
pub extern "C" fn mustela_ovpn_event(name: *const c_char, info: *const c_char, error: c_int, fatal: c_int) {
    let (name, info) = (text(name), text(info));
    let message = if info.is_empty() { format!("OpenVPN 3 {name}") } else { format!("OpenVPN 3 {name}: {info}") };
    if error != 0 || fatal != 0 { crate::log::warn(&message) } else { crate::log::info(&message) }
    if matches!(name.as_str(), "RECONNECTING" | "PAUSE") {
        let mut shared = state();
        let started = shared.phase == Phase::Connected && !std::mem::replace(&mut shared.reconnecting, true);
        drop(shared);
        if started { crate::bridge::status_changed(); }
    }
    if name == "PAUSE" && (crate::controller::offline() || !crate::controller::server_silent()) {
        // A paused session waits for a network change; try again anyway after
        // a while, in case the server rather than the network was away.
        let generation = state().generation;
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(20));
            let shared = state();
            // Without any network, its return resumes the session (`network_changed`).
            if shared.generation == generation && shared.phase == Phase::Connected && !shared.stopping && !crate::controller::offline() {
                drop(shared);
                unsafe { native::mustela_ovpn_resume() };
            }
        });
    }
}

#[no_mangle]
pub extern "C" fn mustela_ovpn_log(line: *const c_char) { crate::log::write("OVPN", &text(line)); }

/// Called once the core's connect() returns. `error` is set when it ended
/// on its own with an error rather than because it was stopped.
#[no_mangle]
pub extern "C" fn mustela_ovpn_exit(_error: c_int, message: *const c_char) {
    let message = text(message);
    let mut shared = state();
    if shared.stopping { return; }
    let reason = shared.error.take().unwrap_or_else(||
        if message.is_empty() { "OpenVPN stopped.".into() } else { format!("OpenVPN stopped: {message}") });
    let was_connected = shared.phase == Phase::Connected;
    shared.phase = Phase::Failed(reason.clone());
    drop(shared);
    CHANGED.notify_all();
    if was_connected {
        crate::log::warn(&reason);
        crate::controller::tunnel_failed(&reason);
    }
}

/// The core's read path. True when the packet was for the tunnel's resolver or the tailnet.
#[no_mangle]
pub extern "C" fn mustela_tun_intercept(packet: *const u8, length: usize) -> c_int {
    if packet.is_null() || length == 0 { return 0; }
    // SAFETY: the core passes its read buffer for the duration of this call.
    let packet = unsafe { std::slice::from_raw_parts(packet, length) };
    if crate::tailnet::intercept(packet) { return 1; }
    if !crate::packet::for_resolver(packet) { return 0; }
    let resolver = RESOLVER.read().ok().and_then(|resolver| resolver.clone());
    // Without a resolver the packet is dropped: lookups never leave in clear text.
    if let Some(resolver) = resolver { resolver.intercept(packet); }
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interface_carries_ipv4_and_riseup_or_encrypted_dns() {
        let text = "address 10.41.0.7/16\ngateway 10.41.0.1\naddress fd00::7/64\nmtu 1500\n";
        let config = interface_config(text, false).unwrap();
        assert_eq!(config.json(), r#"{"session":"Mustela VPN · Riseup","mtu":1500,"addresses":["10.41.0.7/16"],"routes":["0.0.0.0/0"],"dns":["10.41.0.1"]}"#);
        let config = interface_config(&format!("{text}dns 10.41.0.2\ndns fd00::1\n"), true).unwrap();
        assert!(config.json().contains(r#""dns":["198.18.53.53"]"#));
        assert!(interface_config("address fd00::7/64\n", true).is_err());
        assert!(interface_config("address 10.41.0.7/16\n", false).is_err());
        assert_eq!(interface_config("address 10.41.0.7/16\nmtu 9000\n", true).unwrap().mtu, 1500);
    }
}
