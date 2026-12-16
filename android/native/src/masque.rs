//! Cloudflare WARP over MASQUE (CONNECT-IP), through the same Go transport
//! as the desktop, built as libmustela_transport.so.
use crate::dns::Resolver;
use crate::tun::{Config, FdSink, Interface};
use std::ffi::{c_char, c_int, CString};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const IDENTITY: &str = "/usr/local/mustela/state/masque.json";
const PROVIDER_DNS: [&str; 2] = ["1.1.1.1", "2606:4700:4700::1111"];

/// The resolver the Go transport hands DNS packets to.
static RESOLVER: RwLock<Option<Arc<Resolver>>> = RwLock::new(None);

#[cfg(target_os = "android")]
mod native {
    use std::ffi::{c_char, c_int};
    #[link(name = "mustela_transport")]
    extern "C" {
        pub fn mustela_masque_android_configure(identity: *const c_char, protect: extern "C" fn(c_int) -> c_int,
            dns: extern "C" fn(*const u8, c_int) -> c_int, address: u32);
        pub fn mustela_masque_android_start(tun: c_int) -> *mut c_char;
        pub fn mustela_masque_android_active() -> c_int;
        pub fn mustela_masque_endpoint() -> *mut c_char;
        pub fn mustela_masque_stop();
        pub fn mustela_masque_cancel();
        pub fn mustela_transport_free(value: *mut c_char);
    }
}
/// Builds without Android have no Go transport.
#[cfg(not(target_os = "android"))]
#[allow(clippy::missing_safety_doc)]
mod native {
    use std::ffi::{c_char, c_int};
    pub unsafe fn mustela_masque_android_configure(_: *const c_char, _: extern "C" fn(c_int) -> c_int,
        _: extern "C" fn(*const u8, c_int) -> c_int, _: u32) {}
    pub unsafe fn mustela_masque_android_start(_: c_int) -> *mut c_char {
        c"No MASQUE transport in this build".as_ptr().cast_mut()
    }
    pub unsafe fn mustela_masque_android_active() -> c_int { 0 }
    pub unsafe fn mustela_masque_endpoint() -> *mut c_char { std::ptr::null_mut() }
    pub unsafe fn mustela_masque_stop() {}
    pub unsafe fn mustela_masque_cancel() {}
    pub unsafe fn mustela_transport_free(_: *mut c_char) {}
}

/// Takes a string the transport allocated.
fn take(value: *mut c_char) -> Option<String> {
    if value.is_null() { return None; }
    let text = unsafe { std::ffi::CStr::from_ptr(value) }.to_string_lossy().into_owned();
    if cfg!(target_os = "android") { unsafe { native::mustela_transport_free(value) }; }
    Some(text)
}

extern "C" fn protect(fd: c_int) -> c_int { c_int::from(crate::bridge::protect(fd)) }

extern "C" fn intercept(packet: *const u8, length: c_int) -> c_int {
    if packet.is_null() || length <= 0 { return 0; }
    // SAFETY: Go passes a live packet buffer for the duration of this call.
    let packet = unsafe { std::slice::from_raw_parts(packet, length as usize) };
    let resolver = RESOLVER.read().ok().and_then(|resolver| resolver.clone());
    // Without a resolver the packet is dropped: lookups never leave in clear text.
    resolver.map_or(1, |resolver| c_int::from(resolver.intercept(packet) || crate::packet::for_resolver(packet)))
}

/// Saves a MASQUE identity, enrolling with Cloudflare the first time.
pub(crate) fn prepare() -> Result<(), String> { crate::warp::prepare_masque() }

/// The interface WARP's MASQUE identity needs.
pub(crate) fn interface(encrypted: bool) -> Result<Config, String> {
    let (ipv4, ipv6) = crate::warp::masque_addresses()?;
    let addresses = vec![ipnetwork::IpNetwork::new(ipv4.into(), 32).map_err(|e| e.to_string())?,
        ipnetwork::IpNetwork::new(ipv6.into(), 128).map_err(|e| e.to_string())?];
    let provider: Vec<IpAddr> = PROVIDER_DNS.iter().map(|ip| ip.parse().expect("fixed resolver")).collect();
    Ok(Config::full("Mustela VPN · WARP MASQUE", 1280, addresses, crate::tun::resolvers(encrypted, &provider)))
}

pub(crate) struct Session {
    fd: Option<OwnedFd>,
    pub(crate) resolver: Option<Arc<Resolver>>,
    stopping: Arc<AtomicBool>,
    restart: Arc<AtomicBool>,
    monitor: Option<JoinHandle<()>>,
    pub(crate) exit: (String, String),
}

/// Gives the transport the identity file, the socket protector and the DNS
/// hook. Everything it does reads the identity, so this comes first.
fn configure(encrypted_dns: bool) -> Result<(), String> {
    let identity = CString::new(crate::sys::path(IDENTITY).to_string_lossy().into_owned()).map_err(|e| e.to_string())?;
    let address = if encrypted_dns { u32::from(crate::packet::DNS_V4) } else { 0 };
    unsafe { native::mustela_masque_android_configure(identity.as_ptr(), protect, intercept, address) };
    Ok(())
}

/// Starts one transport session on the interface, cancellable by the app.
fn start_session(fd: &OwnedFd) -> Result<(), String> {
    crate::attempt::check()?;
    let done = Arc::new(AtomicBool::new(false));
    let watcher = {
        let done = Arc::clone(&done);
        let source = crate::attempt::source();
        std::thread::spawn(move || crate::attempt::scoped(source, || {
            while !done.load(Ordering::Acquire) {
                if crate::attempt::cancelled() { unsafe { native::mustela_masque_cancel() }; break; }
                std::thread::sleep(Duration::from_millis(80));
            }
        }))
    };
    let result = take(unsafe { native::mustela_masque_android_start(fd.as_raw_fd()) });
    done.store(true, Ordering::Release);
    let _ = watcher.join();
    match result {
        None => Ok(()),
        Some(error) => Err(format!("MASQUE: {error}")),
    }
}

pub(crate) fn start(mode: &str, interface: &Interface) -> Result<Session, String> {
    configure(mode != "default")?;
    let endpoint = take(unsafe { native::mustela_masque_endpoint() }).unwrap_or_default();
    if let Some(error) = endpoint.strip_prefix("error: ") { return Err(error.to_owned()); }
    let resolver = if mode != "default" {
        let sink = Arc::new(FdSink::new(interface.duplicate().map_err(|e| e.to_string())?));
        Some(Resolver::start(mode, true, sink, 1280)?)
    } else { None };
    *RESOLVER.write().map_err(|_| "DNS state unavailable")? = resolver.clone();
    let mut session = Session {
        fd: Some(interface.duplicate().map_err(|e| e.to_string())?), resolver,
        stopping: Arc::new(AtomicBool::new(false)), restart: Arc::new(AtomicBool::new(false)),
        monitor: None, exit: Default::default(),
    };
    let started = start_session(session.fd.as_ref().expect("descriptor kept"))
        .and_then(|()| crate::egress::trace_with_retry())
        .and_then(|trace| if crate::wireguard_profile::confirms_egress(true, &trace) { Ok(trace) }
            else { Err("WARP egress verification failed.".into()) });
    match started {
        Ok(trace) => {
            session.exit = crate::egress::location(&trace);
            session.monitor = Some(monitor(session.fd.as_ref().expect("descriptor kept").try_clone()
                .map_err(|e| e.to_string())?, Arc::clone(&session.stopping), Arc::clone(&session.restart)));
            crate::log::info("MASQUE tunnel egress verified.");
            Ok(session)
        }
        Err(error) => { session.stop(); Err(error) }
    }
}

/// Keeps the session running. A session that ends on its own, or that a
/// network change asked to restart, is started again on the same interface,
/// so traffic waits inside the VPN instead of leaving without it.
fn monitor(fd: OwnedFd, stopping: Arc<AtomicBool>, restart: Arc<AtomicBool>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut failures = 0u32;
        let mut retry_at = Instant::now();
        while !stopping.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(250));
            let requested = restart.swap(false, Ordering::AcqRel);
            if requested { unsafe { native::mustela_masque_stop() }; }
            let active = unsafe { native::mustela_masque_android_active() } != 0;
            if active || Instant::now() < retry_at || stopping.load(Ordering::Acquire) { continue; }
            if !requested { crate::log::warn("The MASQUE session ended; starting a new one."); }
            match crate::attempt::scoped(-1, || start_session(&fd)) {
                Ok(()) => { failures = 0; crate::log::info("MASQUE session restored."); }
                Err(error) => {
                    failures += 1;
                    crate::log::warn(&format!("{error} (attempt {failures})"));
                    if failures >= 5 {
                        crate::log::warn("MASQUE could not reconnect.");
                        if !stopping.load(Ordering::Acquire) { crate::controller::tunnel_failed("WARP MASQUE could not reconnect."); }
                        return;
                    }
                    retry_at = Instant::now() + Duration::from_secs(1 << failures.min(4));
                }
            }
        }
    })
}

impl Session {
    pub(crate) fn network_changed(&self) { self.restart.store(true, Ordering::Release); }

    pub(crate) fn stop(mut self) {
        self.stopping.store(true, Ordering::Release);
        // A restart may be in its handshake; abandon it rather than wait.
        unsafe { native::mustela_masque_cancel() };
        if let Some(monitor) = self.monitor.take() { let _ = monitor.join(); }
        unsafe { native::mustela_masque_stop() };
        if let Some(resolver) = self.resolver.take() { resolver.stop(); }
        if let Ok(mut current) = RESOLVER.write() { *current = None; }
        drop(self.fd.take());
    }
}
