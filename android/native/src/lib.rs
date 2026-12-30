//! Mustela VPN for Android.
//!
//! The provider, DNS and HTTPS code is the desktop core's own source,
//! included below by path. What the desktop splits between an app and a
//! privileged service runs here inside the app's VpnService: there is no
//! firewall to program, because Android routes every app's traffic into the
//! tunnel this library is given, and blocks it while that tunnel is down.
//!
//! Sockets that must reach the provider directly (the tunnel transports and
//! setup requests) are excluded from the tunnel with VpnService.protect, the
//! Android form of the desktop's socket marks. Everything else, including
//! the encrypted DNS upstream and the egress check, goes through the tunnel.

// Shared with core/ (see docs/ARCHITECTURE.md).
#[path = "../../../core/src/attempt.rs"] mod attempt;
#[path = "../../../core/src/connect_ip/mod.rs"] mod connect_ip;
#[allow(dead_code)] #[path = "../../../core/src/connect_options.rs"] mod connect_options;
// Shared modules carry desktop-only helpers too.
#[path = "../../../core/src/control_http/mod.rs"] mod control_http;
#[allow(dead_code)] #[path = "../../../core/src/dns/mod.rs"] mod dns;
// Automatic's in-process tunnel tests (handshakes and download bursts) are the desktop's own code;
// their sockets are excluded from the VPN like the tunnels' (see `sys::mark_socket`).
#[path = "../../../core/src/auto/mod.rs"] mod auto;
#[path = "../../../core/src/json.rs"] mod json;
pub(crate) use json::{failure, object, quote, success};
#[path = "../../../core/src/fair_queue.rs"] mod fair_queue;
#[path = "../../../core/src/fallback.rs"] mod fallback;
#[path = "../../../core/src/design.rs"] mod design;
#[path = "../../../core/src/map.rs"] mod map;
#[allow(dead_code)] #[path = "../../../core/src/providers.rs"] mod providers;
#[allow(dead_code)] #[path = "../../../core/src/switches.rs"] mod switches;
#[path = "../../../core/src/md5.rs"] mod md5;
#[path = "../../../core/src/packet.rs"] mod packet;
#[path = "../../../core/src/release.rs"] mod release;
#[path = "../../../core/src/riseup_servers/mod.rs"] mod riseup_servers;
#[allow(dead_code)] #[path = "../../../core/src/signing.rs"] mod signing;
#[path = "../../../core/src/openvpn_profile.rs"] mod openvpn_profile;
#[path = "../../../core/src/tailnet.rs"] mod tailnet;
#[allow(dead_code)] #[path = "../../../core/src/user.rs"] mod user;
#[allow(dead_code)] #[path = "../../../core/src/warp.rs"] mod warp;
#[path = "../../../core/src/wireguard_profile.rs"] mod wireguard_profile;
#[path = "../../../core/src/wireguard_watch.rs"] mod wireguard_watch;

#[path = "../../../core/src/setup_hops.rs"] mod setup_hops;
#[path = "../../../core/src/setup_tunnel.rs"] mod setup_tunnel;
#[path = "../../../core/src/tunnel_stream.rs"] mod tunnel_stream;

// Android's own layers.
/// The tunnel's device name for the shared code that asks (auto/fastest.rs).
pub(crate) const TUNNEL: &str = sys::TUNNEL_DEVICE;

mod bridge;
mod control;
mod controller;
mod egress;
mod gota;
mod kill_switch;
mod store;
mod log;
mod masque;
mod masque_entry;
mod openvpn;
mod riseup;
mod routing_service;
mod setup_route;
mod sys;
mod tailnet_link;
mod tcp_dns;
mod tun;
mod tunnel_dns;
mod vpngate_connect;
mod wireguard;

#[path = "../../../core/src/service_api.rs"] mod service_api;
#[path = "../../../core/src/windscribe.rs"] mod windscribe;
#[path = "../../../core/src/proton/mod.rs"] mod proton;
#[path = "../../../core/src/vpngate.rs"] mod vpngate;
/// Android's one layered connection runs in process (masque_entry.rs), with no adapter to report.
mod layer { pub(crate) fn layered() -> bool { false } }

/// What the app's Kotlin code can call, through the JNI functions in
/// bridge.rs. Every reply is a JSON object with "ok".
pub mod api {
    /// Sets the app's private files directory. Call once, first.
    pub fn init(files: &str) -> String {
        static STDERR: std::sync::Once = std::sync::Once::new();
        STDERR.call_once(crate::log::capture_stderr);
        crate::openvpn::install_speed_test();
        match crate::sys::set_root(std::path::Path::new(files)) {
            Ok(()) => crate::success("ready"),
            Err(error) => crate::failure(&error),
        }
    }
    pub fn request(action: &str, first: &str, second: &str) -> String { crate::controller::request(action, first, second) }
    /// Connects `provider` with `options` (see controller.rs). Blocks until
    /// the tunnel is verified or fails; call from a worker thread.
    pub fn connect(provider: &str, options: &str) -> String { crate::controller::connect(provider, options) }
    pub fn disconnect() -> String { crate::controller::disconnect() }
    pub fn cancel() { crate::controller::cancel() }
    pub fn network_changed() { crate::controller::network_changed() }
    pub fn status() -> String { crate::controller::status() }
    pub fn logs() -> String { crate::log::recent() }
}

/// The command runner the shared code takes. Android runs no programs: the
/// shared modules compiled here only use it as a type parameter.
pub trait Runner {}
pub struct System;
impl Runner for System {}

/// Logs how long a connect step took.
pub(crate) fn timing(step: &str, since: std::time::Instant) {
    log::info(&format!("{step} took {} ms", since.elapsed().as_millis()));
}

pub(crate) fn diagnostic(level: &str, message: &str) { log::write(level, message); }

pub(crate) fn is_timeout(error: &str) -> bool {
    let message = error.to_ascii_lowercase();
    message.contains("timed out") || message.contains("timeout")
}
