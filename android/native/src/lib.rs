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
#[path = "../../../core/src/connect_ip.rs"] mod connect_ip;
#[path = "../../../core/src/connect_options.rs"] mod connect_options;
#[path = "../../../core/src/connect_ip_h2.rs"] mod connect_ip_h2;
// Shared modules carry desktop-only helpers too.
#[allow(dead_code)] #[path = "../../../core/src/control_http.rs"] mod control_http;
#[allow(dead_code)] #[path = "../../../core/src/dns.rs"] mod dns;
#[path = "../../../core/src/dns_transport.rs"] mod dns_transport;
#[allow(dead_code)] #[path = "../../../core/src/dnscrypt.rs"] mod dnscrypt;
#[path = "../../../core/src/auto.rs"] mod auto;
#[allow(dead_code)] #[path = "../../../core/src/fastest.rs"] mod fastest;
#[path = "../../../core/src/json.rs"] mod json;
#[path = "../../../core/src/fallback.rs"] mod fallback;
#[path = "../../../core/src/masque_open.rs"] mod masque_open;
#[allow(dead_code)] #[path = "../../../core/src/protocol_history.rs"] mod protocol_history;
#[allow(dead_code)] #[path = "../../../core/src/providers.rs"] mod providers;
#[path = "../../../core/src/md5.rs"] mod md5;
#[path = "../../../core/src/riseup_directory.rs"] mod riseup_directory;
#[path = "../../../core/src/riseup_pem.rs"] mod riseup_pem;
#[path = "../../../core/src/riseup_state.rs"] mod riseup_state;
#[path = "../../../core/src/openvpn_profile.rs"] mod openvpn_profile;
#[path = "../../../core/src/tor_setup.rs"] mod tor_setup;
#[allow(dead_code)] #[path = "../../../core/src/user.rs"] mod user;
#[allow(dead_code)] #[path = "../../../core/src/warp.rs"] mod warp;
// The app picks the provider itself, so the ids that name it go unused.
#[allow(dead_code)]
#[path = "../../../core/src/wireguard_profile.rs"] mod wireguard_profile;

// Android's own layers.
/// The tunnel's device name for the shared code that asks (fastest.rs).
pub(crate) const TUNNEL: &str = sys::TUNNEL_DEVICE;

mod bridge;
mod control;
mod controller;
mod egress;
mod gota;
mod kill_switch;
mod log;
mod masque;
mod openvpn;
mod packet;
mod riseup;
mod routing_service;
mod sys;
mod tcp_dns;
mod tun;
mod tunnel_dns;
mod vpngate_connect;
mod wireguard;

/// Windscribe is desktop-only so far; the shared HTTPS code only needs its host name.
/// The desktop's curl-like TLS (Windscribe only) is not built here.
mod chrome_tls {
    use std::{io, pin::Pin, task::{Context, Poll}};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    pub(crate) struct AppTls<S>(S, std::convert::Infallible);
    impl<S> AppTls<S> { pub(crate) fn alpn(&self) -> Option<Vec<u8>> { match self.1 {} } }
    impl<S: Unpin> AsyncRead for AppTls<S> {
        fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> { match self.1 {} }
    }
    impl<S: Unpin> AsyncWrite for AppTls<S> {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> { match self.1 {} }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> { match self.1 {} }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> { match self.1 {} }
    }
    pub(crate) async fn connect_like_curl<S: AsyncRead + AsyncWrite + Unpin>(_: S, _: &str) -> io::Result<AppTls<S>> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "Not available on Android."))
    }
}
#[path = "../../../core/src/service_api.rs"] mod service_api;
#[path = "../../../core/src/windscribe.rs"] mod windscribe;
#[path = "../../../core/src/proton/mod.rs"] mod proton;
#[path = "../../../core/src/vpngate.rs"] mod vpngate;
#[path = "../../../core/src/udp_probe.rs"] mod udp_probe;
/// Proton Stealth is desktop-only so far; the shared Proton code needs its default port.
mod stealth { pub(crate) const DEFAULT_PORT: u16 = 443; pub(crate) const AVAILABLE: bool = false; }
/// Android has no layered connections.
mod layer { pub(crate) fn layered() -> bool { false } }

/// What the app's Kotlin code can call, through the JNI functions in
/// bridge.rs. Every reply is a JSON object with "ok".
pub mod api {
    /// Sets the app's private files directory. Call once, first.
    pub fn init(files: &str) -> String {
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

pub(crate) fn quote(value: &str) -> String {
    let mut result = String::with_capacity(value.len() + 2);
    result.push('"');
    for c in value.chars() {
        match c {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            c if c < ' ' => result.push_str(&format!("\\u{:04x}", c as u32)),
            c => result.push(c),
        }
    }
    result.push('"');
    result
}
pub(crate) fn object(fields: &[(&str, String)]) -> String {
    format!("{{{}}}", fields.iter().map(|(k, v)| format!("{}:{v}", quote(k)))
        .collect::<Vec<_>>().join(","))
}
pub(crate) fn failure(message: &str) -> String {
    object(&[("ok", "false".into()), ("message", quote(message))])
}
pub(crate) fn success(message: &str) -> String {
    object(&[("ok", "true".into()), ("message", quote(message))])
}
pub(crate) fn is_timeout(error: &str) -> bool {
    let message = error.to_ascii_lowercase();
    message.contains("timed out") || message.contains("timeout")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn json_helpers_escape_like_the_desktop() {
        assert_eq!(quote("a\"\\\n\u{0}é"), "\"a\\\"\\\\\\n\\u0000é\"");
        assert_eq!(success("x"), r#"{"ok":true,"message":"x"}"#);
    }
}
