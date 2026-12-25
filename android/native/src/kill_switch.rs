//! How setup requests leave the device, the Android form of the desktop
//! kill switch's scoped HTTPS exception.
//!
//! Android has no firewall for apps to program: its own "Block connections
//! without VPN" setting is the kill switch. Up to 1.18.1 the app had one of its
//! own, a VPN interface that takes every route while no provider is connected.
//! Whoever had it on keeps it (`arm`) until they have moved to Android's.
//! Setup requests therefore always use protected sockets and resolve their
//! hosts over HTTPS, never through the system resolver. With "Use Tor for
//! setup" on, they go through Tor, as on the desktop.
use std::sync::atomic::{AtomicBool, Ordering};

static GUARD: AtomicBool = AtomicBool::new(false);
static TOR: AtomicBool = AtomicBool::new(true);

#[derive(Clone, Copy)]
pub(crate) enum SetupRoute { Normal, Tor, Direct }

pub(crate) fn arm(guard: bool) { GUARD.store(guard, Ordering::Release); }
pub(crate) fn set_tor(tor: bool) { TOR.store(tor, Ordering::Release); }
/// Probe sockets are protected from the VPN, so the kill switch never stops them.
pub(crate) fn probes_blocked() -> bool { false }
pub(crate) fn with_probe_window<T>(work: impl FnOnce() -> T) -> Result<T, String> { Ok(work()) }
pub(crate) fn armed() -> bool { GUARD.load(Ordering::Acquire) }
/// The kill switch holds traffic and no tunnel is up.
pub(crate) fn offline_armed() -> bool { armed() && !crate::controller::tunnel_up() }
pub(crate) fn tor_setup_enabled() -> bool { TOR.load(Ordering::Acquire) }

/// How a setup request leaves: through Tor whenever the Tor setting is on,
/// as on the desktop; otherwise straight out over a protected socket, or
/// through the VPN for updates while it is connected.
pub(crate) fn with_control_https<T>(host: &str, request: impl FnOnce(SetupRoute) -> Result<T, String>) -> Result<T, String> {
    crate::attempt::check()?;
    request(if tor_setup_enabled() { SetupRoute::Tor }
        else if crate::control_http::github_host(host) && crate::controller::tunnel_up() { SetupRoute::Normal }
        else { SetupRoute::Direct })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn setup_never_uses_the_unprotected_system_route() {
        arm(false);
        set_tor(false);
        assert!(matches!(with_control_https("api.black.riseup.net", Ok).unwrap(), SetupRoute::Direct));
        set_tor(true);
        assert!(matches!(with_control_https("api.black.riseup.net", Ok).unwrap(), SetupRoute::Tor));
        assert!(matches!(with_control_https("github.com", Ok).unwrap(), SetupRoute::Tor));
        arm(true);
        assert!(matches!(with_control_https("api.cloudflareclient.com", Ok).unwrap(), SetupRoute::Tor));
    }
}
