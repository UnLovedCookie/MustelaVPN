//! How setup requests leave the device, the Android form of the desktop
//! kill switch's scoped HTTPS exception.
//!
//! Android has no firewall for apps to program. The kill switch is the
//! tunnel itself: while it is on, the app keeps a VPN interface that takes
//! every route even when no provider is connected, and Android's
//! "Block connections without VPN" setting does the same at system level.
//! Setup requests therefore always use protected sockets and resolve their
//! hosts over HTTPS, never through the system resolver. With the kill
//! switch and "Use Tor for setup" on, they go through Tor, as on the desktop.
use std::sync::atomic::{AtomicBool, Ordering};

static GUARD: AtomicBool = AtomicBool::new(false);
static TOR: AtomicBool = AtomicBool::new(true);

#[allow(dead_code)]
pub(crate) enum SetupRoute { Normal, Tor, Direct }

pub(crate) fn set(guard: bool, tor: bool) {
    GUARD.store(guard, Ordering::Release);
    TOR.store(tor, Ordering::Release);
}
pub(crate) fn armed() -> bool { GUARD.load(Ordering::Acquire) }
pub(crate) fn tor_setup_enabled() -> bool { TOR.load(Ordering::Acquire) }

pub(crate) fn with_control_https<T>(update: bool, request: impl FnOnce(SetupRoute) -> Result<T, String>) -> Result<T, String> {
    crate::attempt::check()?;
    request(if !update && armed() && tor_setup_enabled() { SetupRoute::Tor } else { SetupRoute::Direct })
}

pub(crate) fn control_url(resource: &str) -> Option<&'static str> {
    Some(match resource {
        "riseup-gateways" => "https://api.black.riseup.net/3/config/eip-service.json",
        "riseup-cert" => "https://api.black.riseup.net/3/cert",
        "riseup-ca" => "https://black.riseup.net/ca.crt",
        _ => return None,
    })
}

pub(crate) fn control_get(resource: &str) -> Result<String, String> {
    let (host, path) = control_url(resource).and_then(|url| url.strip_prefix("https://"))
        .and_then(|url| url.split_once('/')).ok_or("Unknown VPN control request.")?;
    let reply = crate::control_http::request(host, &format!("/{path}"), http::Method::GET,
        &[("user-agent", "Mustela VPN")], "")?;
    if reply.status != 200 { return Err(format!("VPN control endpoint returned HTTP {}", reply.status)); }
    Ok(reply.body)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn setup_never_uses_the_unprotected_system_route() {
        set(false, true);
        assert!(matches!(with_control_https(false, Ok).unwrap(), SetupRoute::Direct));
        set(true, true);
        assert!(matches!(with_control_https(false, Ok).unwrap(), SetupRoute::Tor));
        assert!(matches!(with_control_https(true, Ok).unwrap(), SetupRoute::Direct));
        set(true, false);
        assert!(matches!(with_control_https(false, Ok).unwrap(), SetupRoute::Direct));
        assert!(control_url("riseup-cert/x").is_none());
    }
}
