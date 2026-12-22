//! Speed-tests Riseup the one way OpenVPN allows: a real system tunnel. It
//! connects like any Riseup connect, downloads for a moment through the
//! tunnel and disconnects, so Automatic can weigh Riseup beside the tunnels
//! it runs in process (`crate::auto::tunnel_speed`). When Riseup wins, the desktop
//! connects it again. Desktop only.
use crate::{change, json::Json, System};

/// Mbit/s through a Riseup tunnel to `region` over `protocol`, or None when it
/// cannot connect or nothing came through. Never with a VPN up or a kill switch on.
pub(crate) fn download(region: &str, protocol: &str) -> Option<f64> {
    if crate::sys::interface_exists(crate::TUNNEL) || crate::kill_switch::armed() { return None; }
    let mbps = change(&System, true, "riseup", &format!("{region}/{protocol}")).ok().and_then(|_| speed());
    // A connect cancelled halfway can leave its tunnel up too.
    if crate::openvpn::active().is_some() || crate::openvpn::provider().is_some() {
        if let Err(error) = change(&System, false, "riseup", "") {
            crate::diagnostic("WARN", &format!("Riseup speed test could not disconnect: {error}"));
        }
    }
    mbps
}

/// The service measures it, so the desktop needs no TLS of its own.
fn speed() -> Option<f64> {
    let reply = crate::control::read_service_data(crate::auto::tunnel_speed::SYSTEM_REQUEST).ok()?;
    match crate::json::parse(&reply).ok()?.get("mbps") { Some(Json::Number(mbps)) => Some(*mbps), _ => None }
}
