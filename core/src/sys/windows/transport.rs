//! The WARP MASQUE transport's tunnel adapter and outer socket on Windows.
//!
//! The transport creates a Wintun adapter with the signed wintun.dll
//! installed next to the service, as GotaTun's tunnels do. The service sets
//! its addresses, routes and resolvers through the IP Helper API.
use std::{io, net::Ipv4Addr, sync::Arc};

pub(crate) struct Tun {
    pub(crate) device: tun::AsyncDevice,
    /// Dropping the last reference removes the adapter.
    _adapter: Arc<wintun_bindings::Adapter>,
}

/// Creates the adapter and opens a session on it. Call inside a Tokio runtime.
pub(crate) fn open_tun(name: &str) -> Result<Tun, String> {
    // The tun crate opens an adapter that already has the name, so create it
    // here first, which also clears an adapter a stopped service left behind.
    let adapter = super::adapter::create_wintun(name)?;
    let wintun = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name("wintun.dll");
    let mut config = tun::Configuration::default();
    config.tun_name(name);
    config.platform_config(|p| { p.wintun_file(wintun.as_os_str()); });
    let device = tun::create_as_async(&config).map_err(|error| format!("Could not open {name}: {error}"))?;
    Ok(Tun { device, _adapter: adapter })
}

/// The physical interface that reaches the WARP server before the tunnel routes exist.
pub(crate) fn uplink(peer: Ipv4Addr) -> Result<String, String> {
    super::net::route_alias(peer.into()).ok_or_else(|| "no route to WARP".into())
}

/// Network changes are not followed on Windows: the tunnel's host route to
/// the server keeps the old gateway, so a QUIC tunnel cannot just move. A
/// dead connection is noticed by its idle timeout and opened again.
pub(crate) fn path(_peer: Ipv4Addr) -> Option<(String, std::net::IpAddr)> { None }

/// Never wakes, because `path` reports nothing to compare.
pub(crate) struct Changes;
impl Changes {
    pub(crate) fn watch() -> Self { Self }
    pub(crate) async fn next(&self) { std::future::pending().await }
}

/// IP_UNICAST_IF keeps the socket on the physical interface. Windows would
/// also report an ICMP unreachable for an earlier datagram as a reset on the
/// next receive, which would end the QUIC connection, so that is turned off.
pub(crate) fn bind_uplink(socket: socket2::SockRef<'_>, uplink: &str) -> io::Result<()> {
    super::bind_device(socket2::SockRef::from(&*socket), uplink, false)?;
    super::udp::ignore_icmp_errors(&*socket)
}
