//! The system layer the shared modules expect, for an Android app.
//!
//! Desktop paths name the root-only service state. Android keeps the same
//! files in the app's private storage, which only this app's user can read.
#[allow(dead_code)]
#[path = "../../../core/src/sys/posix.rs"] mod posix;
pub(crate) use posix::*;
#[path = "../../../core/src/sys/limits.rs"] mod limits;
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static ROOT: OnceLock<PathBuf> = OnceLock::new();

/// Sets the app's private files directory. Called once, before any request.
pub(crate) fn set_root(path: &Path) -> Result<(), String> {
    if !path.is_absolute() { return Err("The app storage path must be absolute.".into()); }
    let _ = ROOT.set(path.to_path_buf());
    for directory in [root().join("state"), root().join("run")] {
        create_dir_private(&directory)?;
    }
    Ok(())
}

fn root() -> PathBuf {
    ROOT.get().cloned().unwrap_or_else(|| std::env::temp_dir().join(format!("mustela-android-{}", std::process::id())))
}

fn create_dir_private(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|error| error.to_string())?;
    restrict_dir(path)
}

/// Desktop state lives in /usr/local/mustela/state and runtime files in /run.
pub(crate) fn path(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("/usr/local/mustela/state/") { return root().join("state").join(rest); }
    if let Some(rest) = path.strip_prefix("/run/") { return root().join("run").join(rest); }
    root().join(path.trim_start_matches('/'))
}

/// `user::data_dir()` appends "mustela" to this, as on Linux.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn data_root() -> Result<PathBuf, String> { Ok(root().join("data")) }

/// A random name for a temporary file, as Android may not let apps read the kernel's UUIDs.
pub(crate) fn random_uuid() -> Result<String, String> {
    let mut bytes = [0; 16];
    random(&mut bytes).map_err(|error| error.to_string())?;
    Ok(format!("{:032x}", u128::from_ne_bytes(bytes)))
}

/// Bionic's allocator returns freed memory itself.
pub(crate) fn release_memory() {}

/// The desktop marks setup and Tor sockets so its firewall lets them past the
/// kill switch. On Android the same sockets are excluded from the tunnel.
pub(crate) fn mark_socket(socket: socket2::SockRef<'_>, _mark: u32) -> io::Result<()> {
    protect(socket.as_raw_fd())
}

/// Excludes a socket from the VPN so it reaches the network directly.
pub(crate) fn protect(fd: std::os::fd::RawFd) -> io::Result<()> {
    if crate::bridge::protect(fd) { Ok(()) }
    else { Err(io::Error::other("Android refused to exclude the socket from the VPN")) }
}

/// The tunnel's encrypted DNS (device "tun", tunnel_dns.rs) is bound to the
/// tunnel's own network. Left to Android's routing, a socket opened just
/// after the interface came up, or between two tunnels without the kill
/// switch, could go out over the phone's connection. Bound, it fails instead.
/// Other devices are uplinks, used by sockets already protect()ed.
pub(crate) fn bind_device(socket: socket2::SockRef<'_>, device: &str, _: bool) -> io::Result<()> {
    if device != TUNNEL_DEVICE { return Ok(()); }
    if !crate::bridge::bind_to_tunnel(socket.as_raw_fd()) { return Err(io::Error::other("The tunnel's network is not ready")); }
    // While Android removes the tunnel's network, its sockets fall through to the phone's own for
    // some ms. Bound to the interface too, they fail. Kernels before 5.7 refuse that to an app.
    match socket.bind_device(Some(crate::tun::current_name()?.as_bytes())) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        result => result,
    }
}

/// Stealth's watch for a changed network (core/src/proton/stealth.rs) has no path to read here; Android
/// tells the library itself (`network_changed`).
#[cfg(target_os = "linux")]
pub(crate) mod transport {
    pub(crate) fn path(_: std::net::Ipv4Addr) -> Option<(String, String)> { None }

    pub(crate) struct Changes;
    impl Changes {
        pub(crate) fn watch() -> Self { Self }
        pub(crate) async fn next(&self) { std::future::pending().await }
    }
}

/// The plain UDP transport the shared Stealth factory falls back to.
pub(crate) mod udp {
    pub(crate) use crate::wireguard::ProtectedUdp as Factory;
}

/// The device name tunnel_dns.rs gives the DNS forwarder.
pub(crate) const TUNNEL_DEVICE: &str = "tun";

/// BBR suits TCP over long, lossy paths; Android's kernel may not offer
/// it, and then the default stays.
pub(crate) fn use_bbr(socket: socket2::SockRef<'_>) {
    // socket2 offers set_tcp_congestion only on desktop Linux, so set it directly.
    const NAME: &[u8] = b"bbr";
    // SAFETY: the descriptor is the borrowed socket's, and the option value
    // is a valid buffer of the length passed.
    let _ = unsafe { libc::setsockopt(socket.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_CONGESTION,
        NAME.as_ptr().cast(), NAME.len() as libc::socklen_t) };
}

/// Server timing (auto/fastest.rs) reaches servers directly, outside the VPN.
pub(crate) fn probe_socket(socket: socket2::SockRef<'_>) -> io::Result<()> { protect(socket.as_raw_fd()) }

/// Server timing asks whether a tunnel is up, as its probes would otherwise
/// time the tunnel's path; here they are protected, so never.
pub(crate) fn interface_exists(_: &str) -> bool { false }

/// Android has no tz database zone table (zone.tab) to place the phone
/// with, so server timing goes without distance estimates.
pub(crate) fn time_zone() -> Option<String> { None }

/// Larger buffers for the tunnel's UDP socket, where Android allows them.
pub(crate) fn grow_udp_buffers(socket: socket2::SockRef<'_>) {
    let _ = socket.set_recv_buffer_size(limits::UDP_BUFFER);
    let _ = socket.set_send_buffer_size(limits::UDP_BUFFER);
}

/// Cancellation comes from the app through attempt::cancel. A request on a
/// socket counts as abandoned once its peer hung up, as on Linux.
pub(crate) mod ipc {
    pub(crate) use super::hung_up as abandoned;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maps_service_paths_into_private_storage() {
        let state = path("/usr/local/mustela/state/masque.json");
        assert!(state.ends_with("state/masque.json"));
        assert!(path("/run/mustela-exit").ends_with("run/mustela-exit"));
    }
}
