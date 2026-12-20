//! The system layer the shared modules expect, for an Android app.
//!
//! Desktop paths name the root-only service state. Android keeps the same
//! files in the app's private storage, which only this app's user can read.
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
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

pub(crate) fn random(buffer: &mut [u8]) -> io::Result<()> {
    File::open("/dev/urandom").and_then(|mut rng| rng.read_exact(buffer))
}


fn uid() -> u32 { unsafe { libc::geteuid() } }
pub(crate) fn owned_by_user(metadata: &Metadata) -> bool { metadata.uid() == uid() }
pub(crate) fn shared_writable(metadata: &Metadata) -> bool { metadata.mode() & 0o022 != 0 }
pub(crate) fn restrict_dir(path: &Path) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())
}
pub(crate) fn restrict_file(path: &Path) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())
}
pub(crate) fn create_private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().create_new(true).write(true).mode(0o600).open(path)
}
#[allow(dead_code)]
pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> { fs::DirBuilder::new().mode(0o700).create(path) }

/// The desktop marks setup and Tor sockets so its firewall lets them past the
/// kill switch. On Android the same sockets are excluded from the tunnel.
/// Serializes the shared code's user::lock, which Android does not call.
#[allow(dead_code)]
pub(crate) fn lock_file(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(path).map_err(|e| e.to_string())?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 { return Err(io::Error::last_os_error().to_string()); }
    Ok(file)
}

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
    if crate::bridge::bind_to_tunnel(socket.as_raw_fd()) { Ok(()) }
    else { Err(io::Error::other("The tunnel's network is not ready")) }
}

/// Stealth's watch for a changed network (core/src/stealth.rs) has no path to read here; Android
/// tells the library itself (`network_changed`).
pub(crate) mod transport {
    pub(crate) fn path(_: std::net::Ipv4Addr) -> Option<(String, String)> { None }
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
    use std::os::fd::AsRawFd;
    // socket2 offers set_tcp_congestion only on desktop Linux, so set it directly.
    const NAME: &[u8] = b"bbr";
    // SAFETY: the descriptor is the borrowed socket's, and the option value
    // is a valid buffer of the length passed.
    let _ = unsafe { libc::setsockopt(socket.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_CONGESTION,
        NAME.as_ptr().cast(), NAME.len() as libc::socklen_t) };
}

/// Server timing (fastest.rs) reaches servers directly, outside the VPN.
pub(crate) fn probe_socket(socket: socket2::SockRef<'_>) -> io::Result<()> { protect(socket.as_raw_fd()) }

/// Server timing asks whether a tunnel is up, as its probes would otherwise
/// time the tunnel's path; here they are protected, so never.
pub(crate) fn interface_exists(_: &str) -> bool { false }

/// The network the app is on, as the app reports it (a gateway and an
/// interface name), so Automatic keeps what it learned per network.
static NETWORK: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
pub(crate) fn set_network_id(id: &str) {
    *NETWORK.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(id.to_owned()).filter(|id| !id.is_empty());
}
pub(crate) fn network_id() -> Option<String> { NETWORK.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone() }

/// Android has no tz database zone table (zone.tab) to place the phone
/// with, so server timing goes without distance estimates.
pub(crate) fn time_zone() -> Option<String> { None }

/// Larger buffers for the tunnel's UDP socket, where Android allows them.
pub(crate) fn grow_udp_buffers(socket: socket2::SockRef<'_>) {
    const SIZE: usize = 4 * 1024 * 1024;
    let _ = socket.set_recv_buffer_size(SIZE);
    let _ = socket.set_send_buffer_size(SIZE);
}

/// Cancellation comes from the app through attempt::cancel. A request on a
/// socket counts as abandoned once its peer hung up, as on Linux.
pub(crate) mod ipc {
    pub(crate) fn abandoned(fd: std::ffi::c_int) -> bool {
        let mut poll = libc::pollfd { fd, events: 0, revents: 0 };
        (unsafe { libc::poll(&mut poll, 1, 0) }) > 0 && poll.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
    }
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
