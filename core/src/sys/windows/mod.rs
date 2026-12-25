//! Windows implementation.
//!
//! Service state that Linux keeps in /run and /usr/local/mustela lives in
//! %ProgramData%\MustelaVPN, which the service restricts to SYSTEM and
//! administrators for writing. Desktop state lives in %LOCALAPPDATA%\MustelaVPN.
pub(crate) mod adapter;
pub(crate) mod dns;
pub(crate) mod ipc;
pub(crate) mod net;
pub(crate) mod service;
#[cfg_attr(test, allow(dead_code))]
pub(crate) mod transport;
pub(crate) mod udp;
pub(crate) mod update;
pub(crate) mod wfp;

use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::os::windows::io::{AsRawHandle, AsRawSocket};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, SetNamedSecurityInfoW, SE_FILE_OBJECT,
    ConvertStringSecurityDescriptorToSecurityDescriptorW};
use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation,
    TokenElevation, TokenUser, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, ACL, PSID};
use windows_sys::Win32::Storage::FileSystem::{LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// An owned Win32 handle.
pub(crate) struct Handle(pub(crate) HANDLE);
unsafe impl Send for Handle {}
impl Drop for Handle {
    fn drop(&mut self) { if !self.0.is_null() { unsafe { CloseHandle(self.0) }; } }
}

pub(crate) fn from_wide(text: *const u16) -> String {
    let length = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) })
}

/// The string SID of the user in an access token.
pub(crate) fn token_sid(token: HANDLE) -> Option<String> {
    let mut size = 0;
    unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut size) };
    if size == 0 { return None; }
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    if unsafe { GetTokenInformation(token, TokenUser, buffer.as_mut_ptr().cast(), size, &mut size) } == 0 { return None; }
    let user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
    let mut text = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) } == 0 { return None; }
    let sid = from_wide(text);
    unsafe { LocalFree(text.cast()) };
    Some(sid)
}

fn process_token() -> Option<Handle> {
    let mut token = std::ptr::null_mut();
    (unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } != 0).then(|| Handle(token))
}

/// Windows' heap returns freed memory by itself.
pub(crate) fn release_memory() {}

/// The identity the service compares with the authorized desktop user.
pub(crate) fn user_id() -> String { process_token().and_then(|token| token_sid(token.0)).unwrap_or_default() }

pub(crate) fn is_admin() -> bool {
    let Some(token) = process_token() else { return false; };
    let mut elevation = TOKEN_ELEVATION::default();
    let mut size = 0;
    (unsafe { GetTokenInformation(token.0, TokenElevation, (&mut elevation as *mut TOKEN_ELEVATION).cast(),
        std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut size) } != 0) && elevation.TokenIsElevated != 0
}

pub(crate) fn is_local_system() -> bool { user_id() == "S-1-5-18" }

/// %ProgramData%\MustelaVPN: service state and markers.
pub(crate) fn state_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData").map(PathBuf::from).filter(|path| path.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("MustelaVPN")
}

/// Maps the Linux service paths used by the core to their Windows location.
pub(crate) fn path(linux: &str) -> PathBuf {
    let state = state_dir();
    if linux == "/usr/local/mustela/owner" { return state.join("mustela-firewall-owner"); }
    if let Some(rest) = linux.strip_prefix("/usr/local/mustela/state/") { return state.join(rest.replace('/', "\\")); }
    if let Some(rest) = linux.strip_prefix("/run/") { return state.join("run").join(rest.replace('/', "\\")); }
    if let Some(rest) = linux.strip_prefix("/etc/") { return state.join(rest.replace('/', "\\")); }
    PathBuf::from(linux)
}

// Administrators own the service state (an elevated administrator may not
// assign SYSTEM as owner: error 1307), and the owner is reset so a folder
// created earlier by a standard user cannot keep control of it. SYSTEM and
// administrators have full access; users may only read the status markers.
// Directories holding credentials are SYSTEM and administrators only.
const STATE_SDDL: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";
const PRIVATE_SDDL: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const PRIVATE_FILE_SDDL: &str = "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)";

/// Creates the service directories and replaces any inherited permissions.
pub(crate) fn secure_state_dirs() -> Result<(), String> {
    let state = state_dir();
    fs::create_dir_all(state.join("run")).map_err(|e| e.to_string())?;
    apply_sddl(&state, STATE_SDDL)
}

fn apply_sddl(state: &Path, sddl: &str) -> Result<(), String> {
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(net::wide(sddl).as_ptr(), 1,
        &mut descriptor, std::ptr::null_mut()) } == 0 {
        return Err("Could not build the service directory permissions.".into());
    }
    let result = (|| {
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut owner: PSID = std::ptr::null_mut();
        if unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) } == 0
            || unsafe { GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted) } == 0 {
            return Err("Could not read the service directory permissions.".to_string());
        }
        let code = unsafe { SetNamedSecurityInfoW(net::wide(&state.to_string_lossy()).as_ptr(), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            owner, std::ptr::null_mut(), dacl, std::ptr::null()) };
        if code != 0 { return Err(format!("Could not secure {} (Windows error {code}).", state.display())); }
        Ok(())
    })();
    unsafe { LocalFree(descriptor.cast()) };
    result
}

pub(crate) fn random(buffer: &mut [u8]) -> io::Result<()> {
    use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), buffer.as_mut_ptr(), buffer.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status == 0 { Ok(()) } else { Err(io::Error::other("The system random number generator failed.")) }
}

pub(crate) fn random_uuid() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    random(&mut bytes).map_err(|_| "Could not generate a session identifier.".to_string())?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]))
}

pub(crate) fn interface_exists(name: &str) -> bool { net::interface_exists(name) }
/// Removes a tunnel adapter that no running tunnel owns. True when one was removed.
pub(crate) fn remove_stale_tunnel(name: &str) -> Result<bool, String> { adapter::remove_wintun(name) }

// %LOCALAPPDATA% is private to the signed-in user, so files need no extra mode.
pub(crate) fn owned_by_user(_: &Metadata) -> bool { true }
pub(crate) fn shared_writable(_: &Metadata) -> bool { false }
/// Service credential directories are closed to users; desktop directories
/// in %LOCALAPPDATA% are already private.
pub(crate) fn restrict_dir(path: &Path) -> Result<(), String> {
    if path.starts_with(state_dir()) && is_local_system() { apply_sddl(path, PRIVATE_SDDL) } else { Ok(()) }
}
/// Closes a service credential file to users. The state folder lets users
/// read its status markers, so a key saved there needs its own permissions.
pub(crate) fn restrict_file(path: &Path) -> Result<(), String> { apply_sddl(path, PRIVATE_FILE_SDDL) }
pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> { fs::create_dir(path) }
pub(crate) fn create_private_file(path: &Path) -> io::Result<File> { OpenOptions::new().create_new(true).write(true).open(path) }
pub(crate) fn append_private_file(path: &Path) -> io::Result<File> { OpenOptions::new().append(true).create(true).open(path) }
/// Windows files have no mode; their folder's permissions apply.
pub(crate) fn set_mode(_: &Path, _: u32) -> io::Result<()> { Ok(()) }
pub(crate) fn lock_file(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new().create(true).read(true).write(true).open(path).map_err(|e| e.to_string())?;
    let mut overlapped = unsafe { std::mem::zeroed() };
    if unsafe { LockFileEx(file.as_raw_handle(), LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &mut overlapped) } == 0 {
        return Err("Another app operation is in progress.".into());
    }
    Ok(file)
}

/// Windows names its time zones differently and ships no zone table, so
/// Automatic server choice falls back to timing and provider hints there.
pub(crate) fn time_zone() -> Option<String> { None }
/// Windows keeps one set of learned protocol results for every network.
pub(crate) fn network_id() -> Option<String> { None }
/// Windows has no socket marks. The kill switch identifies service sockets
/// by the service executable instead, so marking is not needed.
pub(crate) fn mark_socket(_: socket2::SockRef<'_>, _: u32) -> io::Result<()> { Ok(()) }

/// Windows chooses congestion control per TCP template for the whole system
/// (`netsh int tcp set supplemental`), not per socket, so sockets keep it.
pub(crate) fn use_bbr(_: socket2::SockRef<'_>) {}

/// Server timing (auto/fastest.rs) runs only while no tunnel is up, so its
/// sockets need nothing to reach the server directly.
pub(crate) fn probe_socket(_: socket2::SockRef<'_>) -> io::Result<()> { Ok(()) }

/// Gives a tunnel's UDP socket room for bursts. Windows starts UDP sockets
/// with 64 KiB, which overflows at a few dozen Mbit/s of tunnel traffic.
/// Failure leaves the default.
pub(crate) fn grow_udp_buffers(socket: socket2::SockRef<'_>) {
    let _ = socket.set_recv_buffer_size(super::UDP_BUFFER);
    let _ = socket.set_send_buffer_size(super::UDP_BUFFER);
}

/// Sends a socket's traffic out of the named adapter.
pub(crate) fn bind_device(socket: socket2::SockRef<'_>, device: &str, ipv6: bool) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET};
    let index = net::interface_index(device).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Tunnel adapter is missing"))?;
    // IPv4 expects the index in network byte order; IPv6 in host order.
    let (level, option, value) = if ipv6 { (IPPROTO_IPV6, IPV6_UNICAST_IF, index) } else { (IPPROTO_IP, IP_UNICAST_IF, index.to_be()) };
    let rc = unsafe { setsockopt(socket.as_raw_socket() as SOCKET, level, option, (&value as *const u32).cast(), 4) };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// The Windows service control handler ends the loop instead of a signal.
pub(crate) fn install_stop_handler(_: fn()) -> Result<(), String> { Ok(()) }

/// Starts the verified installer as this service, so Windows asks nothing. It stops the service,
/// replaces it and the desktop, and keeps `owner` as the authorized user.
pub(crate) fn start_service_update(package: &Path, owner: &str) -> Result<(), String> {
    std::process::Command::new(package).args(["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]).arg(format!("/OWNER={owner}"))
        .spawn().map(drop).map_err(|error| format!("The installer did not start: {error}"))
}
