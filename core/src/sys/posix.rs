//! What Linux and Android do alike. The Android app includes this file by
//! path in its own `sys.rs`.
use std::ffi::c_int;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

extern "C" { fn geteuid() -> u32; fn flock(fd: c_int, operation: c_int) -> c_int; }

pub(crate) const O_NOFOLLOW: c_int = if cfg!(any(target_arch = "aarch64", target_arch = "arm")) { 0o100000 } else { 0o400000 };

pub(crate) fn uid() -> u32 { unsafe { geteuid() } }

pub(crate) fn random(buffer: &mut [u8]) -> io::Result<()> {
    File::open("/dev/urandom").and_then(|mut rng| rng.read_exact(buffer))
}

/// Limits what a TCP socket holds beyond what is already on its way, so the
/// rest can wait where small packets pass large ones. Failure leaves the default.
pub(crate) fn limit_unsent(socket: socket2::SockRef<'_>, bytes: u32) { let _ = socket.set_tcp_notsent_lowat(bytes); }

pub(crate) fn owned_by_user(metadata: &Metadata) -> bool { metadata.uid() == uid() }
pub(crate) fn shared_writable(metadata: &Metadata) -> bool { metadata.mode() & 0o022 != 0 }
pub(crate) fn set_mode(path: &Path, mode: u32) -> io::Result<()> { fs::set_permissions(path, fs::Permissions::from_mode(mode)) }
pub(crate) fn restrict_dir(path: &Path) -> Result<(), String> { set_mode(path, 0o700).map_err(|e| e.to_string()) }
pub(crate) fn restrict_file(path: &Path) -> Result<(), String> { set_mode(path, 0o600).map_err(|e| e.to_string()) }
pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> { DirBuilder::new().mode(0o700).create(path) }
pub(crate) fn create_private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().create_new(true).write(true).mode(0o600).open(path)
}
/// Opens a private file to append to, refusing a link or a file someone else owns.
pub(crate) fn append_private_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new().append(true).create(true).mode(0o600).custom_flags(O_NOFOLLOW).open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || !owned_by_user(&metadata) || metadata.nlink() != 1 {
        return Err(io::Error::other("The file does not belong to this user alone."));
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}
pub(crate) fn lock_file(path: &Path) -> Result<File, String> {
    const LOCK_EX: c_int = 2;
    const LOCK_NB: c_int = 4;
    let file = OpenOptions::new().create(true).truncate(false).read(true).write(true).mode(0o600).custom_flags(O_NOFOLLOW)
        .open(path).map_err(|e| e.to_string())?;
    if unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) } != 0 { return Err("Another app operation is in progress.".into()); }
    Ok(file)
}

/// True when the peer closed both sides of a socket and so abandoned its request.
/// A request normally half-closes only its write side.
pub(crate) fn hung_up(fd: c_int) -> bool {
    #[repr(C)]
    struct PollFd { fd: c_int, events: i16, revents: i16 }
    extern "C" { fn poll(fds: *mut PollFd, count: usize, timeout: c_int) -> c_int; }
    const POLLERR: i16 = 8;
    const POLLHUP: i16 = 16;
    const POLLNVAL: i16 = 32;
    let mut poll_fd = PollFd { fd, events: 0, revents: 0 };
    (unsafe { poll(&mut poll_fd, 1, 0) }) > 0 && poll_fd.revents & (POLLERR | POLLHUP | POLLNVAL) != 0
}
