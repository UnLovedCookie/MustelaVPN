//! Operating-system services used by the controller.
//!
//! Each platform module exposes the same functions so the rest of the core
//! stays shared. Linux keeps its original behavior; Windows maps the same
//! paths, identities, sockets and service IPC onto Win32 equivalents.
/// Receive and send buffer for each tunnel UDP socket (MASQUE and
/// WireGuard): about 30 ms of traffic at 1 Gbit/s. usque measured a speed
/// ceiling with the defaults and settled on 2 MiB.
pub(crate) const UDP_BUFFER: usize = 4 * 1024 * 1024;
#[cfg(unix)] pub(crate) mod netlink;
#[cfg(unix)] mod unix;
#[cfg(unix)] pub(crate) use unix::*;
#[cfg(windows)] mod windows;
#[cfg(windows)] pub(crate) use windows::*;
