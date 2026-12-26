//! Operating-system services used by the controller.
//!
//! Each platform module exposes the same functions so the rest of the core
//! stays shared. Linux keeps its original behavior; Windows maps the same
//! paths, identities, sockets and service IPC onto Win32 equivalents.
mod limits;
pub(crate) use limits::*;
#[cfg(unix)] pub(crate) mod app_group;
#[cfg(unix)] pub(crate) mod netlink;
#[cfg(unix)] pub(crate) mod service;
#[cfg(unix)] mod unix;
#[cfg(unix)] pub(crate) use unix::*;
#[cfg(windows)] mod windows;
#[cfg(windows)] pub(crate) use windows::*;
