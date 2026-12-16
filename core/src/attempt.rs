//! Cancellation is scoped to a desktop operation or its service request.
use std::{cell::Cell, ffi::c_int, sync::atomic::{AtomicBool, Ordering}};

pub const CANCELLED: &str = "Connection cancelled.";
pub const DESKTOP: c_int = -2;
const NONE: c_int = -1;
static DESKTOP_CANCELLED: AtomicBool = AtomicBool::new(false);
thread_local! { static SOURCE: Cell<c_int> = const { Cell::new(NONE) }; }

pub fn reset() { DESKTOP_CANCELLED.store(false, Ordering::Release); }
pub fn cancel() { DESKTOP_CANCELLED.store(true, Ordering::Release); }
pub fn source() -> c_int { SOURCE.get() }

pub fn scoped<T>(source: c_int, f: impl FnOnce() -> T) -> T {
    struct Restore(c_int);
    impl Drop for Restore { fn drop(&mut self) { SOURCE.set(self.0); } }
    let _restore = Restore(SOURCE.replace(source));
    f()
}

/// Whether the desktop closed the service request stream `fd`.
fn stream_cancelled(fd: c_int) -> bool { fd >= 0 && crate::sys::ipc::abandoned(fd) }

pub fn cancelled() -> bool {
    if source() == DESKTOP { DESKTOP_CANCELLED.load(Ordering::Acquire) }
    else { stream_cancelled(source()) }
}

pub fn check() -> Result<(), String> {
    if cancelled() { Err(CANCELLED.into()) } else { Ok(()) }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{net::Shutdown, os::{fd::AsRawFd, unix::net::UnixStream}};

    #[test]
    fn a_completed_request_frame_is_distinct_from_cancellation() {
        let (desktop, service) = UnixStream::pair().unwrap();
        desktop.shutdown(Shutdown::Write).unwrap();
        assert!(!stream_cancelled(service.as_raw_fd()));
        drop(desktop);
        assert!(stream_cancelled(service.as_raw_fd()));
    }
}
