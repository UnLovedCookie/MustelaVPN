//! Who may use the Linux service: only the installed app, `/usr/local/mustela/mustela`.
//!
//! The installer makes that file set-group-ID to the system group `mustela-vpn`, which has no
//! members, so the kernel gives the group to whoever runs that file and to nothing else. The
//! service reads the group of each caller from its socket. For a set-group-ID program the kernel
//! and the loader also refuse a debugger and `LD_PRELOAD`, so another program of the same user
//! cannot run its code inside the app.
use rustix::process::{getegid, getgid, Gid};
use rustix::thread::set_thread_res_gid;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::sync::OnceLock;

pub const APP: &str = "/usr/local/mustela/mustela";
pub(crate) const NAME: &str = "mustela-vpn";
/// Read, write and execute for root, read and execute for others, and the set-group-ID bit.
pub(crate) const MODE: u32 = 0o2755;

/// The group this process was given, if it is the installed app.
static GROUP: OnceLock<Gid> = OnceLock::new();

/// What the app keeps of its environment. The rest could make libraries load another program's code:
/// they ignore such variables only while the group is in effect, which `drop_rights` ends.
const KEPT: [&str; 19] = ["HOME", "USER", "LOGNAME", "SHELL", "PATH", "LANG", "LANGUAGE", "TZ", "DISPLAY", "XAUTHORITY",
    "WAYLAND_DISPLAY", "WAYLAND_SOCKET", "DBUS_SESSION_BUS_ADDRESS", "DESKTOP_SESSION", "DESKTOP_STARTUP_ID", "XCURSOR_THEME",
    "XCURSOR_SIZE", "BROWSER", "MUSTELA_THEME"];
const KEPT_PREFIXES: [&str; 3] = ["LC_", "XDG_", "KDE_"];

/// Sets the group aside, so that nothing the app starts gets it. Call it first, while the process has one thread.
pub(crate) fn drop_rights() {
    let (user, group) = (getgid(), getegid());
    if user == group { return; }
    for (name, _) in std::env::vars_os() {
        let kept = name.to_str().is_some_and(|name| KEPT.contains(&name) || KEPT_PREFIXES.iter().any(|prefix| name.starts_with(prefix)));
        if !kept { std::env::remove_var(name); }
    }
    // The saved ID keeps the group for `with_group`. The kernel replaces it when another program is run.
    set_thread_res_gid(user, user, group).expect("could not set the app's group aside");
    let _ = GROUP.set(group);
}

pub(crate) fn is_installed_app() -> bool { GROUP.get().is_some() }

/// Runs `connect` with the group in effect, on this thread only.
pub(super) fn with_group<T>(connect: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let group = *GROUP.get().ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied,
        format!("only the installed app may use it. Open Mustela VPN from the application menu, or run {APP}")))?;
    set_thread_res_gid(None, group, None)?;
    let result = connect();
    // Going on with the group in effect would pass it to programs that this thread starts.
    if set_thread_res_gid(None, getgid(), None).is_err() { std::process::abort(); }
    result
}

/// The group that callers of the service must have, from the installed app's file.
pub(super) fn required() -> io::Result<u32> {
    let file = std::fs::symlink_metadata(APP)?;
    if file.is_file() && file.uid() == 0 && file.gid() != 0 && file.mode() & 0o7777 == MODE { return Ok(file.gid()); }
    Err(io::Error::other(format!("{APP} does not have the owner, group and mode that the installer gives it")))
}
