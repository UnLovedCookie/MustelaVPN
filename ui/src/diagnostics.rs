//! The desktop's bounded, user-owned log: app.log rotates to app.log.1 at 1 MiB.
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const LIMIT: u64 = 1024 * 1024;

struct Logger {
    path: PathBuf,
    file: Option<File>,
}

static LOGGER: Mutex<Logger> = Mutex::new(Logger { path: PathBuf::new(), file: None });

/// Linux: $XDG_DATA_HOME/mustela or ~/.local/share/mustela. Windows: %LOCALAPPDATA%\MustelaVPN,
/// which only the signed-in user can open.
pub fn data_directory() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let local = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty())?;
        Some(PathBuf::from(local).join("MustelaVPN"))
    }
    #[cfg(not(windows))]
    {
        let absolute = |name: &str| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
        if let Some(data) = absolute("XDG_DATA_HOME") { return Some(data.join("mustela")); }
        absolute("HOME").map(|home| home.join(".local/share/mustela"))
    }
}

/// Creates the directory and checks that it is a private directory of this user.
pub fn prepare_data_directory(dir: &Path) -> bool {
    if fs::create_dir_all(dir).is_err() { return false; }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let Ok(meta) = fs::symlink_metadata(dir) else { return false };
        meta.is_dir() && meta.uid() == platform::euid() &&
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).is_ok()
    }
    #[cfg(not(unix))]
    { dir.is_dir() }
}

#[cfg(unix)]
mod platform {
    extern "C" { fn geteuid() -> u32; }
    pub fn euid() -> u32 { unsafe { geteuid() } }
}

fn open(path: &Path) -> Option<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        const O_NOFOLLOW: i32 = 0o400000;
        let file = OpenOptions::new().append(true).create(true).mode(0o600)
            .custom_flags(O_NOFOLLOW).open(path).ok()?;
        let meta = file.metadata().ok()?;
        (meta.is_file() && meta.uid() == platform::euid() && meta.nlink() == 1 &&
            file.set_permissions(fs::Permissions::from_mode(0o600)).is_ok()).then_some(file)
    }
    #[cfg(not(unix))]
    { OpenOptions::new().append(true).create(true).open(path).ok() }
}

/// Opens app.log in the data directory and returns its path, or None.
pub fn initialize() -> Option<PathBuf> {
    let mut log = LOGGER.lock().unwrap_or_else(|e| e.into_inner());
    if log.file.is_some() { return Some(log.path.clone()); }
    let dir = data_directory()?;
    if !prepare_data_directory(&dir) { return None; }
    log.path = dir.join("app.log");
    log.file = open(&log.path);
    log.file.is_some().then(|| log.path.clone())
}

/// Writes one line to standard error and, once initialized, to app.log.
pub fn append(level: &str, message: &str) {
    let mut log = LOGGER.lock().unwrap_or_else(|e| e.into_inner());
    // Never persist a credential PEM accidentally included in an error string.
    let safe = if message.contains("-----BEGIN ") { "[credential material omitted]" } else {
        let mut end = message.len().min(8192);
        while !message.is_char_boundary(end) { end -= 1; }
        &message[..end]
    };
    let line = format!("{} [{level}] {safe}\n", timestamp());
    let _ = std::io::stderr().write_all(line.as_bytes());
    let Some(file) = log.file.as_ref() else { return };
    if file.metadata().map(|m| m.len() + line.len() as u64 > LIMIT).unwrap_or(false) {
        log.file = None;
        let mut rotated = log.path.clone().into_os_string();
        rotated.push(".1");
        if fs::rename(&log.path, &rotated).is_err() { return; }
        log.file = open(&log.path);
    }
    if let Some(file) = log.file.as_mut() { let _ = file.write_all(line.as_bytes()); let _ = file.flush(); }
}

pub fn info(message: &str) { append("INFO", message); }
pub fn warn(message: &str) { append("WARN", message); }

/// Local time as 2026-01-31T12:00:00+0100, from the C runtime.
fn timestamp() -> String {
    use std::ffi::{c_char, c_int};
    #[cfg(unix)]
    use std::ffi::c_long;
    #[repr(C)]
    #[derive(Default)]
    struct Tm {
        sec: c_int, min: c_int, hour: c_int, mday: c_int, mon: c_int, year: c_int,
        wday: c_int, yday: c_int, isdst: c_int,
        #[cfg(unix)] gmtoff: c_long,
        #[cfg(unix)] zone: usize,
    }
    extern "C" {
        fn strftime(out: *mut c_char, max: usize, format: *const c_char, tm: *const Tm) -> usize;
        #[cfg(unix)] fn localtime_r(time: *const i64, tm: *mut Tm) -> *mut Tm;
        #[cfg(windows)] fn _localtime64_s(tm: *mut Tm, time: *const i64) -> c_int;
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let mut tm = Tm::default();
    let mut buffer = [0 as c_char; 48];
    let written = unsafe {
        #[cfg(unix)] localtime_r(&now, &mut tm);
        #[cfg(windows)] _localtime64_s(&mut tm, &now);
        strftime(buffer.as_mut_ptr(), buffer.len(), c"%Y-%m-%dT%H:%M:%S%z".as_ptr(), &tm)
    };
    let bytes: Vec<u8> = buffer[..written].iter().map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn private_redacted_bounded_log() {
        let dir = std::env::temp_dir().join(format!("mustela-logs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        std::env::set_var("XDG_DATA_HOME", &dir);
        let path = initialize().unwrap();
        assert_eq!(path, dir.join("mustela/app.log"));
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        append("WARN", "connect failed: test failure");
        append("WARN", "-----BEGIN PRIVATE KEY----- test secret");
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains("connect failed: test failure"));
        assert!(!contents.contains("test secret"));
        assert!(contents.contains("credential material omitted"));
        for _ in 0..320 { append("INFO", &"x".repeat(4096)); }
        assert!(fs::metadata(&path).unwrap().len() <= LIMIT);
        assert!(fs::metadata(dir.join("mustela/app.log.1")).unwrap().len() <= LIMIT);
        fs::remove_dir_all(&dir).unwrap();
    }
}
