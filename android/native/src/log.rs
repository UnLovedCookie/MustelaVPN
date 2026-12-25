//! Recent log lines for the app's log screen, also sent to logcat.
//!
//! Lines never include keys, tokens or the user's traffic: callers log
//! states and errors only, as the desktop service does.
use std::collections::VecDeque;
use std::sync::Mutex;

const LINES: usize = 400;
static RECENT: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

pub(crate) fn write(level: &str, message: &str) {
    let seconds = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let line = format!("{} {level} {}", crate::warp::format_utc(seconds as i64).replace(".000Z", "Z"),
        message.chars().take(1000).collect::<String>());
    platform(level, &line);
    if let Ok(mut recent) = RECENT.lock() {
        if recent.len() == LINES { recent.pop_front(); }
        recent.push_back(line);
    }
}

pub(crate) fn info(message: &str) { write("INFO", message); }
pub(crate) fn warn(message: &str) { write("WARN", message); }

pub(crate) fn recent() -> String {
    RECENT.lock().map(|recent| recent.iter().cloned().collect::<Vec<_>>().join("\n")).unwrap_or_default()
}

/// Sends what the shared modules print to stderr, such as Automatic's speed tests, to this
/// log: Android throws an app's stderr away.
#[cfg(target_os = "android")]
pub(crate) fn capture_stderr() {
    use std::io::BufRead;
    let Ok((reader, writer)) = std::io::pipe() else { return };
    // SAFETY: both descriptors are open, and stderr stays open for the life of the process.
    if unsafe { libc::dup2(std::os::fd::AsRawFd::as_raw_fd(&writer), libc::STDERR_FILENO) } < 0 { return; }
    let _ = std::thread::Builder::new().name("mustela-stderr".into()).spawn(move || {
        for line in std::io::BufReader::new(reader).split(b'\n').map_while(Result::ok) { info(&String::from_utf8_lossy(&line)); }
    });
}
#[cfg(not(target_os = "android"))]
pub(crate) fn capture_stderr() {}

#[cfg(target_os = "android")]
fn platform(level: &str, line: &str) {
    #[link(name = "log")]
    extern "C" { fn __android_log_write(priority: i32, tag: *const std::ffi::c_char, text: *const std::ffi::c_char) -> i32; }
    let priority = match level { "WARN" => 5, "ERROR" => 6, _ => 4 };
    if let Ok(text) = std::ffi::CString::new(line.replace('\0', " ")) {
        unsafe { __android_log_write(priority, c"MustelaVPN".as_ptr(), text.as_ptr()); }
    }
}
#[cfg(not(target_os = "android"))]
fn platform(_: &str, line: &str) { if cfg!(not(test)) { eprintln!("{line}"); } }

#[cfg(test)]
mod tests {
    #[test]
    fn keeps_a_bounded_history() {
        for n in 0..super::LINES + 5 { super::info(&format!("line {n}")); }
        let text = super::recent();
        assert!(text.lines().count() <= super::LINES);
        assert!(text.ends_with(&format!("line {}", super::LINES + 4)));
    }
}
