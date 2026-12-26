//! The desktop's log. The newest lines are kept in memory for the Diagnostic log window. Only when
//! the user turns it on there are they also saved, to mustela.log in the home folder, which rotates
//! to mustela.log.1 at 1 MiB.
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

/// The setting that saves the log to a file.
pub const SAVE: &str = "saveLog";
const FILE_LIMIT: u64 = 1024 * 1024;
const MEMORY_LIMIT: usize = 256 * 1024;

struct Log { lines: VecDeque<String>, size: usize, file: Option<File> }

static LOG: Mutex<Log> = Mutex::new(Log { lines: VecDeque::new(), size: 0, file: None });

fn log() -> MutexGuard<'static, Log> { LOG.lock().unwrap_or_else(|e| e.into_inner()) }

/// Where the log is saved.
pub fn path() -> Option<PathBuf> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })?;
    Some(PathBuf::from(home).join("mustela.log")).filter(|path| path.is_absolute())
}

fn open() -> Result<File, String> {
    let path = path().ok_or("The home folder is unknown.")?;
    mustela_core::append_private_file(&path).map_err(|error| format!("{}: {error}", path.display()))
}

fn rotate() {
    if let Some(path) = path() { let _ = fs::rename(&path, path.with_extension("log.1")); }
}

impl Log {
    fn add(&mut self, line: String) {
        self.size += line.len();
        self.lines.push_back(line);
        while self.size > MEMORY_LIMIT { self.size -= self.lines.pop_front().map_or(self.size, |line| line.len()); }
    }
    fn text(&self) -> String { self.lines.iter().map(String::as_str).collect() }
    fn write(&mut self, text: &str) {
        let Some(file) = self.file.as_mut() else { return };
        if file.metadata().is_ok_and(|m| m.len() + text.len() as u64 > FILE_LIMIT) {
            // Windows cannot rename an open file.
            self.file = None;
            rotate();
            self.file = open().ok();
        }
        if let Some(file) = self.file.as_mut() { let _ = file.write_all(text.as_bytes()); }
    }
}

/// Starts saving the log to a file, with what is in memory, or stops.
pub fn save_to_file(on: bool) -> Result<(), String> {
    let mut log = log();
    log.file = None;
    if on {
        log.file = Some(open()?);
        let text = log.text();
        log.write(&text);
    }
    Ok(())
}

/// The lines in memory, oldest first.
pub fn text() -> String { log().text() }

/// Adds a line to the log, and to a terminal that the app was started from.
pub fn append(level: &str, message: &str) {
    // Never keep a credential PEM accidentally included in an error string.
    let safe = if message.contains("-----BEGIN ") { "[credential material omitted]" } else {
        let mut end = message.len().min(8192);
        while !message.is_char_boundary(end) { end -= 1; }
        &message[..end]
    };
    let line = format!("{} [{level}] {safe}\n", timestamp());
    // Without a terminal, the desktop would save it in its own log.
    if std::io::stderr().is_terminal() { let _ = std::io::stderr().write_all(line.as_bytes()); }
    let mut log = log();
    log.write(&line);
    log.add(line);
}

/// Passes the lines in memory on when the app replaces itself (`exec`) with a fresh copy.
#[cfg(unix)]
pub mod handover {
    use std::fs::File;
    use std::io::{Read, Seek, Write};
    use std::os::fd::{AsRawFd, FromRawFd};

    const NAME: &str = "mustela-log";
    const ARGUMENT: &str = "--log-fd=";

    /// The lines in a file that has no name on disk, and the new copy's argument that tells which one
    /// it is. Keep the file open until `exec`.
    pub fn pass() -> std::io::Result<(File, String)> {
        // Without the close-on-exec flag, so the new copy has it too.
        let mut file = File::from(rustix::fs::memfd_create(NAME, rustix::fs::MemfdFlags::empty())?);
        file.write_all(super::text().as_bytes())?;
        file.rewind()?;
        let argument = format!("{ARGUMENT}{}", file.as_raw_fd());
        Ok((file, argument))
    }

    /// In the new copy: puts the lines before its own. Call it after `save_to_file`, as they are saved already.
    pub fn take(args: &[String]) {
        let Some(fd) = args.iter().find_map(|arg| arg.strip_prefix(ARGUMENT)?.parse::<i32>().ok()) else { return };
        // Anyone can start the app with any number, so check that it is that file before owning it.
        let ours = std::fs::read_link(format!("/proc/self/fd/{fd}"))
            .is_ok_and(|target| target.to_string_lossy().starts_with(&format!("/memfd:{NAME}")));
        if !ours { return; }
        let mut text = String::new();
        let _ = unsafe { File::from_raw_fd(fd) }.take(super::MEMORY_LIMIT as u64).read_to_string(&mut text);
        let mut log = super::log();
        let own = std::mem::take(&mut log.lines);
        log.size = 0;
        for line in text.split_inclusive('\n').map(str::to_owned).chain(own) { log.add(line); }
    }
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
    fn saves_only_when_asked_and_keeps_both_logs_bounded_and_private() {
        let dir = std::env::temp_dir().join(format!("mustela-logs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        std::env::set_var("HOME", &dir);
        let file = path().unwrap();
        append("WARN", "connect failed: test failure");
        append("WARN", "-----BEGIN PRIVATE KEY----- test secret");
        assert!(!file.exists() && text().contains("connect failed: test failure"));

        save_to_file(true).unwrap();
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        let contents = fs::read_to_string(&file).unwrap();
        assert!(contents.contains("connect failed: test failure") && contents.contains("credential material omitted"));
        assert!(!contents.contains("test secret"));
        for _ in 0..320 { append("INFO", &"x".repeat(4096)); }
        let size = |name: &str| fs::metadata(dir.join(name)).unwrap().len();
        assert!(size("mustela.log") <= FILE_LIMIT && size("mustela.log.1") <= FILE_LIMIT);
        assert!(text().len() <= MEMORY_LIMIT);

        save_to_file(false).unwrap();
        append("INFO", "not saved");
        assert!(!fs::read_to_string(&file).unwrap().contains("not saved"));

        let (kept, argument) = handover::pass().unwrap();
        let before = text();
        *log() = Log { lines: VecDeque::new(), size: 0, file: None };
        append("INFO", "the new copy");
        handover::take(&["--log-fd=0".into()]);
        assert!(!text().contains("not saved"), "another file is left alone");
        handover::take(&[argument]);
        std::mem::forget(kept);
        assert!(text().contains(&before[before.len() - 4096..]) && text().trim_end().ends_with("the new copy"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
