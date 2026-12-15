//! Desktop integration that differs between Linux and Windows: login items,
//! the AppImage service installer, update installers and settings migration.
use crate::diagnostics;
use std::fs;
use std::path::{Path, PathBuf};

pub fn current_exe() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("mustela"))
}

pub fn open_url(url: &str) -> bool { open::that_detached(url).is_ok() }

fn session_has(variable: &str) -> bool { std::env::var_os(variable).is_some_and(|v| !v.is_empty()) }

/// Wayland cannot hide a window, which the tray needs, so in a Wayland session the windows go through
/// XWayland where it is there. Every window in the process shares one event loop, so all of them use this.
pub fn window_options(viewport: eframe::egui::ViewportBuilder) -> eframe::NativeOptions {
    #[allow(unused_mut)]
    let mut options = eframe::NativeOptions { viewport, centered: true, ..Default::default() };
    #[cfg(not(windows))]
    if session_has("WAYLAND_DISPLAY") && session_has("DISPLAY") && x11_libraries() {
        use winit::platform::x11::EventLoopBuilderExtX11;
        options.event_loop_builder = Some(Box::new(|builder| { builder.with_x11(); }));
    }
    options
}

/// Whether the host has the X11 libraries winit loads at run time. Without them the window stays on Wayland.
#[cfg(not(windows))]
fn x11_libraries() -> bool {
    use std::ffi::{c_char, c_int, c_void};
    extern "C" { fn dlopen(name: *const c_char, flags: c_int) -> *mut c_void; }
    const RTLD_LAZY: c_int = 1;
    static FOUND: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FOUND.get_or_init(|| [c"libX11.so.6", c"libX11-xcb.so.1", c"libxkbcommon-x11.so.0"].iter()
        .all(|name| !unsafe { dlopen(name.as_ptr(), RTLD_LAZY) }.is_null()))
}

/// Whether the window is a native Wayland one, which cannot be hidden, only minimized.
pub fn wayland_window() -> bool {
    #[cfg(not(windows))]
    { session_has("WAYLAND_DISPLAY") && !(session_has("DISPLAY") && x11_libraries()) }
    #[cfg(windows)]
    { false }
}

/// The AppImage this process runs from, if any.
pub fn app_image() -> String { std::env::var("APPIMAGE").unwrap_or_default() }

/// The file a login item starts: the AppImage itself, not its unpacked copy.
fn launcher() -> PathBuf {
    let image = app_image();
    if image.is_empty() { current_exe() } else { PathBuf::from(image) }
}

#[cfg(windows)]
mod registry {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::*;
    pub fn wide(text: &str) -> Vec<u16> { text.encode_utf16().chain(Some(0)).collect() }

    pub struct Key(HKEY);
    impl Drop for Key { fn drop(&mut self) { unsafe { RegCloseKey(self.0); } } }
    impl Key {
        pub fn open(path: &str, write: bool) -> Option<Key> {
            let mut key = std::ptr::null_mut();
            let access = if write { KEY_READ | KEY_SET_VALUE } else { KEY_READ };
            (unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide(path).as_ptr(), 0, access, &mut key) } == ERROR_SUCCESS)
                .then_some(Key(key))
        }
        pub fn create(path: &str) -> Option<Key> {
            let mut key = std::ptr::null_mut();
            (unsafe { RegCreateKeyExW(HKEY_CURRENT_USER, wide(path).as_ptr(), 0, std::ptr::null(), 0,
                KEY_READ | KEY_SET_VALUE, std::ptr::null(), &mut key, std::ptr::null_mut()) } == ERROR_SUCCESS)
                .then_some(Key(key))
        }
        pub fn contains(&self, name: &str) -> bool {
            unsafe { RegQueryValueExW(self.0, wide(name).as_ptr(), std::ptr::null(), std::ptr::null_mut(),
                std::ptr::null_mut(), std::ptr::null_mut()) == ERROR_SUCCESS }
        }
        pub fn set(&self, name: &str, value: &str) -> bool {
            let data = wide(value);
            unsafe { RegSetValueExW(self.0, wide(name).as_ptr(), 0, REG_SZ, data.as_ptr().cast(),
                (data.len() * 2) as u32) == ERROR_SUCCESS }
        }
        pub fn remove(&self, name: &str) -> bool {
            let result = unsafe { RegDeleteValueW(self.0, wide(name).as_ptr()) };
            result == ERROR_SUCCESS || result == windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND
        }
        /// Every string value, as name and text.
        pub fn strings(&self) -> Vec<(String, String)> {
            let mut values = Vec::new();
            for index in 0.. {
                let mut name = [0u16; 512];
                let mut name_len = name.len() as u32;
                let mut data = vec![0u16; 8192];
                let mut data_len = (data.len() * 2) as u32;
                let mut kind = 0;
                let result = unsafe { RegEnumValueW(self.0, index, name.as_mut_ptr(), &mut name_len, std::ptr::null(),
                    &mut kind, data.as_mut_ptr().cast(), &mut data_len) };
                if result != ERROR_SUCCESS { break; }
                if kind != REG_SZ { continue; }
                data.truncate((data_len as usize / 2).saturating_sub(1));
                values.push((String::from_utf16_lossy(&name[..name_len as usize]), String::from_utf16_lossy(&data)));
            }
            values
        }
    }
    pub fn delete_tree(path: &str) {
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide(path).as_ptr()); }
        unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, wide(path).as_ptr()); }
    }
}

// Windows starts per-user login items from the Run key.
#[cfg(windows)]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
fn login_command() -> String { format!("\"{}\" --tray", launcher().display()) }

#[cfg(windows)]
pub fn starts_at_login() -> bool {
    let Some(key) = registry::Key::create(RUN_KEY) else { return false };
    // Builds released as RustVPN used that entry, for an executable an upgrade removes.
    if key.contains("RustVPN") {
        key.remove("RustVPN");
        key.set("MustelaVPN", &login_command());
    }
    key.contains("MustelaVPN")
}

#[cfg(windows)]
pub fn set_start_at_login(enabled: bool) -> bool {
    let Some(key) = registry::Key::create(RUN_KEY) else { return false };
    if enabled { key.set("MustelaVPN", &login_command()) } else { key.remove("MustelaVPN") }
}

#[cfg(not(windows))]
fn login_entry() -> Option<PathBuf> {
    let config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;
    Some(config.join("autostart/mustela-login.desktop"))
}

#[cfg(not(windows))]
pub fn starts_at_login() -> bool { login_entry().is_some_and(|path| path.exists()) }

/// Quotes the executable for the desktop entry's Exec key.
#[cfg(not(windows))]
pub fn desktop_exec(executable: &str) -> Option<String> {
    if executable.contains(['\n', '\r']) { return None; }
    let mut quoted = String::new();
    for ch in executable.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\\\\\"),
            '%' => quoted.push_str("%%"),
            '"' | '$' | '`' => { quoted.push_str("\\\\"); quoted.push(ch); }
            _ => quoted.push(ch),
        }
    }
    Some(format!("\"{quoted}\" --tray"))
}

#[cfg(not(windows))]
pub fn set_start_at_login(enabled: bool) -> bool {
    let Some(path) = login_entry() else { return false };
    if !enabled { return !path.exists() || fs::remove_file(&path).is_ok(); }
    let Some(exec) = desktop_exec(&launcher().to_string_lossy()) else { return false };
    let Some(parent) = path.parent() else { return false };
    if fs::create_dir_all(parent).is_err() { return false; }
    let content = format!("[Desktop Entry]\nType=Application\nName=Mustela VPN\nExec={exec}\n");
    save_file(content.as_bytes(), &path, None)
}

/// Writes through a temporary file in the same folder and renames it into place.
pub fn save_file(bytes: &[u8], destination: &Path, mode: Option<u32>) -> bool {
    let Some(parent) = destination.parent() else { return false };
    let name = destination.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let temporary = parent.join(format!(".{name}.{}.part", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        fs::write(&temporary, bytes)?;
        #[cfg(unix)]
        if let Some(mode) = mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        fs::rename(&temporary, destination)
    })();
    if result.is_err() { let _ = fs::remove_file(&temporary); }
    result.is_ok()
}

/// Copies a downloaded update into place.
pub fn save_update(source: &Path, destination: &Path, mode: Option<u32>) -> bool {
    fs::read(source).is_ok_and(|bytes| save_file(&bytes, destination, mode))
}

#[cfg(not(windows))]
pub fn file_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o7777)
}

/// Starts the downloaded installer. ShellExecute shows the administrator prompt it needs;
/// CreateProcess would refuse an executable that requires elevation.
#[cfg(windows)]
pub fn run_installer(installer: &Path) -> bool {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let file = registry::wide(&installer.to_string_lossy());
    let result = unsafe { ShellExecuteW(std::ptr::null_mut(), registry::wide("open").as_ptr(), file.as_ptr(),
        registry::wide("/SILENT").as_ptr(), std::ptr::null(), SW_SHOWNORMAL) };
    result as usize > 32
}

/// A command that runs with the host's environment, not the AppImage runtime's.
#[cfg(not(windows))]
fn host_command(program: &Path) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    for name in ["LD_LIBRARY_PATH", "LD_PRELOAD", "APPIMAGE", "APPDIR", "TARGET_APPIMAGE", "MUSTELA_APPIMAGE",
        "APPIMAGE_EXTRACT_AND_RUN", "OWD", "ARGV0"] {
        command.env_remove(name);
    }
    command
}

/// Starts the updated AppImage, which then updates the service without asking again.
#[cfg(not(windows))]
pub fn restart_app_image(image: &Path) -> bool {
    use std::process::Stdio;
    host_command(image).arg("--update-service").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .spawn().is_ok()
}

/// Runs the AppImage's service installer with the host's environment and
/// returns its combined output on failure.
#[cfg(not(windows))]
pub fn install_app_image() -> Result<(), String> {
    use std::process::Stdio;
    let launcher = PathBuf::from(std::env::var_os("APPDIR").unwrap_or_default()).join("AppRun");
    let mut command = host_command(&launcher);
    command.args(["--install-gui", "--disconnect"]);
    command.env("APPIMAGE", app_image());
    let output = command.stdin(Stdio::null()).output()
        .map_err(|e| format!("Couldn’t start installation: {e}"))?;
    if output.status.success() { return Ok(()); }
    let mut message = String::from_utf8_lossy(&output.stdout).into_owned();
    message.push_str(&String::from_utf8_lossy(&output.stderr));
    let message = message.trim();
    if message.is_empty() {
        return Err("Installation was cancelled or administrator authorization was unavailable.".into());
    }
    let start = message.char_indices().rev().nth(1199).map_or(0, |(i, _)| i);
    Err(message[start..].to_owned())
}

/// The version the installed service reports, so the AppImage knows when to install it.
#[cfg(not(windows))]
pub fn service_version() -> Option<String> {
    let bytes = fs::read("/run/mustela-dns-version").ok()?;
    Some(String::from_utf8_lossy(&bytes[..bytes.len().min(32)]).trim().to_owned())
}

#[cfg(not(windows))]
pub const INSTALLED_SERVICE: &str = "/usr/local/mustela/mustela-service";

/// Where builds before 1.0 kept settings and the instance lock.
fn legacy_app_data() -> Option<PathBuf> {
    #[cfg(windows)]
    { std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("Mustela VPN").join("Mustela VPN")) }
    #[cfg(not(windows))]
    {
        let data = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))?;
        Some(data.join("Mustela VPN").join("Mustela VPN"))
    }
}

pub fn legacy_lock() -> Option<PathBuf> { legacy_app_data().map(|dir| dir.join("instance.lock")) }

/// Moves settings and logs that earlier builds kept elsewhere into the data directory.
pub fn migrate(data: &Path, settings: &mut crate::settings::Settings) {
    if !settings.path().exists() {
        #[cfg(windows)]
        {
            // Earlier Windows builds kept settings in the registry.
            const PREVIOUS: &str = r"Software\Mustela VPN\Mustela VPN";
            if let Some(key) = registry::Key::open(PREVIOUS, false) {
                let values = key.strings();
                drop(key);
                if !values.is_empty() {
                    settings.insert_all(values);
                    if settings.path().exists() { registry::delete_tree(PREVIOUS); }
                }
            }
        }
        #[cfg(not(windows))]
        {
            let config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|p| p.is_absolute())
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
            if let Some(dir) = config.map(|c| c.join("Mustela VPN")) {
                let previous = dir.join("Mustela VPN.conf");
                if let Ok(text) = fs::read_to_string(&previous) {
                    settings.insert_all(crate::settings::parse(&text));
                    if settings.path().exists() { let _ = fs::remove_file(&previous); }
                }
                let _ = fs::remove_dir(&dir);
            }
        }
    }
    let state = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from).filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")));
    if let Some(old_logs) = state.map(|s| s.join("mustela")) {
        for name in ["app.log", "app.log.1"] {
            let old = old_logs.join(name);
            let mut destination = data.join(name);
            if destination.exists() { destination = data.join(format!("{name}.previous")); }
            let regular = fs::symlink_metadata(&old).is_ok_and(|m| m.is_file());
            if regular && !destination.exists() { let _ = fs::rename(&old, &destination); }
        }
        let _ = fs::remove_dir(&old_logs);
    }
    if let Some(old) = legacy_app_data() {
        let _ = fs::remove_dir(&old);
        if let Some(parent) = old.parent() { let _ = fs::remove_dir(parent); }
    }
    let _ = diagnostics::data_directory;
}

#[cfg(all(test, not(windows)))]
mod tests {
    #[test]
    fn desktop_entry_quotes_the_executable() {
        assert_eq!(super::desktop_exec("/opt/my app/mustela").unwrap(), "\"/opt/my app/mustela\" --tray");
        assert_eq!(super::desktop_exec("/a$b%c").unwrap(), "\"/a\\\\$b%%c\" --tray");
        assert!(super::desktop_exec("/a\nb").is_none());
    }
}
