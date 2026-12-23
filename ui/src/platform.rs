//! Desktop integration that differs between Linux and Windows: login items,
//! the AppImage service installer and update installers.
use std::fs;
use std::path::{Path, PathBuf};

pub fn current_exe() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("mustela"))
}

pub fn open_url(url: &str) -> bool { open::that_detached(url).is_ok() }

/// A Wayland session, where a window cannot be hidden, only closed.
pub fn wayland_window() -> bool {
    cfg!(not(windows)) && std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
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
    mustela_core::atomic::write(&path, content).is_ok()
}

/// Copies a downloaded update into place.
#[cfg(not(windows))]
pub fn save_update(source: &Path, destination: &Path, mode: Option<u32>) -> bool {
    fs::read(source).and_then(|bytes| mustela_core::atomic::write_with_mode(destination, bytes, mode)).is_ok()
}

#[cfg(not(windows))]
fn file_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o7777)
}

/// Tells a new copy that it was started by an update.
pub const UPDATED: &str = "--update-service";
#[cfg(windows)]
pub const FINISH_UPDATE: &str = "--finish-update";
/// The release asset that updates this app.
pub const UPDATE_PACKAGE: &str = if cfg!(windows) { "windows" } else { "appimage" };

/// Has the service run the installer, which needs no administrator prompt there. This program's files are
/// replaced meanwhile, so a copy outside the installation waits and starts the new version with `args`.
#[cfg(windows)]
pub fn install_update(release: &str, _package: &Path, args: &[&str]) -> Result<(), String> {
    let text = |error: std::io::Error| format!("Could not prepare the restart: {error}");
    let exe = std::env::current_exe().map_err(text)?;
    let folder = update_folder().ok_or("The data directory is unavailable.")?;
    fs::create_dir_all(&folder).map_err(text)?;
    let helper = folder.join("mustela-update.exe");
    fs::copy(&exe, &helper).map_err(text)?;
    // The C++ runtime ships beside the app and may not be installed in Windows.
    for file in fs::read_dir(exe.parent().unwrap_or(&folder)).map_err(text)?.flatten() {
        let name = file.file_name().to_string_lossy().to_ascii_lowercase();
        if name.ends_with(".dll") && (name.starts_with("vcruntime") || name.starts_with("msvcp")) {
            fs::copy(file.path(), folder.join(name)).map_err(text)?;
        }
    }
    let reply = crate::app::invoke("start_update", release, "");
    if !reply.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err(reply.get("message").and_then(|v| v.as_str()).unwrap_or("The service did not start the installer.").to_owned());
    }
    std::process::Command::new(helper).args([FINISH_UPDATE, &release[1..]]).arg(exe).args(args).spawn().map(drop).map_err(text)
}

#[cfg(windows)]
fn update_folder() -> Option<PathBuf> { Some(mustela_core::data_directory()?.join("update")) }

/// Removes the copy that finished the last update.
#[cfg(windows)]
pub fn clean_up_update() { if let Some(folder) = update_folder() { let _ = fs::remove_dir_all(folder); } }

/// The copy's part of `install_update`: waits for the new service, then starts the app.
/// If the installer fails, this starts the old one again.
#[cfg(windows)]
pub fn finish_update(version: &str, exe: &str, args: &[String]) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
    while mustela_core::service_version().as_deref() != Some(version) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    std::process::Command::new(exe).args(args).spawn().is_ok()
}

/// Replaces the AppImage and starts it with `args`. The new copy then updates the service.
#[cfg(not(windows))]
pub fn install_update(_release: &str, package: &Path, args: &[&str]) -> Result<(), String> {
    use std::process::Stdio;
    let image = fs::canonicalize(app_image()).map_err(|_| "The installed AppImage could not be found.")?;
    if !save_update(package, &image, file_mode(&image)) { return Err(format!("{} could not be replaced.", image.display())); }
    host_command(&image).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .spawn().map(drop).map_err(|error| format!("Quit and reopen Mustela VPN to finish. {error}"))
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

#[cfg(not(windows))]
pub const INSTALLED_SERVICE: &str = "/usr/local/mustela/mustela-service";

#[cfg(all(test, not(windows)))]
mod tests {
    #[test]
    fn desktop_entry_quotes_the_executable() {
        assert_eq!(super::desktop_exec("/opt/my app/mustela").unwrap(), "\"/opt/my app/mustela\" --tray");
        assert_eq!(super::desktop_exec("/a$b%c").unwrap(), "\"/a\\\\$b%%c\" --tray");
        assert!(super::desktop_exec("/a\nb").is_none());
    }
}
