//! Desktop integration that differs between Linux and Windows: login items,
//! the lock that keeps the app to one copy, and restarting into an update.
use std::fs;
use std::path::PathBuf;

pub fn current_exe() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("mustela"))
}

pub fn open_url(url: &str) -> bool { open::that_detached(url).is_ok() }

/// A Wayland session, where a window cannot be hidden, only closed.
pub fn wayland_window() -> bool {
    cfg!(not(windows)) && std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
}

/// Held while the app runs, so that it runs once per user.
#[cfg(unix)]
pub struct Instance { _name: std::os::unix::net::UnixListener }
/// None while another copy runs. The name belongs to no file, and is free again once its owner ends.
#[cfg(unix)]
pub fn instance() -> Option<Instance> {
    use std::os::{linux::net::SocketAddrExt, unix::net::{SocketAddr, UnixListener}};
    let name = SocketAddr::from_abstract_name(format!("mustela-vpn-{}", rustix::process::getuid().as_raw())).ok()?;
    UnixListener::bind_addr(&name).ok().map(|name| Instance { _name: name })
}

#[cfg(windows)]
pub struct Instance(windows_sys::Win32::Foundation::HANDLE);
#[cfg(windows)]
impl Drop for Instance { fn drop(&mut self) { unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) }; } }
#[cfg(windows)]
pub fn instance() -> Option<Instance> {
    use windows_sys::Win32::{Foundation::{GetLastError, ERROR_ALREADY_EXISTS}, System::Threading::CreateMutexW};
    let name = registry::wide(r"Local\MustelaVPN.app");
    let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    let first = unsafe { GetLastError() } != ERROR_ALREADY_EXISTS;
    if mutex.is_null() { return None; }
    let instance = Instance(mutex);
    first.then_some(instance)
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
fn login_command() -> String { format!("\"{}\" --tray", current_exe().display()) }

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
    let Some(exec) = desktop_exec(&current_exe().to_string_lossy()) else { return false };
    let Some(parent) = path.parent() else { return false };
    if fs::create_dir_all(parent).is_err() { return false; }
    let content = format!("[Desktop Entry]\nType=Application\nName=Mustela VPN\nExec={exec}\n");
    mustela_core::atomic::write(&path, content).is_ok()
}

/// Tells a new copy that it was started by an update.
pub const UPDATED: &str = "--update-service";
#[cfg(windows)]
pub const FINISH_UPDATE: &str = "--finish-update";

/// Has the service install `release`, which replaces this program too.
fn start_update(release: &str) -> Result<(), String> {
    let reply = crate::app::invoke("start_update", release, "");
    if reply.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) { return Ok(()); }
    Err(reply.get("message").and_then(|v| v.as_str()).unwrap_or("The service did not start the installer.").to_owned())
}

/// Waits until the service of `version` runs. False if it doesn't within three minutes.
fn wait_for_service(version: &str) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
    while std::time::Instant::now() < deadline {
        if mustela_core::service_version().as_deref() == Some(version) { return true; }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    false
}

/// Has the service run the installer, which needs no administrator prompt there. This program's files are
/// replaced meanwhile, so a copy outside the installation waits and starts the new version with `args`.
#[cfg(windows)]
pub fn install_update(release: &str, args: &[&str]) -> Result<(), String> {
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
    start_update(release)?;
    std::process::Command::new(helper).args([FINISH_UPDATE, &release[1..]]).arg(exe).args(args).spawn().map(drop).map_err(text)
}

#[cfg(windows)]
fn update_folder() -> Option<PathBuf> { std::env::var_os("LOCALAPPDATA").map(|folder| PathBuf::from(folder).join("MustelaVPN")) }

/// Removes the copy that finished the last update.
#[cfg(windows)]
pub fn clean_up_update() { if let Some(folder) = update_folder() { let _ = fs::remove_dir_all(folder); } }

/// The copy's part of `install_update`: waits for the new service, then starts the app.
/// If the installer fails, this starts the old one again.
#[cfg(windows)]
pub fn finish_update(version: &str, exe: &str, args: &[String]) -> bool {
    wait_for_service(version);
    std::process::Command::new(exe).args(args).spawn().is_ok()
}

/// Has the service replace itself and this program, then starts the new one with `args`.
#[cfg(not(windows))]
pub fn install_update(release: &str, args: &[&str]) -> Result<(), String> {
    use std::process::Stdio;
    start_update(release)?;
    if !wait_for_service(&release[1..]) { return Err("The service did not come back in the new version. Its log tells why: journalctl -u mustela-service-update".into()); }
    std::process::Command::new(mustela_core::APP).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .spawn().map(drop).map_err(|error| format!("Quit and reopen Mustela VPN to finish. {error}"))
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
