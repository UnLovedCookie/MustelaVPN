//! Private storage primitives and the desktop user’s application data path.
use crate::sys;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(all(unix, not(target_os = "android")))]
fn home() -> Result<PathBuf, String> {
    let p = std::env::var_os("HOME").map(PathBuf::from).ok_or("HOME is not set")?;
    if !p.is_absolute() { return Err("HOME must be an absolute path".into()); }
    Ok(p)
}
#[cfg(all(unix, not(target_os = "android")))]
fn base(variable: &str, fallback: &str) -> Result<PathBuf, String> {
    match std::env::var_os(variable).filter(|v| !v.is_empty()) {
        Some(v) => {
            let p = PathBuf::from(v);
            if !p.is_absolute() { return Err(format!("{variable} must be absolute")); }
            Ok(p)
        }
        None => Ok(home()?.join(fallback)),
    }
}
#[cfg(all(unix, not(target_os = "android")))]
fn data_root() -> Result<PathBuf, String> { base("XDG_DATA_HOME", ".local/share") }
/// %LOCALAPPDATA% holds per-user application data on Windows.
#[cfg(windows)]
fn data_root() -> Result<PathBuf, String> {
    let root = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).ok_or("LOCALAPPDATA is not set")?;
    if !root.is_absolute() { return Err("LOCALAPPDATA must be an absolute path".into()); }
    Ok(root)
}
/// Android apps keep data in the app's private storage, which the app names at start-up.
#[cfg(target_os = "android")]
fn data_root() -> Result<PathBuf, String> { crate::sys::data_root() }
pub fn data_dir() -> Result<PathBuf, String> {
    // Windows keeps the desktop log in the same folder (ui/diagnostics.cpp).
    Ok(data_root()?.join(if cfg!(windows) { "MustelaVPN" } else { "mustela" }))
}
pub fn private_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| e.to_string())?;
    let m = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !m.is_dir() || !sys::owned_by_user(&m) { return Err(format!("Unsafe user directory: {}", path.display())); }
    sys::restrict_dir(path)
}
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("Invalid application path")?;
    private_dir(parent)?;
    write_private_file(path, bytes)
}

pub(crate) fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("Invalid application path")?;
    let metadata = fs::symlink_metadata(parent).map_err(|error| error.to_string())?;
    if !metadata.is_dir() || !sys::owned_by_user(&metadata) || sys::shared_writable(&metadata) {
        return Err(format!("Unsafe parent directory: {}", parent.display()));
    }
    let temporary = parent.join(format!(".mustela-{}-{}.tmp",
        std::process::id(), path.file_name().ok_or("Invalid filename")?.to_string_lossy()));
    let result = (|| {
        let mut file = sys::create_private_file(&temporary).map_err(|e| e.to_string())?;
        file.write_all(bytes).and_then(|_| file.sync_all()).map_err(|e| e.to_string())?;
        fs::rename(&temporary, path).map_err(|e| e.to_string())
    })();
    let _ = fs::remove_file(temporary);
    result
}
pub fn lock() -> Result<File, String> {
    let directory = data_dir()?; private_dir(&directory)?;
    sys::lock_file(&directory.join("control.lock"))
}
