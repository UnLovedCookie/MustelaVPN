//! Private storage primitives.
use crate::sys;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, TryLockError};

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
/// Lets one connect or setup run at a time.
pub fn lock() -> Result<MutexGuard<'static, ()>, String> {
    static OPERATION: Mutex<()> = Mutex::new(());
    match OPERATION.try_lock() {
        Err(TryLockError::WouldBlock) => Err("Another app operation is in progress.".into()),
        Err(TryLockError::Poisoned(lock)) => Ok(lock.into_inner()),
        Ok(lock) => Ok(lock),
    }
}
