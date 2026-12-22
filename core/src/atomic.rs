//! Writes a file so a reader sees the old content or the complete new one.
use std::{fs, io, path::Path};

/// Writes `bytes` to a temporary file beside `path`, then renames it into place.
pub fn write(path: &Path, bytes: impl AsRef<[u8]>) -> io::Result<()> { write_with_mode(path, bytes, None) }

/// `write`, giving the new file the permissions `mode` first (Windows ignores them).
pub fn write_with_mode(path: &Path, bytes: impl AsRef<[u8]>, mode: Option<u32>) -> io::Result<()> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    let temporary = path.with_file_name(name);
    fs::write(&temporary, bytes)
        .and_then(|()| mode.map_or(Ok(()), |mode| crate::sys::set_mode(&temporary, mode)))
        .and_then(|()| fs::rename(&temporary, path))
        .inspect_err(|_| { let _ = fs::remove_file(&temporary); })
}

#[cfg(test)]
mod tests {
    #[test]
    fn replaces_the_file_and_leaves_no_temporary() {
        let dir = std::env::temp_dir().join(format!("mustela-atomic-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state");
        super::write(&path, "one").unwrap();
        super::write_with_mode(&path, "two", Some(0o600)).unwrap();
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&path).unwrap().permissions()) & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
