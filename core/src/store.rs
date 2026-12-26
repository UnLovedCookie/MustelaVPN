//! What the app remembers between runs: its settings and which servers worked. The service keeps
//! it in its own protected folder, so another program can neither change nor read it. Android's
//! version, with the app's private storage, is android/native/src/store.rs.
use crate::{control, sys, user};
use std::{fs, path::PathBuf};

const FOLDER: &str = "/usr/local/mustela/state/app/";
const LOAD: &str = "load ";
const SAVE: &str = "save ";

/// The text saved as `name`, empty if there is none.
pub fn load(name: &str) -> Result<String, String> { control::read_service_data(&format!("{LOAD}{name}")) }
pub fn save(name: &str, text: &str) -> Result<(), String> { control::request(&format!("{SAVE}{name}\n{text}")) }

fn file(name: &str) -> Result<PathBuf, String> {
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    if name.is_empty() || name.len() > 100 || !name.bytes().all(plain) { return Err("Invalid name of saved data.".into()); }
    Ok(sys::path(&format!("{FOLDER}{name}")))
}

/// Service side: the reply to a request of `load` or `save`, or None for another request.
pub(crate) fn handle(message: &str) -> Option<Result<String, String>> {
    if let Some(name) = message.strip_prefix(LOAD) {
        return Some(file(name).and_then(|path| match fs::read_to_string(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(format!("Could not read the saved {name}: {error}")),
            text => Ok(format!("data\n{}", text.unwrap_or_default())),
        }));
    }
    let (name, text) = message.strip_prefix(SAVE)?.split_once('\n')?;
    Some(file(name).and_then(|path| user::write_private(&path, text.as_bytes())).map(|()| "ok".into()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn names_cannot_leave_the_folder() {
        for name in ["", "../owner", "a/b", ".hidden", "Settings", "a\\b", "c:"] {
            assert_eq!(super::handle(&format!("load {name}")), Some(Err("Invalid name of saved data.".into())));
        }
        assert!(super::file("riseup-last-udp-par-auto").is_ok());
        assert_eq!(super::handle("status"), None);
    }
}
