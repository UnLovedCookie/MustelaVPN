//! core/src/store.rs for Android: files in the app's own storage, which other apps cannot reach.
use crate::user;

fn file(name: &str) -> Result<std::path::PathBuf, String> { Ok(crate::sys::data_root()?.join("saved").join(name)) }

pub(crate) fn load(name: &str) -> Result<String, String> { std::fs::read_to_string(file(name)?).map_err(|error| error.to_string()) }
pub(crate) fn save(name: &str, text: &str) -> Result<(), String> { user::write_private(&file(name)?, text.as_bytes()) }
