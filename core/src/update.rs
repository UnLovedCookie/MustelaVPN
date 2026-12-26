//! Updates the app and its service, which the service does for both.
use crate::{release::{asset_name, newer_than_running, stage, valid_tag, CACHE}, sys};
use std::{fs, path::PathBuf};

/// The release file that updates the app and the service together.
const PACKAGE: &str = if cfg!(windows) { "windows" } else { "linux" };

/// Desktop side: has the service download `tag` ahead of `update_service`.
pub(crate) fn download(tag: &str) -> Result<(), String> {
    let name = asset_name(tag, PACKAGE)?;
    let path = PathBuf::from(crate::control::read_service_data(&format!("release-download {PACKAGE} {tag}"))?);
    if path != sys::path(CACHE).join(name) { return Err("Unexpected update cache path.".into()); }
    Ok(())
}

/// Service side: download the package of a newer release, verified
/// like any other release asset, and hand it to the installer that the
/// administrator approved at setup. The installer runs outside this service,
/// stops it, replaces it and starts the new version. Only upgrades are
/// accepted, so a desktop cannot roll the service back to an older release.
pub(crate) fn update_service(tag: &str) -> Result<(), String> {
    if !newer_than_running(tag) {
        return Err(format!("The Mustela VPN service is already at {} or newer.", env!("CARGO_PKG_VERSION")));
    }
    let package = stage(&format!("{PACKAGE} {tag}"))?;
    apply_service_update(&package)
}

/// Hands a staged package to the approved installer. The package must
/// sit in the update cache, which only the service can write.
pub(crate) fn apply_service_update(package: &std::path::Path) -> Result<(), String> {
    let cache = sys::path(CACHE);
    let name = package.file_name().and_then(|name| name.to_str()).unwrap_or_default();
    let tag = name.split('-').map(|part| format!("v{}", part.trim_start_matches('v'))).find(|tag| valid_tag(tag)).unwrap_or_default();
    if package.parent() != Some(cache.as_path()) || asset_name(&tag, PACKAGE).ok().as_deref() != Some(name) {
        return Err("The service package is not in the Mustela VPN update cache.".into());
    }
    let owner = crate::control::owner().ok_or("The Mustela VPN service has no authorized user.")?;
    sys::start_service_update(package, &owner)
}

/// The version the running service reports.
pub fn service_version() -> Option<String> {
    fs::read_to_string(sys::path(crate::routing_service::VERSION)).ok().map(|text| text.trim().to_owned())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn applies_only_packages_from_the_update_cache() {
        for package in ["/tmp/MustelaVPN-v1.2.0-linux-x64.tar.gz", "/run/mustela-updates/MustelaVPN-v1.2.0-android-arm64.apk",
            "/run/mustela-updates/MustelaVPN-latest-linux-x64.tar.gz", "/run/mustela-updates/../MustelaVPN-v1.2.0-linux-x64.tar.gz"] {
            assert_eq!(apply_service_update(std::path::Path::new(package)).unwrap_err(),
                "The service package is not in the Mustela VPN update cache.");
        }
    }
}
