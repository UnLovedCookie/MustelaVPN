//! Updates the desktop's service, and hands the desktop the releases that its service downloaded.
use crate::{release::{asset_name, newer_than_running, stage, valid_tag, CACHE}, sys};
use std::{fs, path::PathBuf};

/// The release asset that updates the service. The Windows installer updates the desktop too.
const SERVICE_PACKAGE: &str = if cfg!(windows) { "windows" } else { "service" };

pub(crate) fn download(tag: &str, kind: &str) -> Result<PathBuf, String> {
    let name = asset_name(tag, kind)?;
    let path = PathBuf::from(crate::control::read_service_data(&format!("release-download {kind} {tag}"))?);
    if path != sys::path(CACHE).join(name) { return Err("Unexpected update cache path.".into()); }
    Ok(path)
}

/// Service side: download the service package of a newer release, verified
/// like any other release asset, and hand it to the installer that the
/// administrator approved at setup. The installer runs outside this service,
/// stops it, replaces it and starts the new version. Only upgrades are
/// accepted, so a desktop cannot roll the service back to an older release.
pub(crate) fn update_service(tag: &str) -> Result<(), String> {
    if !newer_than_running(tag) {
        return Err(format!("The Mustela VPN service is already at {} or newer.", env!("CARGO_PKG_VERSION")));
    }
    let package = stage(&format!("{SERVICE_PACKAGE} {tag}"))?;
    apply_service_update(&package)
}

/// Hands a staged service package to the approved installer. The package must
/// sit in the update cache, which only the service can write.
pub(crate) fn apply_service_update(package: &std::path::Path) -> Result<(), String> {
    let cache = sys::path(CACHE);
    let name = package.file_name().and_then(|name| name.to_str()).unwrap_or_default();
    let tag = name.split('-').map(|part| format!("v{}", part.trim_start_matches('v'))).find(|tag| valid_tag(tag)).unwrap_or_default();
    if package.parent() != Some(cache.as_path()) || asset_name(&tag, SERVICE_PACKAGE).ok().as_deref() != Some(name) {
        return Err("The service package is not in the Mustela VPN update cache.".into());
    }
    let owner = crate::control::owner().ok_or("The Mustela VPN service has no authorized user.")?;
    sys::start_service_update(package, &owner)
}

/// The version the running service reports.
pub fn service_version() -> Option<String> {
    fs::read_to_string(sys::path(crate::routing_service::VERSION)).ok().map(|text| text.trim().to_owned())
}

/// Whether the service `version` is this build's or newer. An older desktop, such as one left open
/// or in the tray while the service was updated, leaves a newer service alone.
fn current(version: &str) -> bool { version == env!("CARGO_PKG_VERSION") || newer_than_running(&format!("v{version}")) }

/// Whether the running service needs no update from this desktop.
pub fn service_current() -> bool { service_version().is_some_and(|version| current(&version)) }

/// Desktop side: ask the running service to update itself to this build's
/// release, then wait until the new service reports its version.
pub(crate) fn update_service_to_desktop() -> Result<String, String> {
    let running = env!("CARGO_PKG_VERSION");
    if service_current() { return Ok("The Mustela VPN service is up to date.".into()); }
    if !crate::control::available() { return Err("The Mustela VPN service is not running.".into()); }
    crate::control::request(&format!("service-update v{running}"))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
    while std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(500));
        if service_current() { return Ok(format!("Mustela VPN service updated to {running}.")); }
    }
    Err("The Mustela VPN service did not come back after its update.".into())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_newer_service_is_left_alone() {
        assert!(current(env!("CARGO_PKG_VERSION")) && current("999.0.0"));
        assert!(!current("0.0.1") && !current(""));
    }

    #[test]
    fn applies_only_packages_from_the_update_cache() {
        for package in ["/tmp/MustelaService-v1.2.0-x86_64.tar.gz", "/run/mustela-updates/MustelaVPN-v1.2.0-x86_64.AppImage",
            "/run/mustela-updates/MustelaService-latest-x86_64.tar.gz", "/run/mustela-updates/../MustelaService-v1.2.0-x86_64.tar.gz"] {
            assert_eq!(apply_service_update(std::path::Path::new(package)).unwrap_err(),
                "The service package is not in the Mustela VPN update cache.");
        }
    }
}
