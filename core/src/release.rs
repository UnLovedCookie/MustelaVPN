//! Downloads release files from the configured repository and checks Mustela's own signature on them.
//! The desktop's service and the Android app share it.
use crate::{signing, sys};
use std::{fs, path::PathBuf, sync::Mutex};
#[cfg(unix)]
use std::path::Path;

pub(crate) const CACHE: &str = "/run/mustela-updates";
static DOWNLOAD: Mutex<()> = Mutex::new(());

pub(crate) fn valid_tag(tag: &str) -> bool {
    tag.strip_prefix('v').is_some_and(|version| {
        let parts: Vec<_> = version.split('.').collect();
        parts.len() == 3 && parts.iter().all(|part|
            !part.is_empty() && part.len() <= 9 && part.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

pub(crate) fn asset_name(tag: &str, kind: &str) -> Result<String, String> {
    if !valid_tag(tag) { return Err("Invalid Mustela VPN release version.".into()); }
    match kind {
        #[cfg(unix)]
        "appimage" => Ok(format!("MustelaVPN-{tag}-x86_64.AppImage")),
        #[cfg(unix)]
        "service" => Ok(format!("MustelaService-{tag}-x86_64.tar.gz")),
        #[cfg(unix)]
        "apk" => Ok(format!("MustelaVPN-{tag}-android-arm64.apk")),
        #[cfg(windows)]
        "windows" => Ok(format!("MustelaVPN-{}-windows-x64.exe", &tag[1..])),
        _ => Err("Unsupported Mustela VPN update package.".into()),
    }
}

const REPOSITORY: &str = match option_env!("MUSTELA_RELEASE_REPOSITORY") { Some(name) => name, None => "UnLovedCookie/MustelaVPN" };

/// Where `name`, a file of the release `tag`, is downloaded from.
pub(crate) fn url(tag: &str, name: &str) -> String { format!("https://github.com/{REPOSITORY}/releases/download/{tag}/{name}") }

/// Where the signatures of the latest release are.
pub(crate) fn latest_url() -> String { format!("https://github.com/{REPOSITORY}/releases/latest/download/{}", signing::ASSET) }

#[cfg(unix)]
fn sha256_file(path: &Path) -> Result<String, String> {
    let file = fs::File::open(path).map_err(|error| format!("Could not open the update for verification: {error}"))?;
    sha256(file).map_err(|error| format!("Could not read the update for verification: {error}"))
}

#[cfg(unix)]
fn sha256(mut input: impl std::io::Read) -> std::io::Result<String> {
    use rustls::{crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256, SupportedCipherSuite};
    let SupportedCipherSuite::Tls13(suite) = TLS13_AES_128_GCM_SHA256 else {
        return Err(std::io::Error::other("SHA-256 is unavailable"));
    };
    let mut hash = suite.common.hash_provider.start();
    let mut buffer = [0; 64 * 1024];
    loop {
        let size = input.read(&mut buffer)?;
        if size == 0 { break; }
        hash.update(&buffer[..size]);
    }
    Ok(hash.finish().as_ref().iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(windows)]
use crate::sys::update::sha256_file;

/// A file that is removed again unless it was renamed into place.
struct Partial(PathBuf);
impl Drop for Partial {
    fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
}

/// Removes every download that is not of the release `tag`. The cache is in memory (/run) and used to
/// keep each version until a restart, so any app of the user could fill it.
fn remove_others(cache: &std::path::Path, tag: &str) {
    for old in fs::read_dir(cache).into_iter().flatten().flatten() {
        if old.file_name().to_string_lossy().contains(&tag[1..]) { continue; }
        let removed = fs::remove_file(old.path());
        eprintln!("Mustela VPN: removing the old download {}: {removed:?}", old.path().display());
    }
}

pub(crate) fn stage(request: &str) -> Result<PathBuf, String> {
    let _download = DOWNLOAD.try_lock().map_err(|_| "An update download is already running.")?;
    let (kind, tag) = request.split_once(' ').ok_or("Missing release package.")?;
    let name = asset_name(tag, kind)?;
    let mut signatures = Vec::new();
    crate::control_http::download(&url(tag, signing::ASSET), &mut signatures, 64 * 1024)
        .map_err(|error| format!("The release's signature could not be downloaded: {error}"))?;
    let signatures = String::from_utf8(signatures).map_err(|error| error.to_string())?;
    let signed = |path: &std::path::Path| signing::verify(&signatures, &name, &sha256_file(path)?);

    let cache = sys::path(CACHE);
    fs::create_dir_all(&cache).map_err(|error| error.to_string())?;
    let path = cache.join(&name);
    if path.is_file() && signed(&path).is_ok() { return Ok(path); }

    remove_others(&cache, tag);
    let partial = Partial(cache.join(format!(".{}", sys::random_uuid()?)));
    let mut file = sys::create_private_file(&partial.0).map_err(|error| error.to_string())?;
    crate::control_http::download(&url(tag, &name), &mut file, 150_000_000)?;
    drop(file);
    signed(&partial.0)?;
    sys::set_mode(&partial.0, 0o644).map_err(|error| error.to_string())?;
    fs::rename(&partial.0, &path).map_err(|error| error.to_string())?;
    Ok(path)
}

/// The version of the release that `signatures`, the text of its `signing::ASSET`, belongs to. The file
/// names have it, so finding the latest release needs only that file and not GitHub's API, which
/// refuses addresses that many people share, such as a VPN's.
pub(crate) fn latest_tag(signatures: &str) -> Option<&str> {
    signatures.split(['-', ' ']).find(|part| valid_tag(part))
}

fn version(tag: &str) -> Option<[u32; 3]> {
    if !valid_tag(tag) { return None; }
    let mut parts = tag[1..].split('.').map(|part| part.parse().ok());
    Some([parts.next()??, parts.next()??, parts.next()??])
}

/// True when `tag` names a newer release than this build.
pub(crate) fn newer_than_running(tag: &str) -> bool {
    match (version(tag), version(&format!("v{}", env!("CARGO_PKG_VERSION")))) {
        (Some(release), Some(running)) => release > running,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn hashes_release_data_across_multiple_reads() {
        let input = vec![b'a'; 100_000];
        let digest = sha256(input.as_slice()).unwrap();
        assert_eq!(digest, "6d1cf22d7cc09b085dfc25ee1a1f3ae0265804c607bc2074ad253bcc82fd81ee");
    }

    #[test]
    fn keeps_only_the_downloads_of_one_release() {
        let cache = std::env::temp_dir().join(format!("mustela-release-cache-{}", std::process::id()));
        fs::create_dir_all(&cache).unwrap();
        for name in ["MustelaVPN-v1.2.0-x86_64.AppImage", "MustelaService-v1.2.0-x86_64.tar.gz", "MustelaVPN-v1.1.0-x86_64.AppImage", ".partial"] {
            fs::write(cache.join(name), "").unwrap();
        }
        remove_others(&cache, "v1.2.0");
        let mut left: Vec<_> = fs::read_dir(&cache).unwrap().map(|file| file.unwrap().file_name()).collect();
        left.sort();
        fs::remove_dir_all(&cache).unwrap();
        assert_eq!(left, ["MustelaService-v1.2.0-x86_64.tar.gz", "MustelaVPN-v1.2.0-x86_64.AppImage"]);
    }

    #[test]
    fn validates_release_tags_before_building_paths() {
        assert!(valid_tag("v0.9.17"));
        for tag in ["latest", "v0.9", "v0.9.17/../v1.0.0", "v0.9..17", "v0.9.1234567890"] {
            assert!(!valid_tag(tag));
        }
        assert!(asset_name("v0.9.17", "unknown").is_err());
    }

    #[test]
    fn reads_the_version_from_the_signed_file_names() {
        assert_eq!(latest_tag("MustelaVPN-v1.15.0-x86_64.AppImage AAAA==\nMustelaVPN-1.15.0-windows-x64.exe BBBB==\n"), Some("v1.15.0"));
        assert_eq!(latest_tag("Not Found"), None);
    }

    #[test]
    fn only_accepts_newer_service_releases() {
        assert_eq!(version("v1.10.2"), Some([1, 10, 2]));
        assert!(newer_than_running("v999.0.0"));
        assert!(!newer_than_running(&format!("v{}", env!("CARGO_PKG_VERSION"))));
        assert!(!newer_than_running("v0.0.1"));
        assert!(!newer_than_running("latest"));
    }
}
