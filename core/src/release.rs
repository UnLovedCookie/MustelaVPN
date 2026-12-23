//! Downloads release assets from the configured repository and verifies the
//! digest published by GitHub and Mustela's own signature. The desktop's service and the Android app share it.
use crate::{json, signing, sys};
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

fn repository() -> &'static str { option_env!("MUSTELA_RELEASE_REPOSITORY").unwrap_or("UnLovedCookie/MustelaVPN") }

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

/// The account that uploads release assets from the repository's release
/// workflow. Assets uploaded any other way, such as by hand with a personal
/// token, are not installed, even into the desktop's own download folder.
const RELEASE_UPLOADER: &str = "github-actions[bot]";

/// The SHA-256 digest that GitHub computed when the release workflow uploaded
/// `name`, if the release has exactly that asset at `url`.
fn release_digest<'a>(release: &'a json::Json, name: &str, url: &str) -> Option<&'a str> {
    release.get("assets").and_then(json::Json::array).unwrap_or_default().iter()
        .find(|asset| asset.get("name").and_then(json::Json::text) == Some(name) &&
            asset.get("browser_download_url").and_then(json::Json::text) == Some(url))
        .filter(|asset| asset.get("uploader").and_then(|uploader| uploader.get("login"))
            .and_then(json::Json::text) == Some(RELEASE_UPLOADER))
        .and_then(|asset| asset.get("digest")).and_then(json::Json::text)
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .filter(|digest| digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Refuses a file that Mustela's own release key did not sign, whatever GitHub says about it.
fn verify_signature(repo: &str, tag: &str, name: &str, digest: &str) -> Result<(), String> {
    let cache = sys::path(CACHE);
    fs::create_dir_all(&cache).map_err(|error| error.to_string())?;
    let partial = Partial(cache.join(format!(".{}", sys::random_uuid()?)));
    let mut file = sys::create_private_file(&partial.0).map_err(|error| error.to_string())?;
    crate::control_http::download(&format!("https://github.com/{repo}/releases/download/{tag}/{}", signing::ASSET), &mut file, 64 * 1024)
        .map_err(|error| format!("The release's signature could not be downloaded: {error}"))?;
    drop(file);
    signing::verify(&fs::read_to_string(&partial.0).map_err(|error| error.to_string())?, name, digest)
}

/// A file that is removed again unless it was renamed into place.
struct Partial(PathBuf);
impl Drop for Partial {
    fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
}

pub(crate) fn stage(request: &str) -> Result<PathBuf, String> {
    let _download = DOWNLOAD.try_lock().map_err(|_| "An update download is already running.")?;
    let (kind, tag) = request.split_once(' ').ok_or("Missing release package.")?;
    let name = asset_name(tag, kind)?;
    let repo = repository();
    let metadata = crate::control_http::request("api.github.com", &format!("/repos/{repo}/releases/tags/{tag}"),
        http::Method::GET, &[("user-agent", "Mustela VPN")], "")?;
    if metadata.status != 200 {
        return Err(format!("GitHub returned HTTP {} for Mustela VPN {tag}.", metadata.status));
    }
    let release = json::parse(&metadata.body)?;
    let url = format!("https://github.com/{repo}/releases/download/{tag}/{name}");
    let digest = release_digest(&release, &name, &url).ok_or("The release package or checksum is missing.")?;
    verify_signature(repo, tag, &name, digest)?;

    let cache = sys::path(CACHE);
    fs::create_dir_all(&cache).map_err(|error| error.to_string())?;
    let path = cache.join(name);
    if path.is_file() && sha256_file(&path)?.eq_ignore_ascii_case(digest) { return Ok(path); }

    let partial = Partial(cache.join(format!(".{}", sys::random_uuid()?)));
    let mut file = sys::create_private_file(&partial.0).map_err(|error| error.to_string())?;
    crate::control_http::download(&url, &mut file, 150_000_000)?;
    drop(file);
    if !sha256_file(&partial.0)?.eq_ignore_ascii_case(digest) {
        return Err("The release download did not match its SHA-256 digest.".into());
    }
    sys::set_mode(&partial.0, 0o644).map_err(|error| error.to_string())?;
    fs::rename(&partial.0, &path).map_err(|error| error.to_string())?;
    Ok(path)
}

/// The version tag in GitHub's reply about the latest release (`control_url("release-mustela")`).
pub(crate) fn latest_tag(reply: &str) -> Option<String> {
    json::parse(reply).ok()?.get("tag_name")?.text().filter(|tag| tag.len() <= 30).map(str::to_owned)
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
    fn validates_release_tags_before_building_paths() {
        assert!(valid_tag("v0.9.17"));
        for tag in ["latest", "v0.9", "v0.9.17/../v1.0.0", "v0.9..17", "v0.9.1234567890"] {
            assert!(!valid_tag(tag));
        }
        assert!(asset_name("v0.9.17", "unknown").is_err());
    }

    #[test]
    fn takes_digests_only_from_assets_the_release_workflow_uploaded() {
        let name = "MustelaService-v1.2.0-x86_64.tar.gz";
        let url = format!("https://github.com/UnLovedCookie/MustelaVPN/releases/download/v1.2.0/{name}");
        let digest = "d32fe68f9ffb6e8ac30986a2b3dcb5d141eadde9325bda45517a33cab41a9f80";
        let release = |uploader: &str, url: &str, digest: &str| json::parse(&format!(
            r#"{{"assets":[{{"name":"{name}","browser_download_url":"{url}","digest":"{digest}","uploader":{{"login":"{uploader}"}}}}]}}"#)).unwrap();
        let accepted = release(RELEASE_UPLOADER, &url, &format!("sha256:{digest}"));
        assert_eq!(release_digest(&accepted, name, &url), Some(digest));
        assert_eq!(release_digest(&release("UnLovedCookie", &url, &format!("sha256:{digest}")), name, &url), None);
        assert_eq!(release_digest(&release(RELEASE_UPLOADER, "https://example.com/x", &format!("sha256:{digest}")), name, &url), None);
        assert_eq!(release_digest(&release(RELEASE_UPLOADER, &url, digest), name, &url), None);
        assert_eq!(release_digest(&release(RELEASE_UPLOADER, &url, "sha256:abc"), name, &url), None);
        assert_eq!(release_digest(&accepted, "MustelaService-v1.2.1-x86_64.tar.gz", &url), None);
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
