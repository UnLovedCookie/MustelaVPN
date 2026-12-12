//! Downloads release assets from the configured repository and verifies the
//! digest published by GitHub before making them available to the desktop.
use crate::{json, kill_switch, sys};
use std::{fs, path::PathBuf, sync::Mutex};
#[cfg(unix)]
use std::path::Path;

const CACHE: &str = "/run/mustela-updates";
static DOWNLOAD: Mutex<()> = Mutex::new(());

fn valid_tag(tag: &str) -> bool {
    tag.strip_prefix('v').is_some_and(|version| {
        let parts: Vec<_> = version.split('.').collect();
        parts.len() == 3 && parts.iter().all(|part|
            !part.is_empty() && part.len() <= 9 && part.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

fn asset_name(tag: &str, kind: &str) -> Result<String, String> {
    if !valid_tag(tag) { return Err("Invalid Mustela VPN release version.".into()); }
    match kind {
        #[cfg(unix)]
        "service" => Ok(format!("MustelaService-{tag}-x86_64.tar.gz")),
        #[cfg(unix)]
        "appimage" => Ok(format!("MustelaVPN-{tag}-x86_64.AppImage")),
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

pub(crate) fn stage(request: &str) -> Result<PathBuf, String> {
    let _download = DOWNLOAD.try_lock().map_err(|_| "An update download is already running.")?;
    let (kind, tag) = request.split_once(' ').ok_or("Missing release package.")?;
    let name = asset_name(tag, kind)?;
    let repo = repository();
    let metadata = crate::control_http::request_via("api.github.com", &format!("/repos/{repo}/releases/tags/{tag}"),
        http::Method::GET, &[("user-agent", "Mustela VPN")], "", true)?;
    if metadata.status != 200 {
        return Err(format!("GitHub returned HTTP {} for Mustela VPN {tag}.", metadata.status));
    }
    let release = json::parse(&metadata.body)?;
    let url = format!("https://github.com/{repo}/releases/download/{tag}/{name}");
    let digest = release.get("assets").and_then(json::Json::array).unwrap_or_default().iter()
        .find(|asset| asset.get("name").and_then(json::Json::text) == Some(name.as_str()) &&
            asset.get("browser_download_url").and_then(json::Json::text) == Some(url.as_str()))
        .and_then(|asset| asset.get("digest")).and_then(json::Json::text)
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .filter(|digest| digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or("The release package or checksum is missing.")?;

    let cache = sys::path(CACHE);
    fs::create_dir_all(&cache).map_err(|error| error.to_string())?;
    let path = cache.join(name);
    if path.is_file() && sha256_file(&path)?.eq_ignore_ascii_case(digest) { return Ok(path); }

    struct Partial(PathBuf);
    impl Drop for Partial {
        fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
    }
    let partial = Partial(cache.join(format!(".{}", sys::random_uuid()?)));
    let mut file = sys::create_private_file(&partial.0).map_err(|error| error.to_string())?;
    crate::control_http::download(&url, &mut file, 150_000_000)?;
    drop(file);
    if !sha256_file(&partial.0)?.eq_ignore_ascii_case(digest) {
        return Err("The release download did not match its SHA-256 digest.".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&partial.0, fs::Permissions::from_mode(0o644)).map_err(|error| error.to_string())?;
    }
    fs::rename(&partial.0, &path).map_err(|error| error.to_string())?;
    Ok(path)
}

pub(crate) fn download(tag: &str, kind: &str) -> Result<PathBuf, String> {
    let name = asset_name(tag, kind)?;
    let path = PathBuf::from(kill_switch::read_service_data(&format!("release-download {kind} {tag}"))?);
    if path != sys::path(CACHE).join(name) { return Err("Unexpected update cache path.".into()); }
    Ok(path)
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
}
