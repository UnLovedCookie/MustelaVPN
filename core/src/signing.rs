//! Release signatures. The private key is kept off GitHub, so a release that someone else publishes there
//! is refused. `core/examples/release-sign.rs` makes keys and signs; the updater (`update.rs`) checks.
use base64::{engine::general_purpose::STANDARD, Engine};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};

/// The release asset with one `<file name> <signature>` line per signed file.
pub const ASSET: &str = "SIGNATURES";

/// The public keys that may sign releases: the one in use, then a spare kept offline for when it is lost.
const KEYS: &[&str] = &["h9+GzG4+Th5pMyJi+gduYGbkgee/BUb6r+xVoEj0CR4=", "juz2lGGlGSJxfc+2HmkM89HlqH+TS18NEPV3rFd0w58="];

/// What is signed. File names carry the version, so an old file cannot pass as a new release.
fn message(name: &str, sha256: &str) -> Vec<u8> {
    format!("Mustela VPN release\n{name}\n{}\n", sha256.to_ascii_lowercase()).into_bytes()
}

/// Checks that `signatures`, the text of `ASSET`, signs the file `name` with this digest.
pub fn verify(signatures: &str, name: &str, sha256: &str) -> Result<(), String> { verify_with(KEYS, signatures, name, sha256) }

fn verify_with(keys: &[&str], signatures: &str, name: &str, sha256: &str) -> Result<(), String> {
    let message = message(name, sha256);
    let valid = signatures.lines().filter_map(|line| line.split_once(' ')).filter(|(file, _)| *file == name)
        .filter_map(|(_, signature)| STANDARD.decode(signature.trim()).ok())
        .any(|signature| keys.iter().filter_map(|key| STANDARD.decode(key).ok())
            .any(|key| UnparsedPublicKey::new(&ED25519, key).verify(&message, &signature).is_ok()));
    if valid { Ok(()) } else { Err("The release has no valid Mustela VPN signature, so it was not installed.".into()) }
}

/// A new private key (PKCS #8).
pub fn generate() -> Result<Vec<u8>, String> {
    Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).map(|key| key.as_ref().to_vec())
        .map_err(|_| "Could not generate a key.".into())
}

/// The line of `KEYS` for a private key.
pub fn public_key(private: &[u8]) -> Result<String, String> { Ok(STANDARD.encode(pair(private)?.public_key())) }

/// The line of `ASSET` for one file.
pub fn sign(private: &[u8], name: &str, sha256: &str) -> Result<String, String> {
    Ok(format!("{name} {}", STANDARD.encode(pair(private)?.sign(&message(name, sha256)))))
}

fn pair(private: &[u8]) -> Result<Ed25519KeyPair, String> {
    Ed25519KeyPair::from_pkcs8(private).map_err(|_| "This is not a release signing key.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_the_signed_file_from_a_known_key() {
        let (key, spare, other) = (generate().unwrap(), generate().unwrap(), generate().unwrap());
        let public = [public_key(&key).unwrap(), public_key(&spare).unwrap()];
        let keys = public.each_ref().map(String::as_str);
        let (name, digest) = ("MustelaVPN-v1.2.0-linux-x64.tar.gz", "ab".repeat(32));
        let signed = |key: &[u8]| format!("other.txt AAAA\n{}\n", sign(key, name, &digest).unwrap());
        assert!(verify_with(&keys, &signed(&key), name, &digest).is_ok());
        assert!(verify_with(&keys, &signed(&key), name, &digest.to_uppercase()).is_ok());
        assert!(verify_with(&keys, &signed(&spare), name, &digest).is_ok());
        assert!(verify_with(&keys, &signed(&other), name, &digest).is_err());
        assert!(verify_with(&keys, &signed(&key), name, &"cd".repeat(32)).is_err());
        // An old release's signature moved to a newer file name.
        let renamed = signed(&key).replace("v1.2.0", "v9.0.0");
        assert!(verify_with(&keys, &renamed, "MustelaVPN-v9.0.0-linux-x64.tar.gz", &digest).is_err());
        assert!(verify_with(&keys, "", name, &digest).is_err());
        assert!(verify_with(&[], &signed(&key), name, &digest).is_err());
    }

    #[test]
    fn the_built_in_keys_are_valid() {
        for key in KEYS { assert_eq!(STANDARD.decode(key).unwrap().len(), 32); }
        // The first signed release, checked as the updater does.
        let line = "MustelaVPN-v1.15.0-x86_64.AppImage zI//p/+0rAk6qji1/yEwme6Yo+jvVrvNi3xcg8wSg+IREiRtJHq73gLVXDzm6odtABSas3nPFEmBCIO2D5kwCQ==";
        assert!(verify(line, "MustelaVPN-v1.15.0-x86_64.AppImage", "e75a7d784def29f6fb37978297fb1045a265b01690813c8123f28f94d630906d").is_ok());
    }
}
