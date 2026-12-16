//! Validate Riseup PEM credentials before the service saves or uses them.
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use std::time::{Duration, SystemTime};
use x509_cert::der::Decode;

/// The first certificate in `bytes`, if it stays valid for at least seven more days.
fn current_certificate(bytes: &[u8]) -> Result<CertificateDer<'static>, String> {
    const INVALID: &str = "Invalid Riseup certificate.";
    let cert = CertificateDer::pem_slice_iter(bytes).next().ok_or(INVALID)?.map_err(|_| INVALID)?;
    let parsed = x509_cert::Certificate::from_der(&cert).map_err(|_| INVALID)?;
    let expires = SystemTime::UNIX_EPOCH + parsed.tbs_certificate().validity().not_after.to_unix_duration();
    if expires < SystemTime::now() + Duration::from_secs(7 * 86_400) {
        return Err("Riseup certificate expires within seven days.".into());
    }
    Ok(cert)
}

pub(crate) fn validate_ca(bytes: &[u8]) -> Result<(), String> {
    current_certificate(bytes).map(drop)
}

pub(crate) fn validate_client(bytes: &[u8]) -> Result<(), String> {
    // The issuing CA can differ from the server CA. Check the key pair here,
    // then let the provider validate the client certificate in the handshake.
    let cert = current_certificate(bytes)?;
    let key = PrivateKeyDer::from_pem_slice(bytes).map_err(|_| "Invalid Riseup private key.")?;
    let key = any_supported_type(&key).map_err(|_| "Invalid Riseup private key.")?;
    CertifiedKey::new(vec![cert], key).keys_match()
        .map_err(|_| "Riseup certificate and private key do not match.".into())
}

#[cfg(all(test, unix))]
mod tests {
    use std::process::Command;

    /// A self-signed certificate and its key from the openssl command, as one PEM.
    fn credential(key: &[&str], days: &str, traditional: bool) -> Vec<u8> {
        let dir = std::env::temp_dir().join(format!("mustela-pem-{}-{}", std::process::id(), key.join("-").replace(':', "")));
        std::fs::create_dir_all(&dir).unwrap();
        let (key_path, cert_path) = (dir.join("key.pem"), dir.join("cert.pem"));
        let status = Command::new("openssl").args(["req", "-x509", "-noenc", "-subj", "/CN=test", "-days", days])
            .args(key).arg("-keyout").arg(&key_path).arg("-out").arg(&cert_path).output().unwrap().status;
        assert!(status.success());
        if traditional {
            // Riseup has served RSA keys in the PKCS #1 form.
            let output = Command::new("openssl").args(["pkey", "-traditional", "-in"]).arg(&key_path).output().unwrap();
            assert!(output.status.success() && output.stdout.starts_with(b"-----BEGIN RSA PRIVATE KEY-----"));
            std::fs::write(&key_path, output.stdout).unwrap();
        }
        let mut pem = std::fs::read(&key_path).unwrap();
        pem.extend(std::fs::read(&cert_path).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
        pem
    }

    #[test]
    fn accepts_the_key_types_riseup_issues() {
        for (key, traditional) in [(&["-newkey", "rsa:2048"][..], true), (&["-newkey", "ed25519"][..], false),
            (&["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"][..], false)] {
            let pem = credential(key, "30", traditional);
            super::validate_client(&pem).unwrap();
            super::validate_ca(&pem).unwrap();
        }
        assert!(super::validate_ca(&credential(&["-newkey", "ed25519"], "3", false)).is_err());
        assert!(super::validate_ca(b"not a certificate").is_err());
    }
}
