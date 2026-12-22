//! Parts of an OpenVPN 3 profile that the desktop service (openvpn.rs) and
//! the Android app (android/native/src/riseup.rs) write alike.
use std::net::SocketAddr;
use std::path::Path;

/// The `<ca>`, `<cert>` and `<key>` blocks of an OpenVPN profile, from the
/// credentials saved in `dir`.
pub(crate) fn riseup_credentials(dir: &Path) -> Result<String, String> {
    use crate::riseup_servers::directory::pem_blocks;
    let ca = pem_blocks(&crate::riseup_servers::state::read_credential(&dir.join("ca.pem"))?, &["CERTIFICATE"])?;
    let client = crate::riseup_servers::state::read_credential(&dir.join("client.pem"))?;
    let key = pem_blocks(&client, &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"])?;
    let cert = pem_blocks(&client, &["CERTIFICATE"])?;
    Ok(format!("remote-cert-tls server\ntls-version-min 1.2\n<ca>\n{ca}</ca>\n<cert>\n{cert}</cert>\n<key>\n{key}</key>\n"))
}

/// The `remote` lines of an OpenVPN profile, with the time each gets to
/// answer before the next is tried.
pub(crate) fn remotes(protocol: &str, endpoints: &[SocketAddr]) -> String {
    let mut text = String::from(if protocol == "udp" { "server-poll-timeout 5\n" } else { "server-poll-timeout 8\n" });
    let transport = if protocol == "udp" { "udp4" } else { "tcp-client" };
    for endpoint in endpoints {
        text.push_str(&format!("remote {} {} {transport}\n", endpoint.ip(), endpoint.port()));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn remotes_list_every_endpoint_with_its_poll_time() {
        let list: [SocketAddr; 2] = ["198.51.100.4:443".parse().unwrap(), "198.51.100.5:80".parse().unwrap()];
        assert_eq!(remotes("tcp", &list), "server-poll-timeout 8\nremote 198.51.100.4 443 tcp-client\nremote 198.51.100.5 80 tcp-client\n");
        assert_eq!(remotes("udp", &list[..1]), "server-poll-timeout 5\nremote 198.51.100.4 443 udp4\n");
    }
    #[test]
    fn profile_credentials_hold_each_block() {
        let dir = std::env::temp_dir().join(format!("mustela-openvpn-profile-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("ca.pem"), "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n").unwrap();
        fs::write(dir.join("client.pem"), "-----BEGIN PRIVATE KEY-----\nREVG\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nR0hJ\n-----END CERTIFICATE-----\n").unwrap();
        let text = riseup_credentials(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert!(text.starts_with("remote-cert-tls server\ntls-version-min 1.2\n<ca>\n-----BEGIN CERTIFICATE-----\nQUJD\n"));
        assert!(text.contains("<key>\n-----BEGIN PRIVATE KEY-----\nREVG\n") && text.contains("<cert>\n-----BEGIN CERTIFICATE-----\nR0hJ\n"));
    }
}
