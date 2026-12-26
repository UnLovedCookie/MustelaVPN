//! Riseup gateway choice, credentials and OpenVPN profile, as on the desktop.
//!
//! Gateway parsing, ordering and the DNS verdicts that steer encrypted DNS
//! away from exits where Quad9 refuses lookups are the desktop's own code
//! (riseup_servers/directory.rs); this module adds the Android storage and pings.
use crate::riseup_servers::directory::{gateways, valid_region, Gateway};
use crate::riseup_servers::state;
use std::net::SocketAddr;

const CREDENTIALS: &str = "/usr/local/mustela/state/riseup";
/// Gateway timings belong to the network they were measured on.
pub(crate) fn network_changed() { crate::auto::fastest::forget(); }

/// Fetches Riseup's CA and client certificate as the desktop service does
/// (riseup_servers/state.rs).
pub(crate) fn prepare_credentials() -> Result<std::path::PathBuf, String> {
    let dir = crate::sys::path(CREDENTIALS);
    crate::user::private_dir(&dir)?;
    state::prepare_credentials(&dir, crate::control_http::control_get)?;
    Ok(dir)
}

fn fetch_directory() -> Result<String, String> { crate::control_http::control_get("riseup-gateways") }

/// Riseup's gateway directory, cached as on the desktop (riseup_servers/state.rs).
pub(crate) fn directory() -> Result<String, String> { state::directory(&fetch_directory, fetch_directory) }

/// Automatic's view of Riseup (core/src/auto/): its fastest gateway and its countries.
pub(crate) fn fastest(country: &str, protocol: &str, probe: bool)
    -> Result<Option<(crate::auto::fastest::Best, String, String, SocketAddr)>, String> {
    state::fastest(&directory()?, country, protocol, probe)
}
pub(crate) fn countries() -> Result<Vec<String>, String> { state::countries(&directory()?) }

pub(crate) fn regions(protocol: &str) -> Result<String, String> {
    if !matches!(protocol, "udp" | "tcp") { return Err("Unknown Riseup protocol.".into()); }
    state::regions(&directory()?, protocol)
}

/// Gateways for `region`, fastest first, timed as on the desktop
/// (auto/fastest.rs) from sockets protected from the VPN.
fn ranked(region: &str, protocol: &str) -> Result<Vec<(Gateway, Option<f64>)>, String> {
    let text = directory()?;
    let list = gateways(&text, region, protocol)?;
    if list.is_empty() { return Err("No Riseup gateways available".into()); }
    let tcp = if protocol == "tcp" { list.clone() } else { gateways(&text, region, "tcp").unwrap_or_default() };
    Ok(state::rank(list, &tcp, crate::auto::fastest::can_probe(false)))
}

pub(crate) use state::{forget_tried, record_dns, remember_gateway};
pub(crate) fn location(gateway: std::net::Ipv4Addr) -> Option<(String, String)> { state::location(&directory().ok()?, gateway) }

/// The OpenVPN 3 profile: the desktop's parts (openvpn_profile.rs), with
/// Android's tun builder and IPv6 blocked, as OpenVPN tunnels here carry none.
fn profile(credentials: &std::path::Path, protocol: &str, endpoints: &[SocketAddr]) -> Result<String, String> {
    Ok(format!("client\ndev tun\nnobind\nredirect-gateway def1\nblock-ipv6\n{}{}",
        crate::openvpn_profile::riseup_credentials(credentials)?, crate::openvpn_profile::remotes(protocol, endpoints)))
}

pub(crate) use crate::openvpn::Connected;

pub(crate) fn connect(region: &str, protocol: &str, mode: &str) -> Result<Connected, String> {
    if !valid_region(region) || !matches!(protocol, "udp" | "tcp") {
        return Err("Choose a supported Riseup region and protocol.".into());
    }
    let source = crate::attempt::source();
    let (credentials, mut ranked) = std::thread::scope(|scope| {
        let credentials = scope.spawn(|| crate::attempt::scoped(source, prepare_credentials));
        let list = ranked(region, protocol);
        let credentials = credentials.join().map_err(|_| "Credential preparation failed".to_string())?;
        Ok::<_, String>((credentials?, list?))
    })?;
    crate::attempt::check()?;
    let endpoints = state::endpoints(&mut ranked, region, protocol, mode, crate::kill_switch::armed());
    if endpoints.is_empty() { return Err("No Riseup gateways available".into()); }
    let session = crate::openvpn::start(&profile(&credentials, protocol, &endpoints)?, mode, std::time::Duration::from_secs(30))?;
    let gateway = session.server.and_then(|ip| ranked.iter().find(|(gateway, _)| gateway.ip == ip)
        .map(|(gateway, _)| (ip, gateway.host.clone())));
    let message = gateway.as_ref().map_or_else(|| "VPN activated.".to_owned(),
        |(ip, host)| format!("VPN activated. Connected to {host} ({ip})."));
    Ok(Connected { session, protocol: if protocol == "tcp" { "tcp" } else { "udp" }, message })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn profile_blocks_ipv6_and_lists_every_remote() {
        let dir = std::env::temp_dir().join(format!("mustela-riseup-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("ca.pem"), "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n").unwrap();
        fs::write(dir.join("client.pem"), "-----BEGIN PRIVATE KEY-----\nREVG\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nR0hJ\n-----END CERTIFICATE-----\n").unwrap();
        let text = profile(&dir, "tcp", &["198.51.100.4:443".parse().unwrap(), "198.51.100.5:80".parse().unwrap()]).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert!(text.contains("block-ipv6\n") && text.contains("dev tun\n") && text.contains("server-poll-timeout 8\n"));
        assert!(text.contains("remote 198.51.100.4 443 tcp-client\nremote 198.51.100.5 80 tcp-client\n"));
        assert!(text.contains("<key>\n-----BEGIN PRIVATE KEY-----\nREVG\n"));
    }
}
