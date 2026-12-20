//! VPN Gate on Android. The server list, its checks, the server choice and
//! the failure memory are the desktop's own code (core/src/vpngate.rs); this
//! module only connects a listed server through OpenVPN 3 in the app, as
//! core/src/vpngate_connect.rs does through the desktop's service.
use crate::vpngate::{candidates, parse_summary, remember_failure, servers, service_profile, valid_region, BUDGET, RESOURCE};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Instant;

pub(crate) struct Connected {
    pub(crate) session: crate::openvpn::Session,
    pub(crate) message: String,
}

/// The OpenVPN 3 profile for a listed server: the desktop's checked
/// directives (`body`), Android's tun builder and no IPv6.
fn profile(body: &str, tcp: bool, endpoint: SocketAddr) -> String {
    format!("client\ndev tun\nnobind\nredirect-gateway def1\nblock-ipv6\n{body}{}",
        crate::openvpn_profile::remotes(if tcp { "tcp" } else { "udp" }, &[endpoint]))
}

pub(crate) fn connect(region: &str, protocol: &str, mode: &str, guard: bool) -> Result<Connected, String> {
    if !valid_region(region) || !matches!(protocol, "auto" | "udp" | "tcp") {
        return Err("Choose a VPN Gate region and protocol.".into());
    }
    let list = candidates(servers()?, region, protocol, crate::fastest::can_probe(false));
    if list.is_empty() { return Err("VPN Gate lists no servers in that region right now. Choose another region.".into()); }
    let started = Instant::now();
    let mut last = String::new();
    for server in list {
        crate::attempt::check()?;
        if started.elapsed() >= BUDGET { break; }
        let attempt = service_profile(server.ip).and_then(|(endpoint, tcp, body)| {
            let session = crate::openvpn::start(&profile(&body, tcp, endpoint.into()), mode, guard)?;
            // A volunteer server can finish the handshake and forward nothing.
            if let Err(error) = crate::egress::trace_with_retry() {
                crate::openvpn::stop();
                return Err(format!("forwards no traffic ({error})"));
            }
            Ok(session)
        });
        match attempt {
            Ok(session) => return Ok(Connected { session, message: format!(
                "VPN activated. Connected to a community-run VPN Gate server in {} ({}). \
                 Its operator can see traffic that is not encrypted end to end.", server.country_name, server.ip) }),
            Err(error) => {
                if error == crate::attempt::CANCELLED { return Err(error); }
                crate::log::warn(&format!("VPN Gate server {} failed: {error}", server.ip));
                remember_failure(server.ip);
                last = error;
            }
        }
    }
    Err(format!("No VPN Gate server in that region answered. Last error: {last}"))
}

/// The connected server's country, from the list the app last read.
pub(crate) fn location(ip: Ipv4Addr) -> Option<String> {
    let text = crate::control::read_service_data(RESOURCE).ok()?;
    parse_summary(&text).into_iter().find(|server| server.ip == ip).map(|server| server.country_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_pins_the_listed_server_and_blocks_ipv6() {
        let text = profile("cipher AES-128-CBC\n", true, "219.100.37.1:443".parse().unwrap());
        assert!(text.starts_with("client\ndev tun\n") && text.contains("block-ipv6\ncipher AES-128-CBC\n"));
        assert!(text.ends_with("remote 219.100.37.1 443 tcp-client\n"));
    }
}
