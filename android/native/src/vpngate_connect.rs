//! VPN Gate on Android. The server list, its checks, the server choice and
//! the failure memory are the desktop's own code (core/src/vpngate.rs); this
//! module only connects a listed server through OpenVPN 3 in the app, as
//! core/src/vpngate_connect.rs does through the desktop's service.
use crate::vpngate::{candidates, parse_summary, remember_failure, servers, service_profile, valid_region, BUDGET, RESOURCE, SERVER_WAIT};
use crate::masque_entry::{self, Entry};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Instant;

pub(crate) use crate::openvpn::Connected;

/// The OpenVPN 3 profile for a listed server: the desktop's checked
/// directives (`body`), Android's tun builder and no IPv6. A `layered` session's
/// packets must fit the entry tunnel.
fn profile(body: &str, tcp: bool, endpoint: SocketAddr, layered: bool) -> String {
    let mtu = if layered { format!("tun-mtu {}\npull-filter ignore \"tun-mtu\"\n", masque_entry::MTU) } else { String::new() };
    format!("client\ndev tun\nnobind\nredirect-gateway def1\nblock-ipv6\n{mtu}{body}{}",
        crate::openvpn_profile::remotes(if tcp { "tcp" } else { "udp" }, &[endpoint]))
}

/// Connects to a server in `region`, through `entry` when there is one.
pub(crate) fn connect(region: &str, protocol: &str, mode: &str, guard: bool, entry: Option<&Entry>) -> Result<Connected, String> {
    if !valid_region(region) || !matches!(protocol, "auto" | "udp" | "tcp") {
        return Err("Choose a VPN Gate region and protocol.".into());
    }
    // Timing the servers would show them the address the entry layer hides.
    let mut list = candidates(servers()?, region, protocol, crate::auto::fastest::can_probe(entry.is_some()));
    // Inside MASQUE, UDP avoids TCP over TCP.
    if entry.is_some() { list.sort_by_key(|server| server.tcp); }
    if list.is_empty() { return Err("VPN Gate lists no servers in that region right now. Choose another region.".into()); }
    let started = Instant::now();
    let mut last = String::new();
    for server in list {
        crate::attempt::check()?;
        if started.elapsed() >= BUDGET { break; }
        let attempt = service_profile(server.ip).and_then(|(endpoint, tcp, body)| {
            let address = entry.map_or(Ok(endpoint.into()), |entry| entry.relay(endpoint, tcp))?;
            let mut session = crate::openvpn::start(&profile(&body, tcp, address, entry.is_some()), mode, guard, SERVER_WAIT)?;
            if entry.is_some() {
                crate::openvpn::connected_through(server.ip);
                session.server = Some(server.ip);
            }
            // A volunteer server can finish the handshake and forward nothing.
            if let Err(error) = crate::egress::trace_with_retry() {
                crate::openvpn::stop();
                return Err(format!("forwards no traffic ({error})"));
            }
            Ok(session)
        });
        match attempt {
            Ok(session) => return Ok(Connected { session, message: format!(
                "VPN activated. Connected{} to a community-run VPN Gate server in {} ({}). \
                 Its operator can see traffic that is not encrypted end to end.", if entry.is_some() { " through Cloudflare WARP (MASQUE)" } else { "" }, server.country_name, server.ip) }),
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
        let text = profile("cipher AES-128-CBC\n", true, "219.100.37.1:443".parse().unwrap(), false);
        assert!(text.starts_with("client\ndev tun\n") && text.contains("block-ipv6\ncipher AES-128-CBC\n"));
        assert!(text.ends_with("remote 219.100.37.1 443 tcp-client\n"));
        assert!(profile("", false, "127.0.0.1:4000".parse().unwrap(), true).contains("\ntun-mtu 1148\n"));
    }
}
