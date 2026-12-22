//! VPN Gate on Android. The server list, its checks, the server choice and
//! the failure memory are the desktop's own code (core/src/vpngate.rs); this
//! module only connects a listed server through OpenVPN 3 in the app, as
//! core/src/vpngate_connect.rs does through the desktop's service.
use crate::masque_entry::{self, Entry};
use crate::vpngate::{answering, nearest, parse_summary, remember_failure, servers, service_profile, to_try, valid_region, ANSWER_WAIT, BUDGET, RESOURCE, SERVER_WAIT};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

pub(crate) use crate::openvpn::Connected;

/// How long a connected server gets to show that it forwards traffic.
const EGRESS_WAIT: Duration = Duration::from_secs(5);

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
    let mut listed = nearest(servers()?, region, protocol)?;
    let answered = if entry.is_some() {
        // Asking them all at once would go straight from the phone and show them the address
        // the entry layer hides, so each is asked through it in turn. UDP avoids TCP over TCP.
        listed.sort_by_key(|server| server.tcp);
        listed
    } else { answering(listed)? };
    let started = Instant::now();
    let mut last = String::new();
    for server in to_try(answered) {
        crate::attempt::check()?;
        if started.elapsed() >= BUDGET { break; }
        let attempt = service_profile(server.ip).and_then(|(endpoint, tcp, body)| {
            let address = match entry {
                Some(entry) => {
                    let asked = entry.relay(endpoint, tcp)?;
                    // A second try covers a lost packet.
                    if !(0..2).any(|_| crate::auto::udp_probe::openvpn_now(asked, tcp, ANSWER_WAIT).is_some()) { return Err("did not answer".into()); }
                    // A fresh relay for OpenVPN's own connection.
                    entry.relay(endpoint, tcp)?
                }
                None => endpoint.into(),
            };
            let mut session = crate::openvpn::start(&profile(&body, tcp, address, entry.is_some()), mode, guard, SERVER_WAIT)?;
            if let Some(entry) = entry {
                crate::openvpn::connected_through(server.ip);
                crate::log::info(&format!("OpenVPN {} setup: {}.", server.protocol(), entry.carried()));
                session.server = Some(server.ip);
            }
            // A volunteer server can finish the handshake and forward nothing. No long
            // wait or retry, which took 13 to 18 s a server: the next one is ready.
            // Through MASQUE every round trip is longer.
            if let Err(error) = crate::egress::trace_within(if entry.is_some() { EGRESS_WAIT * 2 } else { EGRESS_WAIT }) {
                crate::openvpn::stop();
                let carried = entry.map(|entry| format!("; {}", entry.carried())).unwrap_or_default();
                return Err(format!("forwards no traffic ({error}{carried})"));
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
    Err(format!("Every VPN Gate server that answered refused or failed; they are often full, so try again. Last error: {last}"))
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
