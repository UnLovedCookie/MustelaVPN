//! VPN Gate on the desktop: connecting through the service's OpenVPN client,
//! and the status of that connection. The list, its checks and the server
//! choice are in vpngate.rs, which the Android app shares.
use crate::vpngate::{candidates, parse_summary, remember_failure, servers, valid_region, Server, BUDGET, RESOURCE};
use crate::{user, Runner, State};
use std::net::SocketAddr;

pub(crate) fn connect<R: Runner + Sync>(_: &R, region: &str, protocol: &str, mode: Option<&str>, guard: bool,
    entry: Option<crate::layer::Entry>) -> Result<(String, String), String> {
    if !valid_region(region) { return Err("Choose a VPN Gate region.".into()); }
    let _lock = user::lock()?;
    let list = candidates(servers()?, region, protocol, crate::fastest::can_probe(entry.is_some()));
    if list.is_empty() { return Err("VPN Gate lists no servers in that region right now. Choose another region.".into()); }
    let mode = mode.unwrap_or("default");
    let exits: Vec<SocketAddr> = list.iter().map(Server::endpoint).collect();
    crate::layer::open(entry, "vpngate", &exits, guard)?;
    let mut last = String::new();
    let started = std::time::Instant::now();
    for server in list {
        if let Err(error) = crate::attempt::check() { crate::layer::close(); return Err(error); }
        if started.elapsed() >= BUDGET { break; }
        let attempt = crate::layer::firewall(entry, "vpngate", server.protocol(), &[server.endpoint()], guard)
            .and_then(|()| crate::control::request(&format!("openvpn-vpngate {mode} {}", server.ip)));
        match attempt {
            Ok(()) => {
                let (uuid, _) = crate::openvpn::active().ok_or("OpenVPN stopped during activation.")?;
                let through = entry.map(|entry| format!(" through {}", entry.title())).unwrap_or_default();
                return Ok((format!("VPN activated. Connected{through} to a community-run VPN Gate server in {} ({}). \
                    Its operator can see traffic that is not encrypted end to end.", server.country_name, server.ip), uuid));
            }
            Err(error) => {
                let cancelled = error == crate::attempt::CANCELLED;
                if cancelled || entry.is_none() { crate::kill_switch::after_disconnect()?; }
                if cancelled { crate::layer::close(); return Err(error); }
                crate::diagnostic("WARN", &format!("VPN Gate server {} failed: {error}", server.ip));
                remember_failure(server.ip);
                last = error;
            }
        }
    }
    crate::layer::close();
    crate::kill_switch::after_disconnect()?;
    Err(format!("No VPN Gate server in that region answered. Last error: {last}"))
}

pub(crate) fn status() -> (State, String) {
    if crate::openvpn::provider().as_deref() != Some("vpngate") { return (State::Disconnected, "Ready".into()); }
    match crate::openvpn::active() {
        Some((uuid, _)) if crate::ipv6::confirmed(&uuid) && crate::tunnel_has_ipv4_route(&crate::System, crate::TUNNEL) =>
            (State::Connected, "OpenVPN · community-run server".into()),
        Some(_) => (State::Connecting, "Waiting for the OpenVPN route.".into()),
        None => (State::Disconnected, "Ready".into()),
    }
}

/// The connected server's country, from the list the service last read.
pub(crate) fn location() -> Option<String> {
    let (uuid, _) = crate::openvpn::active()?;
    let ip = crate::openvpn::connected_gateway(&uuid)?;
    let text = crate::control::read_service_data(RESOURCE).ok()?;
    parse_summary(&text).into_iter().find(|server| server.ip == ip).map(|server| server.country_name)
}

