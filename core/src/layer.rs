//! Layered VPN: one VPN connection carried inside another.
//!
//! The entry layer is a WireGuard tunnel (Cloudflare WARP or Proton VPN) on
//! its own adapter. It routes only the addresses of the exit VPN's servers,
//! so the exit provider (Riseup or VPN Gate) sees the entry provider's
//! address instead of the user's, and the entry provider sees only
//! encrypted OpenVPN traffic. The exit takes the default route as usual.
//!
//! A connection's settings name the entry layer with a prefix:
//! `warp>auto/udp/default` connects Riseup's automatic region through WARP.
use crate::wireguard::Provider;
use std::net::{IpAddr, SocketAddr};

/// Splits an optional `<entry>>` prefix from a connection's settings.
pub(crate) fn split(value: &str) -> Result<(Option<Provider>, &str), String> {
    match value.split_once('>') {
        None => Ok((None, value)),
        Some((entry, rest)) => {
            let provider = Provider::from_id(entry).ok_or("Choose Cloudflare WARP or Proton VPN as the entry layer.")?;
            Ok((Some(provider), rest))
        }
    }
}

/// Providers that can run inside an entry layer: those using OpenVPN.
pub(crate) fn exit_supported(provider: &str) -> bool { matches!(provider, "riseup" | "vpngate") }

/// Arms the kill switch for the exit's servers, or, in a layered connection,
/// for the entry layer's server and both adapters.
pub(crate) fn firewall(entry: Option<Provider>, protocol: &str, endpoints: &[SocketAddr], guard: bool) -> Result<(), String> {
    match entry {
        None => crate::kill_switch::prepare(crate::TUNNEL, protocol, endpoints, guard),
        Some(provider) => crate::kill_switch::prepare(crate::TUNNEL, "layer", &crate::wireguard::service_endpoints(provider)?, guard),
    }
}

/// Starts the entry layer for the exit servers at `exits`. Does nothing
/// for a direct connection.
pub(crate) fn open(entry: Option<Provider>, exits: &[SocketAddr], guard: bool) -> Result<(), String> {
    let Some(provider) = entry else { return Ok(()); };
    let mut addresses: Vec<String> = Vec::new();
    for exit in exits {
        let IpAddr::V4(ip) = exit.ip() else { continue; };
        let text = ip.to_string();
        if !addresses.contains(&text) { addresses.push(text); }
    }
    if addresses.is_empty() { return Err("The exit VPN has no IPv4 server to reach through the entry layer.".into()); }
    firewall(entry, "", &[], guard)?;
    if let Err(error) = crate::kill_switch::request(&format!("wireguard-layer {} {}", provider.id(), addresses.join(","))) {
        crate::kill_switch::after_disconnect()?;
        return Err(format!("Could not start the {} entry layer: {error}", title(provider)));
    }
    Ok(())
}

/// Stops an entry layer left without its exit, as after a failed connect.
pub(crate) fn close() {
    if crate::gota::layered() && crate::openvpn::active().is_none() {
        if let Err(error) = crate::kill_switch::request("wireguard-stop") {
            crate::diagnostic("WARN", &format!("Could not stop the entry layer: {error}"));
        }
    }
}

pub(crate) fn title(provider: Provider) -> &'static str {
    match provider { Provider::Warp => "Cloudflare WARP", Provider::Proton => "Proton VPN" }
}

/// The entry layer's provider while a layered connection runs.
pub(crate) fn active_entry() -> Option<Provider> {
    crate::gota::layered().then(crate::gota::active).flatten().map(|(provider, _, _)| provider)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn settings_name_the_entry_layer_with_a_prefix() {
        assert!(matches!(split("warp>auto/udp/default"), Ok((Some(Provider::Warp), "auto/udp/default"))));
        assert!(matches!(split("proton>jp/udp/default/guard"), Ok((Some(Provider::Proton), "jp/udp/default/guard"))));
        assert!(matches!(split("auto/udp/default"), Ok((None, "auto/udp/default"))));
        assert!(split("riseup>auto/udp").is_err());
        assert!(exit_supported("vpngate") && exit_supported("riseup") && !exit_supported("warp"));
    }
}
