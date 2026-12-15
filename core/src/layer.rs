//! Layered VPN: one VPN connection carried inside another.
//!
//! The entry layer runs on its own adapter and routes only the addresses of
//! the exit VPN's servers, so the exit provider sees the entry provider's
//! address instead of the user's, and the entry provider sees only the exit
//! VPN's encrypted traffic. The exit takes the default route as usual.
//!
//! The desktop offers Cloudflare WARP over MASQUE and Proton Stealth (a Proton
//! guest WireGuard tunnel over TLS) as the entry ("Route through"). A
//! WireGuard entry (WARP or Proton) is still understood, for settings written
//! by earlier versions.
//!
//! A connection's settings name the entry layer with a prefix:
//! `masque>auto/udp/default` connects Riseup's automatic region through
//! WARP MASQUE.
use crate::wireguard::Provider;
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Entry {
    /// Cloudflare WARP over MASQUE (HTTP/3 CONNECT-IP).
    Masque,
    /// A Proton guest WireGuard tunnel over TLS (Proton Stealth).
    Stealth,
    /// A WireGuard tunnel, from settings written by earlier versions.
    Wireguard(Provider),
}

impl Entry {
    pub(crate) fn id(self) -> &'static str {
        match self { Self::Masque => "masque", Self::Stealth => "stealth", Self::Wireguard(provider) => provider.id() }
    }
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Masque => "Cloudflare WARP (MASQUE)",
            Self::Stealth => "Proton Stealth",
            Self::Wireguard(Provider::Warp) => "Cloudflare WARP",
            Self::Wireguard(Provider::Proton) => "Proton VPN",
        }
    }
}

/// Splits an optional `<entry>>` prefix from a connection's settings.
pub(crate) fn split(value: &str) -> Result<(Option<Entry>, &str), String> {
    match value.split_once('>') {
        None => Ok((None, value)),
        Some(("masque", rest)) => Ok((Some(Entry::Masque), rest)),
        Some(("stealth", rest)) => Ok((Some(Entry::Stealth), rest)),
        Some((entry, rest)) => {
            let provider = Provider::from_id(entry).ok_or("Choose Warp MASQUE or Proton Stealth as the entry layer.")?;
            Ok((Some(Entry::Wireguard(provider)), rest))
        }
    }
}

/// Whether `provider` can run inside `entry`. OpenVPN providers run inside
/// any entry; Proton's WireGuard runs inside MASQUE, and WARP over MASQUE
/// runs inside Proton Stealth. WARP inside WARP would gain nothing, and the
/// WireGuard engine runs one tunnel at a time, so neither WARP's WireGuard
/// nor Proton runs inside Proton Stealth (Proton offers Stealth as its own
/// protocol instead). The connect request checks WARP's protocol.
pub(crate) fn exit_supported(provider: &str, entry: Entry) -> bool {
    match provider {
        "riseup" | "vpngate" => true,
        "proton" => entry == Entry::Masque,
        "warp" => entry == Entry::Stealth,
        _ => false,
    }
}

/// The service request that signs up a fresh Proton guest for a Stealth
/// entry layer. Each layer gets its own short-lived guest profile.
const STEALTH_ENROLL: &str = "proton-enroll auto stealth";

/// The adapter the exit VPN uses.
fn exit_device(provider: &str) -> &'static str {
    Provider::from_id(provider).map_or(crate::TUNNEL, Provider::interface)
}

/// The entry layer's own server, which is the only address reached directly.
fn entry_endpoints(entry: Entry) -> Result<Vec<SocketAddr>, String> {
    match entry {
        Entry::Masque => {
            let endpoint = crate::kill_switch::read_service_data(crate::masque::ENDPOINT_REQUEST)?;
            Ok(vec![endpoint.trim().parse().map_err(|_| "Invalid MASQUE endpoint returned by the service.")?])
        }
        Entry::Stealth => crate::wireguard::service_endpoints(Provider::Proton),
        Entry::Wireguard(provider) => crate::wireguard::service_endpoints(provider),
    }
}

/// Arms the kill switch for the exit's servers, or, in a layered connection,
/// for the entry layer's server and both adapters.
pub(crate) fn firewall(entry: Option<Entry>, provider: &str, protocol: &str, endpoints: &[SocketAddr], guard: bool) -> Result<(), String> {
    match entry {
        None => crate::kill_switch::prepare(exit_device(provider), protocol, endpoints, guard),
        Some(entry) => crate::kill_switch::prepare(exit_device(provider), "layer", &entry_endpoints(entry)?, guard),
    }
}

/// Makes sure the entry layer can start, as before arming the kill switch.
pub(crate) fn prime<R: crate::Runner>(r: &R, entry: Entry) -> Result<(), String> {
    match entry {
        Entry::Masque => crate::kill_switch::request("masque-prepare"),
        Entry::Stealth => crate::kill_switch::request(STEALTH_ENROLL),
        Entry::Wireguard(provider) => crate::wireguard::prime(r, provider),
    }
}

/// Starts the entry layer for the exit servers at `exits`. Does nothing
/// for a direct connection.
pub(crate) fn open(entry: Option<Entry>, provider: &str, exits: &[SocketAddr], guard: bool) -> Result<(), String> {
    let Some(entry) = entry else { return Ok(()); };
    let mut addresses: Vec<String> = Vec::new();
    for exit in exits {
        let IpAddr::V4(ip) = exit.ip() else { continue; };
        let text = ip.to_string();
        if !addresses.contains(&text) { addresses.push(text); }
    }
    if addresses.is_empty() { return Err("The exit VPN has no IPv4 server to reach through the entry layer.".into()); }
    // Proton Stealth signs up a guest first; the kill switch then admits its server.
    if entry == Entry::Stealth {
        crate::kill_switch::request(STEALTH_ENROLL).map_err(|error| format!("Could not connect to Proton Stealth: {error}"))?;
    }
    firewall(Some(entry), provider, "", &[], guard)?;
    let request = match entry {
        Entry::Masque => format!("masque-layer {}", addresses.join(",")),
        Entry::Stealth => format!("wireguard-layer {} {}", Provider::Proton.id(), addresses.join(",")),
        Entry::Wireguard(provider) => format!("wireguard-layer {} {}", provider.id(), addresses.join(",")),
    };
    if let Err(error) = crate::kill_switch::request(&request) {
        crate::kill_switch::after_disconnect()?;
        return Err(format!("Could not start the {} entry layer: {error}", entry.title()));
    }
    Ok(())
}

/// True while an entry layer of either kind runs.
pub(crate) fn layered() -> bool { crate::gota::layered() || crate::masque::layered() }

/// Stops an entry layer left without its exit, as after a failed connect.
pub(crate) fn close() {
    if crate::openvpn::active().is_some() || crate::masque::active().is_some() { return; }
    let request = if crate::masque::layered() {
        if crate::gota::active().is_some() { return; }
        "masque-stop"
    } else if crate::gota::layered() { "wireguard-stop" } else { return };
    if let Err(error) = crate::kill_switch::request(request) {
        crate::diagnostic("WARN", &format!("Could not stop the entry layer: {error}"));
    }
}

/// Service side: stops the entry layer after its exit stopped.
pub(crate) fn stop_service() -> Result<(), String> {
    if crate::masque::layered() { crate::masque::stop()?; }
    if crate::gota::layered() { crate::gota::stop()?; }
    Ok(())
}

/// The entry layer while a layered connection runs.
pub(crate) fn active_entry() -> Option<Entry> {
    if crate::masque::layered() { return Some(Entry::Masque); }
    if crate::gota::layered_stealth() { return Some(Entry::Stealth); }
    crate::gota::layered().then(crate::gota::active).flatten().map(|(provider, _, _)| Entry::Wireguard(provider))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn settings_name_the_entry_layer_with_a_prefix() {
        assert!(matches!(split("masque>auto/udp/default"), Ok((Some(Entry::Masque), "auto/udp/default"))));
        assert!(matches!(split("warp>auto/udp/default"), Ok((Some(Entry::Wireguard(Provider::Warp)), "auto/udp/default"))));
        assert!(matches!(split("proton>jp/udp/default/guard"), Ok((Some(Entry::Wireguard(Provider::Proton)), "jp/udp/default/guard"))));
        assert!(matches!(split("auto/udp/default"), Ok((None, "auto/udp/default"))));
        assert!(split("riseup>auto/udp").is_err());
        assert!(matches!(split("stealth>auto/udp/default"), Ok((Some(Entry::Stealth), "auto/udp/default"))));
    }
    #[test]
    fn only_compatible_exits_run_inside_an_entry() {
        assert!(exit_supported("vpngate", Entry::Masque) && exit_supported("riseup", Entry::Masque));
        assert!(exit_supported("proton", Entry::Masque));
        assert!(!exit_supported("proton", Entry::Wireguard(Provider::Warp)));
        assert!(!exit_supported("warp", Entry::Masque));
        // OpenVPN providers run inside Proton Stealth; WireGuard ones cannot share its engine.
        assert!(exit_supported("riseup", Entry::Stealth) && exit_supported("vpngate", Entry::Stealth));
        assert!(!exit_supported("proton", Entry::Stealth));
        // WARP runs inside Proton Stealth over MASQUE, which has its own transport.
        assert!(exit_supported("warp", Entry::Stealth));
    }
}
