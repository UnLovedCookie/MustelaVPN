//! WireGuard profile checks, parsing and endpoint choices. Shared by the
//! desktop core (wireguard.rs, gota.rs) and the Android app, so it uses no
//! system commands.
use base64::Engine as _;
use ipnetwork::IpNetwork;
use std::{net::SocketAddr, time::Duration};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Provider {
    Warp,
    Proton,
    Windscribe,
}

impl Provider {
    pub(crate) fn from_id(id: &str) -> Option<Self> {
        match id {
            "warp" => Some(Self::Warp),
            "proton" => Some(Self::Proton),
            "windscribe" => Some(Self::Windscribe),
            _ => None,
        }
    }

    pub(crate) fn id(self) -> &'static str {
        match self { Self::Warp => "warp", Self::Proton => "proton", Self::Windscribe => "windscribe" }
    }
}

/// The IPv6 address of a tunnel whose server carries no IPv6. The tunnel still takes all of it, so
/// none leaks outside. Android then refuses it at once (`Profile::interface`), and the desktop once
/// nothing answers (`gota::refuse_dead_ipv6`), so apps use IPv4 instead of waiting for a timeout.
pub(crate) const NO_IPV6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0xfd6d, 0x7573, 0x7465, 0x6c61, 0, 0, 0, 2);

pub(crate) fn validate(config: &str) -> Result<String, String> {
    if config.len() > 16384 { return Err("WireGuard profile is too large.".into()); }
    let mut section = "";
    let mut result = String::new();
    let mut interface = false;
    let mut peer = false;
    let mut fields = std::collections::HashSet::new();
    let mut default_route = false;
    let mut ipv6_address=false;
    let invalid = "Expected one WireGuard interface and peer with keys, endpoint, an IPv6 address and full IPv4 and IPv6 routes. Hooks and custom routing are unsupported.";
    for raw in config.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() { continue; }
        match line {
            "[Interface]" if !interface && !peer => { interface = true; section = "interface"; }
            "[Peer]" if interface && !peer => { peer = true; section = "peer"; }
            _ => {
                let (key, value) = line.split_once('=').ok_or(invalid)?;
                let (key, value) = (key.trim(), value.trim());
                let accepted = match section {
                    "interface" => ["PrivateKey", "Address", "DNS", "MTU"].contains(&key),
                    "peer" => ["PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive"].contains(&key),
                    _ => false,
                };
                if !accepted || value.is_empty() || value.chars().any(char::is_control) || !fields.insert(key) {
                    return Err(invalid.into());
                }
                if key=="Address" {ipv6_address=value.split(',').filter_map(|ip|ip.trim().split('/').next())
                    .any(|ip|ip.parse::<std::net::Ipv6Addr>().is_ok());}
                if key=="AllowedIPs" {default_route=["0.0.0.0/0","::/0"].iter().all(|route|value.split(',').any(|ip|ip.trim()==*route));}
            }
        }
        result.push_str(line);
        result.push('\n');
    }
    if !peer || !ipv6_address || !default_route || !["PrivateKey", "PublicKey", "Address", "Endpoint"].iter().all(|key| fields.contains(*key)) {
        return Err(invalid.into());
    }
    Ok(result)
}

/// The address of an Endpoint that names a host. The setup resolver finds it,
/// so the network does not learn which VPN is used.
pub(crate) fn resolve(endpoint: &str) -> Result<std::net::SocketAddr, String> {
    let (host, port) = endpoint.rsplit_once(':').ok_or("Invalid WireGuard endpoint.")?;
    let port: u16 = port.parse().map_err(|_| "Invalid WireGuard endpoint.")?;
    let addresses = crate::control_http::resolve_ipv4(host)?;
    Ok((*addresses.first().ok_or("Could not resolve the WireGuard endpoint.")?, port).into())
}

/// One field of a profile, such as "Endpoint".
pub(crate) fn field<'a>(profile: &'a str, name: &str) -> Option<&'a str> {
    profile.lines().filter_map(|line| line.split_once('='))
        .find_map(|(key, value)| (key.trim() == name).then(|| value.trim()))
}

fn key(encoded: &str) -> Result<[u8; 32], String> {
    base64::engine::general_purpose::STANDARD.decode(encoded).ok()
        .and_then(|bytes| bytes.try_into().ok()).ok_or("Invalid WireGuard key".into())
}

/// The profile's DNS servers: empty when it names none.
#[cfg_attr(not(windows), allow(dead_code))] // read on Windows and Android
pub(crate) fn dns(profile: &str) -> Result<Vec<std::net::IpAddr>, String> {
    field(profile, "DNS").map_or(Ok(Vec::new()), |servers| servers.split(',').map(|ip| ip.trim().parse())
        .collect::<Result<_, _>>().map_err(|_| "WireGuard DNS entries must be IP addresses.".into()))
}

/// What starts a tunnel from a profile that `validate` accepted.
pub(crate) struct Tunnel {
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub keepalive: Option<u16>,
    pub addresses: Vec<IpNetwork>,
    pub mtu: u16,
}

/// Reads a validated profile. `endpoint` is its Endpoint as an address,
/// resolved by the caller when the profile names a host.
pub(crate) fn parse(profile: &str, endpoint: SocketAddr) -> Result<Tunnel, String> {
    let get = |name| field(profile, name);
    if endpoint.port() == 0 || endpoint.ip().is_unspecified() || endpoint.ip().is_loopback() ||
        endpoint.ip().is_multicast() || matches!(endpoint, SocketAddr::V6(address) if address.scope_id() != 0) {
        return Err("Invalid WireGuard endpoint.".into());
    }
    let addresses: Vec<IpNetwork> = get("Address").ok_or("Missing tunnel addresses")?.split(',')
        .map(|value| value.trim().parse().map_err(|_| "Invalid WireGuard interface address"))
        .collect::<Result<_, _>>()?;
    if !addresses.iter().any(IpNetwork::is_ipv4) || !addresses.iter().any(IpNetwork::is_ipv6) {
        return Err("WireGuard requires IPv4 and IPv6 tunnel addresses.".into());
    }
    let mtu = get("MTU").unwrap_or("1280").parse::<u16>().map_err(|_| "Invalid WireGuard MTU")?;
    if !(1280..=9000).contains(&mtu) { return Err("Invalid WireGuard MTU".into()); }
    Ok(Tunnel {
        private_key: key(get("PrivateKey").ok_or("Missing private key")?)?,
        public_key: key(get("PublicKey").ok_or("Missing peer key")?)?,
        preshared_key: get("PresharedKey").map(key).transpose()?,
        keepalive: get("PersistentKeepalive").map(|value| value.parse().map_err(|_| "Invalid keepalive interval".to_owned())).transpose()?,
        addresses, mtu,
    })
}

/// Cloudflare addresses (www.cloudflare.com) the egress probes connect to by number.
pub(crate) const TRACE_ADDRESSES: [std::net::Ipv4Addr; 2] =
    [std::net::Ipv4Addr::new(104, 16, 123, 96), std::net::Ipv4Addr::new(104, 16, 124, 96)];

/// The exit's country code and the Cloudflare data center that answered,
/// from Cloudflare's trace page: empty when the trace lacks one or it looks wrong.
pub(crate) fn trace_location(trace: &str) -> (String, String) {
    let field = |key: &str| trace.lines().find_map(|line| line.strip_prefix(key)).map(str::trim)
        .filter(|value| (2..=4).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_alphanumeric()))
        .unwrap_or("").to_owned();
    (field("loc="), field("colo="))
}

pub(crate) fn confirms_egress(provider: Provider, trace: &str) -> bool {
    match provider {
        Provider::Warp => trace.lines().any(|line| matches!(line, "warp=on" | "warp=plus")),
        Provider::Proton | Provider::Windscribe => trace.lines().filter_map(|line| line.strip_prefix("ip="))
            .any(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok()),
    }
}

pub(crate) fn endpoints(provider: Provider, endpoint: std::net::SocketAddr) -> Vec<std::net::SocketAddr> {
    let mut result = vec![endpoint];
    if provider == Provider::Warp {
        for port in [2408, 500, 1701, 4500] {
            if port != endpoint.port() {
                let mut peer = endpoint;
                peer.set_port(port);
                result.push(peer);
            }
        }
    }
    result
}

/// Where and how long to wait for each handshake initiation. WireGuard sends
/// one initiation and resends it only after 5 s, so a single lost packet used
/// to cost the whole wait (2.5 s per WARP port, 9 s for one endpoint). A
/// handshake normally completes in 60 to 150 ms (500 ms at worst on the
/// laptop), so first try each endpoint briefly, resending to the next one (or
/// again to the only one), then wait longer for a slow network. Right after a
/// disconnect WARP sometimes ignores the first two ports' initiations while
/// the third answers at once, so its ports get 300 ms each, then 1 s each: a
/// first port that stays silent (3 to 4 of 10 connects on the laptop) costs
/// little, and MASQUE takes over after 5 s when none answers.
pub(crate) fn handshake_attempts(endpoints: &[SocketAddr]) -> Vec<(SocketAddr, Duration)> {
    if let [only] = endpoints {
        // A Stealth server can reset the connection several times first, and each reset loses the initiation on it.
        return [800, 1500, 2000, 4000].map(|wait| (*only, Duration::from_millis(wait))).into();
    }
    endpoints.iter().map(|e| (*e, Duration::from_millis(300)))
        .chain(endpoints.iter().map(|e| (*e, Duration::from_millis(1000)))).collect()
}
