//! WireGuard profile checks and endpoint choices, shared by every platform.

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

/// The endpoint to try first, then for WARP the same address on the other
/// UDP ports Cloudflare accepts, for networks that block one of them.
pub(crate) fn endpoints(warp: bool, endpoint: std::net::SocketAddr) -> Vec<std::net::SocketAddr> {
    let mut result = vec![endpoint];
    if warp {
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

/// True when a Cloudflare trace shows traffic leaving through the expected
/// network: WARP's own marker, or for another provider any IPv4 exit.
pub(crate) fn confirms_egress(warp: bool, trace: &str) -> bool {
    if warp { trace.lines().any(|line| matches!(line, "warp=on" | "warp=plus")) }
    else { trace.lines().filter_map(|line| line.strip_prefix("ip=")).any(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok()) }
}
