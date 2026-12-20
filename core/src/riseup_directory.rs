//! Riseup's gateway directory: parsing, validation and ordering. Shared by
//! the desktop core (riseup.rs) and the Android app, so it uses no system
//! commands or service state.
use crate::json::{self, Json};
use std::net::Ipv4Addr;

pub fn valid_region(s: &str) -> bool {
    if let Some(id) = s.strip_prefix("loc-") {
        return (2..=96).contains(&id.len()) && id.len()%2==0 &&
            id.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    }
    (1..=16).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Gateway { pub(crate) host: String, pub(crate) ip: Ipv4Addr, pub(crate) ports: Vec<u16>, pub(crate) region: String, pub(crate) label: String, pub(crate) country: String }

pub(crate) fn gateway_region(g: &Json, directory: &Json, host: &str) -> (String, String) {
    let hostname = host.split('.').next().unwrap_or(host);
    let suffix = hostname.rsplit_once('-').map_or(hostname, |(_, suffix)| suffix).to_ascii_lowercase();
    let valid = |value: &str| !value.is_empty() && value.len() <= 48 && !value.chars().any(char::is_control);
    if let Some(location) = g.get("location").and_then(Json::text).map(str::trim).filter(|name| valid(name)) {
        let id = location.as_bytes().iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let name = directory.get("locations").and_then(|locs| locs.get(location))
            .and_then(|entry| entry.get("name")).and_then(Json::text).map(str::trim)
            .filter(|name| valid(name));
        let label = if location.len() <= 4 { name.unwrap_or(location) } else { location };
        return (format!("loc-{id}"), label.to_owned());
    }
    let fallback = if valid_region(&suffix) && suffix != "auto" { suffix.as_str() } else { hostname };
    let id = fallback.as_bytes().iter().take(48).map(|byte| format!("{byte:02x}")).collect::<String>();
    (format!("loc-{id}"), fallback.to_ascii_uppercase())
}
pub(crate) fn public_ipv4(ip: Ipv4Addr) -> bool {
    let [a,b,c,_] = ip.octets();
    !(a == 0 || a == 10 || a == 127 || a >= 224 ||
      (a == 100 && (64..=127).contains(&b)) || (a == 169 && b == 254) ||
      (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) ||
      (a == 192 && b == 0) ||
      (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) ||
      (a == 203 && b == 0 && c == 113))
}
pub(crate) fn gateways(text: &str, region: &str, protocol: &str) -> Result<Vec<Gateway>, String> {
    if !valid_region(region) { return Err("Unknown Riseup region".into()); }
    let root = json::parse(text)?;
    let list = root.get("gateways").and_then(Json::array).ok_or("Missing Riseup gateways")?;
    let mut out = Vec::new();
    if list.len() > 64 { return Err("Unexpectedly large Riseup gateway list".into()); }
    for g in list {
        let host = g.get("host").and_then(Json::text).ok_or("Missing gateway host")?;
        if host.len() > 100 || !host.ends_with(".riseup.net") || !host.starts_with("vpn") ||
            !host.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-') {
            return Err("Unexpected Riseup gateway host".into());
        }
        let (id, label) = gateway_region(g, &root, host);
        let country = g.get("location").and_then(Json::text)
            .and_then(|location| root.get("locations")?.get(location)?.get("country_code")?.text())
            .filter(|code| code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()))
            .unwrap_or_default().to_ascii_lowercase();
        if region != "auto" && region != id { continue; }
        let ip: Ipv4Addr = g.get("ip_address").and_then(Json::text).ok_or("Missing IPv4 gateway")?
            .parse().map_err(|_| "Invalid IPv4 gateway")?;
        if !public_ipv4(ip) { return Err("Riseup advertised a non-public gateway address".into()); }
        let transports = g.get("capabilities").and_then(|c| c.get("transport"))
            .and_then(Json::array).ok_or("Missing gateway transports")?;
        let mut ports = Vec::new();
        for t in transports {
            if t.get("type").and_then(Json::text) != Some("openvpn") { continue; }
            let protocols = t.get("protocols").and_then(Json::array).ok_or("Missing protocols")?;
            if !protocols.iter().any(|p| p.text() == Some(protocol)) { continue; }
            for p in t.get("ports").and_then(Json::array).ok_or("Missing UDP ports")? {
                let value = match p {
                    Json::String(s) => s.parse::<u16>().ok(),
                    Json::Number(n) if n.fract() == 0.0 && *n > 0.0 && *n <= 65535.0 => Some(*n as u16),
                    _ => None,
                }.filter(|p| *p > 0).ok_or("Invalid UDP port")?;
                if !ports.contains(&value) { ports.push(value); }
                if ports.len() > 16 { return Err("Too many gateway ports".into()); }
            }
        }
        // Prefer the usual OpenVPN port, followed by the other advertised ports.
        ports.sort_by_key(|p| if *p == 1194 { 0u32 } else { 1 + *p as u32 });
        if !ports.is_empty() && !out.iter().any(|g: &Gateway| g.ip == ip) {
            out.push(Gateway { host: host.into(), ip, ports, region:id , label, country });
        }
    }
    if out.is_empty() { return Err("No Riseup gateways advertise this protocol in the selected region.".into()); }
    Ok(out)
}
pub(crate) fn prefer_saved_gateway(endpoints: &mut [std::net::SocketAddr], saved: Option<Ipv4Addr>) {
    let Some(saved) = saved else { return; };
    if let Some(index) = endpoints.iter().position(|endpoint| {
        matches!(endpoint, std::net::SocketAddr::V4(address) if *address.ip() == saved)
    }) {
        endpoints[..=index].rotate_right(1);
    }
}

pub(crate) const GOOD_FOR: u64 = 86400;
pub(crate) fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) }

pub(crate) fn current(when: u64, at: u64) -> bool { at.saturating_sub(when) < GOOD_FOR }

/// Reads the saved gateways where DNS worked. "bad" lines, which older
/// versions wrote, are ignored.
pub(crate) fn parse_verdicts(text: &str, at: u64) -> Vec<(Ipv4Addr, u64)> {
    text.lines().take(256).filter_map(|line| {
        let mut fields = line.split_whitespace();
        let ip = fields.next()?.parse().ok()?;
        if fields.next()? != "good" { return None; }
        let when = fields.next()?.parse::<u64>().ok()?;
        current(when, at).then_some((ip, when))
    }).collect()
}

/// Orders endpoints: gateways where encrypted DNS worked, then the rest, then
/// those refused during this connect, in the order they were refused.
pub(crate) fn order_by_dns(endpoints: &mut [std::net::SocketAddr], good: &[(Ipv4Addr, u64)], tried: &[Ipv4Addr]) {
    endpoints.sort_by_key(|endpoint| {
        let std::net::SocketAddr::V4(address) = endpoint else { return (1, 0); };
        if let Some(index) = tried.iter().position(|ip| ip == address.ip()) { return (2, index); }
        if good.iter().any(|(ip, _)| ip == address.ip()) { (0, 0) } else { (1, 0) }
    });
}

/// The order Riseup's TCP ports are tried in, and the port its gateways are
/// timed on. Networks that block UDP usually drop 1194/tcp silently, so it
/// goes last. Port 80 goes after 53: trains, hotels and captive portals often
/// pass it through a transparent web proxy, which answers the handshake itself
/// (Amtrak's in 6 to 13 ms, for a gateway 60 ms away) and then swallows
/// OpenVPN until the 8 s server timeout.
pub(crate) fn tcp_port_rank(port: u16) -> u8 { match port { 443 => 0, 53 => 1, 80 => 2, _ => 3 } }

pub(crate) fn pem_blocks(bytes: &[u8], labels: &[&str]) -> Result<String, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "Invalid OpenVPN PEM encoding.")?;
    for label in labels {
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        if let Some((_, body)) = text.split_once(&begin) {
            let (body, _) = body.split_once(&end).ok_or("Incomplete OpenVPN PEM block.")?;
            if body.trim().is_empty() || !body.bytes().all(|byte|
                byte.is_ascii_alphanumeric() || b"+/=".contains(&byte) || byte.is_ascii_whitespace()) {
                return Err("Invalid data inside OpenVPN PEM block.".into());
            }
            return Ok(format!("{begin}\n{}\n{end}\n", body.trim()));
        }
    }
    Err("Required OpenVPN PEM block is missing.".into())
}
