//! Riseup's gateway directory: parsing, validation and gateway ordering.
//! Pure functions shared by the desktop service and the Android app.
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
pub(crate) struct Gateway { pub(crate) host: String, pub(crate) ip: Ipv4Addr, pub(crate) ports: Vec<u16>, pub(crate) region: String, pub(crate) label: String }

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
            out.push(Gateway { host: host.into(), ip, ports, region:id , label });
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

pub(crate) const BAD_FOR: u64 = 6 * 3600;
pub(crate) const GOOD_FOR: u64 = 30 * 86400;

pub(crate) fn parse_verdicts(text: &str, at: u64) -> Vec<(Ipv4Addr, bool, u64)> {
    text.lines().take(256).filter_map(|line| {
        let mut fields = line.split_whitespace();
        let ip = fields.next()?.parse().ok()?;
        let good = match fields.next()? { "good" => true, "bad" => false, _ => return None };
        let when = fields.next()?.parse::<u64>().ok()?;
        (at.saturating_sub(when) < if good { GOOD_FOR } else { BAD_FOR }).then_some((ip, good, when))
    }).collect()
}


/// Orders endpoints: gateways where encrypted DNS worked, then unknown ones,
/// then others in a city where it failed, then gateways where it failed.
pub(crate) fn order_by_dns(endpoints: &mut [std::net::SocketAddr], gateways: &[(Gateway, Option<f64>)], verdicts: &[(Ipv4Addr, bool, u64)]) {
    let verdict = |ip: &Ipv4Addr| verdicts.iter().find(|(known, _, _)| known == ip).map(|(_, good, _)| *good);
    let cities: Vec<&str> = gateways.iter().filter(|(gateway, _)| verdict(&gateway.ip) == Some(false))
        .map(|(gateway, _)| gateway.label.as_str()).collect();
    let rank = |endpoint: &std::net::SocketAddr| {
        let std::net::SocketAddr::V4(address) = endpoint else { return 1; };
        match verdict(address.ip()) {
            Some(true) => 0,
            Some(false) => 3,
            None if gateways.iter().any(|(gateway, _)|
                gateway.ip == *address.ip() && cities.contains(&gateway.label.as_str())) => 2,
            None => 1,
        }
    };
    endpoints.sort_by_key(rank);
}

pub(crate) fn tcp_port_rank(port: u16) -> u8 { match port { 443 => 0, 80 => 1, 53 => 2, _ => 3 } }

/// The first PEM block with one of `labels`, rebuilt from its checked body.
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dns_verdicts_order_gateways() {
        let (bad, same_city, other, good) = (Ipv4Addr::new(198, 51, 100, 7), Ipv4Addr::new(198, 51, 100, 9),
            Ipv4Addr::new(198, 51, 100, 8), Ipv4Addr::new(198, 51, 100, 10));
        let verdicts = parse_verdicts(&format!("{bad} bad 25000\n{good} good 25000\njunk\n198.51.100.11 bad 1\n"), 30000);
        assert_eq!(verdicts.len(), 2);
        let gateway = |ip, label: &str| (Gateway { host: String::new(), ip, ports: vec![1194],
            region: String::new(), label: label.into() }, None);
        let gateways = [gateway(bad, "Paris"), gateway(same_city, "Paris"), gateway(other, "Amsterdam"), gateway(good, "Miami")];
        let mut endpoints: Vec<std::net::SocketAddr> = vec![
            (bad, 1194).into(), (same_city, 1194).into(), (other, 1194).into(), (good, 1194).into(), (bad, 53).into()];
        order_by_dns(&mut endpoints, &gateways, &verdicts);
        assert_eq!(endpoints, [(good, 1194).into(), (other, 1194).into(), (same_city, 1194).into(),
            (bad, 1194).into(), (bad, 53).into()]);
    }
    fn metadata(ip: &str, proto: &str) -> String {
        format!(r#"{{"gateways":[{{"host":"vpn10-mtl.riseup.net","ip_address":"{ip}","capabilities":{{"transport":[{{"type":"openvpn","protocols":["{proto}"],"ports":["53","1194","80"]}}]}}}}]}}"#)
    }
    #[test] fn udp_gateways_are_typed_and_port_ordered() {
        let mut ports = vec![53, 1194, 80, 443];
        ports.sort_by_key(|port| tcp_port_rank(*port));
        assert_eq!(ports, [443, 80, 53, 1194]);
        let list = gateways(&metadata("199.58.83.11", "udp"), "auto", "udp").unwrap();
        assert_eq!(list[0].ports, vec![1194, 53, 80]);
        assert!(gateways(&metadata("199.58.83.11", "tcp"), "auto", "udp").is_err());
        assert!(gateways(&metadata("199.58.83.11", "udp"), "par", "udp").is_err());
    }
    #[test] fn new_provider_location_is_discovered_and_selectable() {
        let directory = metadata("199.58.83.11","udp")
            .replace("\"host\":", "\"location\":\"New City\",\"host\":");
        let entries=gateways(&directory,"auto","udp").unwrap();
        assert_eq!(entries[0].label,"New City");
        assert!(valid_region(&entries[0].region));
        assert_eq!(gateways(&directory,&entries[0].region,"udp").unwrap(), entries);
        assert!(gateways(&directory,&entries[0].region,"tcp").is_err());
    }
    #[test] fn refuses_private_addresses_and_config_injection() {
        for ip in ["127.0.0.1", "10.0.0.1", "192.168.1.1", "100.100.100.100", "1.1.1.1\nup evil"] {
            assert!(gateways(&metadata(ip, "udp"), "auto", "udp").is_err());
        }
        let bad = metadata("199.58.83.11", "udp").replace("vpn10-mtl.riseup.net", "vpn10-mtl.evil.example");
        assert!(gateways(&bad, "auto", "udp").is_err());
        assert!(!valid_region("--config"));
    }
    #[test] fn guarded_reconnect_prefers_a_saved_gateway_still_in_the_directory() {
        let mut endpoints = ["51.159.197.108:1194", "199.58.83.11:1194", "51.159.197.108:80"]
            .map(|address| address.parse().unwrap());
        let original = endpoints;
        prefer_saved_gateway(&mut endpoints, Some("199.58.83.9".parse().unwrap()));
        assert_eq!(endpoints, original);
        prefer_saved_gateway(&mut endpoints, Some("199.58.83.11".parse().unwrap()));
        assert_eq!(endpoints, [original[1], original[0], original[2]]);
    }
}
