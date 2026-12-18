//! VPN Gate: volunteer-run OpenVPN servers listed by the University of Tsukuba.
//!
//! Anyone can run a VPN Gate server, so its operator sees the traffic that
//! leaves it, and the project keeps connection logs for at least three months.
//! Mustela VPN offers it as a provider for reach, not privacy, and as the exit
//! of a layered connection, where an entry layer such as WARP hides the user's
//! address from the server.
//!
//! The service downloads the list itself and builds each OpenVPN profile from
//! a few checked fields of the server's published profile. The desktop only
//! sees a short summary of each server and asks for one by address.
use crate::{user, Runner, State};
use base64::Engine as _;
use std::{fs, net::{Ipv4Addr, SocketAddr, SocketAddrV4}, time::Duration};

/// The list is about 1 MB: each row carries a whole OpenVPN profile.
pub(crate) const LIST_LIMIT: usize = 4 * 1024 * 1024;
pub(crate) const RESOURCE: &str = "vpngate-servers";
/// The directory answers with the same list for about ten minutes.
const FRESH: Duration = Duration::from_secs(15 * 60);
/// An older copy is still used at once while a new one downloads in the
/// background: the download took about 9 s over Tor, before any server was
/// tried. A server that has left since then just fails over to the next.
const USABLE: Duration = Duration::from_secs(6 * 60 * 60);
const MAX_SERVERS: usize = 200;
const MAX_PROFILE: usize = 16_384;

fn cache_file() -> std::path::PathBuf {
    crate::sys::path("/usr/local/mustela/state/vpngate/servers.csv")
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Server {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub tcp: bool,
    /// ISO 3166 code in lowercase, such as "jp".
    pub country: String,
    pub country_name: String,
    pub score: u64,
    /// Line speed the server reported, in bits per second.
    pub speed: u64,
}

impl Server {
    pub(crate) fn endpoint(&self) -> SocketAddr { SocketAddrV4::new(self.ip, self.port).into() }
    pub(crate) fn protocol(&self) -> &'static str { if self.tcp { "tcp" } else { "udp" } }
}

fn printable(value: &str, limit: usize) -> Option<&str> {
    let value = value.trim();
    (!value.is_empty() && value.len() <= limit && !value.chars().any(char::is_control)
        && !value.contains('\t')).then_some(value)
}

/// One server and the OpenVPN directives Mustela VPN keeps from its profile.
fn parse_row(line: &str) -> Result<(Server, String), String> {
    // Operator names and messages can hold commas. The profile is the last
    // field and the fields this needs come first, so split from both ends.
    let (head, encoded) = line.rsplit_once(',').ok_or("Missing VPN Gate profile")?;
    let fields: Vec<&str> = head.splitn(13, ',').collect();
    if fields.len() < 12 { return Err("Incomplete VPN Gate server row".into()); }
    let ip: Ipv4Addr = fields[1].trim().parse().map_err(|_| "Invalid VPN Gate address")?;
    if !crate::riseup::public_ipv4(ip) { return Err("VPN Gate listed a non-public address".into()); }
    let score = fields[2].trim().parse::<u64>().map_err(|_| "Invalid VPN Gate score")?;
    let speed = fields[4].trim().parse::<u64>().unwrap_or(0);
    let country_name = printable(fields[5], 48).ok_or("Invalid VPN Gate country")?.to_owned();
    let country = fields[6].trim();
    if country.len() != 2 || !country.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return Err("Invalid VPN Gate country code".into());
    }
    let encoded = encoded.trim();
    if encoded.len() > MAX_PROFILE * 4 / 3 + 4 { return Err("VPN Gate profile is too large".into()); }
    let profile = base64::engine::general_purpose::STANDARD.decode(encoded)
        .map_err(|_| "Invalid VPN Gate profile encoding")?;
    let profile = String::from_utf8(profile).map_err(|_| "VPN Gate profile is not text")?;
    let (port, tcp, body) = profile_body(&profile, ip)?;
    Ok((Server { ip, port, tcp, country: country.to_ascii_lowercase(), country_name, score, speed }, body))
}

/// Keeps the transport, cipher and inline credentials of a VPN Gate profile
/// and drops every other directive, so a server cannot run scripts, change
/// routes or point the client somewhere else.
fn profile_body(profile: &str, listed: Ipv4Addr) -> Result<(u16, bool, String), String> {
    if profile.len() > MAX_PROFILE { return Err("VPN Gate profile is too large".into()); }
    let mut tcp = None;
    let mut remote = None;
    let mut cipher = None;
    let mut auth = None;
    for line in profile.lines() {
        let line = line.trim();
        if line.starts_with(['#', ';']) || line.starts_with('<') { continue; }
        let mut words = line.split_ascii_whitespace();
        match (words.next(), words.next(), words.next()) {
            (Some("proto"), Some(value), None) => tcp = Some(match value {
                "tcp" | "tcp-client" | "tcp4" | "tcp4-client" => true,
                "udp" | "udp4" => false,
                _ => return Err("Unsupported VPN Gate transport".into()),
            }),
            (Some("remote"), Some(host), Some(port)) if remote.is_none() => {
                let host: Ipv4Addr = host.parse().map_err(|_| "VPN Gate profile names a host instead of an address")?;
                if host != listed { return Err("VPN Gate profile points to another server".into()); }
                let port = port.parse::<u16>().ok().filter(|port| *port != 0).ok_or("Invalid VPN Gate port")?;
                remote = Some(port);
            }
            (Some("cipher"), Some(value), None) => cipher = Some(match value {
                "AES-128-CBC" | "AES-256-CBC" | "AES-128-GCM" | "AES-256-GCM" => value,
                _ => return Err("Unsupported VPN Gate cipher".into()),
            }),
            (Some("auth"), Some(value), None) => auth = Some(match value {
                "SHA1" | "SHA256" | "SHA512" => value,
                _ => return Err("Unsupported VPN Gate digest".into()),
            }),
            _ => {}
        }
    }
    let port = remote.ok_or("VPN Gate profile has no server")?;
    let tcp = tcp.ok_or("VPN Gate profile has no transport")?;
    let inline = |tag: &str, labels: &[&str]| -> Result<Option<String>, String> {
        let Some((_, rest)) = profile.split_once(&format!("<{tag}>")) else { return Ok(None); };
        let (block, _) = rest.split_once(&format!("</{tag}>")).ok_or("Incomplete VPN Gate profile")?;
        crate::riseup_directory::pem_blocks(block.as_bytes(), labels).map(Some)
    };
    let ca = inline("ca", &["CERTIFICATE"])?.ok_or("VPN Gate profile has no certificate authority")?;
    let cert = inline("cert", &["CERTIFICATE"])?;
    let key = inline("key", &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"])?;
    let mut body = String::new();
    // Servers that predate cipher negotiation use only the profile's cipher.
    if let Some(cipher) = cipher { body.push_str(&format!("cipher {cipher}\n")); }
    if let Some(auth) = auth { body.push_str(&format!("auth {auth}\n")); }
    body.push_str(&format!("<ca>\n{ca}</ca>\n"));
    match (cert, key) {
        (Some(cert), Some(key)) => body.push_str(&format!("<cert>\n{cert}</cert>\n<key>\n{key}</key>\n")),
        (None, None) => {}
        _ => return Err("VPN Gate profile has a certificate without its key".into()),
    }
    Ok((port, tcp, body))
}

/// Every usable server in the list, best score first. Rows that fail checks
/// are skipped: one bad volunteer server should not hide the others.
pub(crate) fn parse(text: &str) -> Result<Vec<(Server, String)>, String> {
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some("*vpn_servers") { return Err("Unexpected VPN Gate list".into()); }
    let mut servers: Vec<(Server, String)> = lines.map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with(['#', '*']))
        .filter_map(|line| parse_row(line).ok()).collect();
    servers.sort_by_key(|(server, _)| std::cmp::Reverse(server.score));
    servers.dedup_by(|a, b| a.0.ip == b.0.ip);
    servers.truncate(MAX_SERVERS);
    if servers.is_empty() { return Err("VPN Gate listed no usable servers.".into()); }
    Ok(servers)
}

/// The service's copy of the list. A stale copy is refreshed in the
/// background while it is still usable; only with none does a caller wait.
fn service_list() -> Result<Vec<(Server, String)>, String> {
    let file = cache_file();
    let age = fs::metadata(&file).and_then(|meta| meta.modified()).ok()
        .and_then(|modified| modified.elapsed().ok()).unwrap_or(Duration::MAX);
    if age >= USABLE || fs::read_to_string(&file).map_err(|error| error.to_string()).and_then(|text| parse(&text)).is_err() {
        if let Err(error) = refresh_list() {
            crate::attempt::check()?;
            if !file.is_file() { return Err(format!("Could not download the VPN Gate server list: {error}")); }
        }
    } else if age >= FRESH {
        static REFRESHING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !REFRESHING.swap(true, std::sync::atomic::Ordering::SeqCst) {
            std::thread::spawn(|| {
                let _ = refresh_list();
                REFRESHING.store(false, std::sync::atomic::Ordering::SeqCst);
            });
        }
    }
    let text = fs::read_to_string(&file).map_err(|error| error.to_string())?;
    parse(&text)
}

/// Downloads the list and saves it if it parses.
fn refresh_list() -> Result<(), String> {
    let result = crate::control_http::control_get(RESOURCE).and_then(|text| parse(&text).map(|_| text))
        .and_then(|text| user::write_private(&cache_file(), text.as_bytes()));
    if let Err(error) = &result { eprintln!("Mustela VPN: could not refresh the VPN Gate list: {error}"); }
    result
}

/// The service's answer to `vpngate-servers`: one tab-separated line per server.
pub(crate) fn service_summary() -> Result<String, String> {
    Ok(service_list()?.iter().map(|(server, _)| format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        server.ip, server.port, server.protocol(), server.country, server.score, server.speed, server.country_name)).collect())
}

/// The endpoint, transport and profile body of a listed server, for the service.
pub(crate) fn service_profile(ip: Ipv4Addr) -> Result<(SocketAddrV4, bool, String), String> {
    let file = cache_file();
    let text = fs::read_to_string(&file).map_err(|_| "Refresh the VPN Gate server list first.")?;
    let (server, body) = parse(&text)?.into_iter().find(|(server, _)| server.ip == ip)
        .ok_or("That VPN Gate server is no longer listed.")?;
    Ok((SocketAddrV4::new(server.ip, server.port), server.tcp, body))
}

fn parse_summary(text: &str) -> Vec<Server> {
    text.lines().take(MAX_SERVERS).filter_map(|line| {
        // Older services send no speed column; names never hold tabs.
        let fields: Vec<&str> = line.split('\t').collect();
        let (head, speed, name) = match fields.as_slice() {
            [head @ .., speed, name] if head.len() == 5 => (head, speed.parse().ok()?, *name),
            [head @ .., name] if head.len() == 5 => (head, 0, *name),
            _ => return None,
        };
        let ip = head[0].parse().ok()?;
        let port = head[1].parse().ok()?;
        let tcp = match head[2] { "tcp" => true, "udp" => false, _ => return None };
        let country = head[3];
        if country.len() != 2 || !country.bytes().all(|byte| byte.is_ascii_lowercase()) { return None; }
        let score = head[4].parse().ok()?;
        let country_name = printable(name, 48)?.to_owned();
        Some(Server { ip, port, tcp, country: country.into(), country_name, score, speed })
    }).collect()
}

fn servers() -> Result<Vec<Server>, String> {
    let text = crate::control::read_service_data(RESOURCE)?;
    let list = parse_summary(&text);
    if list.is_empty() { return Err("VPN Gate listed no usable servers.".into()); }
    Ok(list)
}

pub(crate) fn valid_region(region: &str) -> bool {
    region == "auto" || (region.len() == 2 && region.bytes().all(|byte| byte.is_ascii_lowercase()))
}

/// The countries with listed servers, for the region menu.
pub(crate) fn regions() -> Result<String, String> {
    let mut countries: Vec<(String, String, usize)> = Vec::new();
    for server in servers()? {
        match countries.iter_mut().find(|(code, _, _)| *code == server.country) {
            Some(entry) => entry.2 += 1,
            None => countries.push((server.country, server.country_name, 1)),
        }
    }
    countries.sort_by(|a, b| a.1.cmp(&b.1));
    let rows = countries.iter().map(|(code, name, count)| crate::object(&[
        ("id", crate::quote(code)), ("name", crate::quote(name)), ("servers", count.to_string()),
    ])).collect::<Vec<_>>().join(",");
    Ok(crate::object(&[("ok", "true".into()), ("regions", format!("[{rows}]"))]))
}

/// Most of VPN Gate's list is servers that are full, gone, or forward
/// nothing: on the laptop three servers in a row failed in half the connects.
/// So a connect tries up to this many, fastest first, until `BUDGET` is spent.
const MAX_TRIES: usize = 8;
const BUDGET: Duration = Duration::from_secs(40);

/// Servers that failed recently: encrypted DNS did not work through them
/// (some block the encrypted resolvers), or they did not connect or forward
/// traffic. Later connects, and Automatic, skip them for a while, so a retry
/// does not spend another 10 s or more on the same dead server.
static FAILED: std::sync::Mutex<Vec<(Ipv4Addr, std::time::Instant)>> = std::sync::Mutex::new(Vec::new());
const RETRY_AFTER: Duration = Duration::from_secs(30 * 60);

/// Remembers that `ip` failed. Returns true when it was not already known to
/// fail, so another server is worth trying.
fn remember_failure(ip: Ipv4Addr) -> bool {
    let Ok(mut failed) = FAILED.lock() else { return false; };
    failed.retain(|(_, when)| when.elapsed() < RETRY_AFTER);
    if failed.iter().any(|(known, _)| *known == ip) { return false; }
    failed.push((ip, std::time::Instant::now()));
    true
}

/// Records that encrypted DNS failed on the server of session `uuid`.
/// Returns true when that server was not already known to fail, so another
/// server is worth trying.
pub(crate) fn record_dns_failure(uuid: &str) -> bool {
    let Some(ip) = crate::openvpn::connected_gateway(uuid) else { return false; };
    let first = remember_failure(ip);
    if first { crate::diagnostic("WARN", &format!("Encrypted DNS failed on VPN Gate server {ip}; skipping it for 30 minutes.")); }
    first
}

fn recently_failed(ip: Ipv4Addr) -> bool {
    FAILED.lock().is_ok_and(|failed| failed.iter().any(|(known, when)| *known == ip && when.elapsed() < RETRY_AFTER))
}

/// Servers to try for a region and protocol (udp, tcp or auto), fastest
/// first, leaving out servers where encrypted DNS recently failed unless no
/// others are left. With `probe`, servers are timed with a TCP handshake (to
/// their OpenVPN port over TCP, else to 443, where VPN Gate's SoftEther
/// servers also listen); otherwise they are ordered by distance from this
/// computer's time zone. A slow listed line speed counts against a server,
/// and the list's own score breaks ties.
fn candidates(list: Vec<Server>, region: &str, protocol: &str, probe: bool) -> Vec<Server> {
    let servers = working(list, region, protocol);
    crate::fastest::order(&timing_choices(&servers), probe).into_iter().take(MAX_TRIES).map(|(index, _)| servers[index].clone()).collect()
}

/// The servers matching a region and protocol, leaving out servers where
/// encrypted DNS recently failed unless no others are left.
fn working(list: Vec<Server>, region: &str, protocol: &str) -> Vec<Server> {
    let matching: Vec<Server> = list.into_iter().filter(|server| (region == "auto" || server.country == region)
        && (protocol == "auto" || server.protocol() == protocol)).collect();
    let working: Vec<Server> = matching.iter().filter(|server| !recently_failed(server.ip)).cloned().collect();
    if working.is_empty() { matching } else { working }
}

fn timing_choices(servers: &[Server]) -> Vec<crate::fastest::Candidate> {
    servers.iter().map(|server| crate::fastest::Candidate {
        probe: if server.tcp { server.endpoint() } else { SocketAddrV4::new(server.ip, 443).into() },
        group: server.country.clone(),
        place: crate::fastest::country_place(&server.country),
        factor: speed_factor(server.speed),
    }).collect()
}

/// VPN Gate's fastest server for a region and protocol, for Automatic: its
/// cost (see `crate::fastest::best`), a description and its OpenVPN address.
pub(crate) fn fastest(region: &str, protocol: &str, probe: bool) -> Result<Option<(crate::fastest::Best, String, SocketAddr)>, String> {
    if !valid_region(region) { return Err("Choose a VPN Gate region.".into()); }
    let servers = working(servers()?, region, protocol);
    let Some(best) = crate::fastest::best(&timing_choices(&servers), probe) else { return Ok(None) };
    let server = &servers[best.index];
    Ok(Some((best, format!("{} {} {}", server.ip, server.country.to_ascii_uppercase(), server.protocol()), server.endpoint())))
}

/// The countries VPN Gate lists servers in: lowercase code and name.
pub(crate) fn countries() -> Result<Vec<(String, String)>, String> {
    let mut countries: Vec<(String, String)> = servers()?.into_iter().map(|server| (server.country, server.country_name)).collect();
    countries.sort_unstable();
    countries.dedup_by(|a, b| a.0 == b.0);
    Ok(countries)
}

/// 1.0 for a line of 50 Mbit/s or more, up to 1.5 for an unknown or very slow one.
fn speed_factor(speed: u64) -> f64 {
    const FULL: f64 = 50_000_000.0;
    1.0 + 0.5 * (1.0 - (speed as f64).min(FULL) / FULL)
}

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

#[cfg(test)]
mod tests {
    use super::*;
    const CA: &str = "-----BEGIN CERTIFICATE-----\nTUlJQ0FURVNU\n-----END CERTIFICATE-----";
    const KEY: &str = "-----BEGIN PRIVATE KEY-----\nTUlJS0VZVEVTVA==\n-----END PRIVATE KEY-----";

    fn profile(remote: &str, extra: &str) -> String {
        format!("client\ndev tun\nproto tcp\nremote {remote} 443\ncipher AES-128-CBC\nauth SHA1\n{extra}\n\
            #auth-user-pass\n<ca>\n{CA}\n</ca>\n<cert>\n{CA}\n</cert>\n<key>\n{KEY}\n</key>\n")
    }
    fn row(ip: &str, score: u64, country: &str, profile: &str) -> String {
        let encoded = base64::engine::general_purpose::STANDARD.encode(profile);
        format!("public-vpn-1,{ip},{score},12,100000000,Japan,{country},5,1000,10,100,2weeks,Volunteer, Tokyo,Hello, world,{encoded}\r")
    }

    #[test]
    fn keeps_only_checked_directives() {
        let text = format!("*vpn_servers\r\n#HostName,IP,Score\r\n{}\n*\r\n",
            row("219.100.37.1", 10, "JP", &profile("219.100.37.1", "up /bin/evil\nscript-security 2\nroute 0.0.0.0 0.0.0.0")));
        let servers = parse(&text).unwrap();
        assert_eq!(servers.len(), 1);
        let (server, body) = &servers[0];
        assert_eq!((server.port, server.tcp, server.country.as_str()), (443, true, "jp"));
        assert!(body.starts_with("cipher AES-128-CBC\nauth SHA1\n<ca>\n"));
        for unwanted in ["up ", "script-security", "route ", "remote ", "dev "] { assert!(!body.contains(unwanted), "{unwanted}"); }
    }

    #[test]
    fn skips_servers_that_fail_checks_and_orders_by_score() {
        let text = [
            "*vpn_servers".to_owned(),
            row("219.100.37.1", 10, "JP", &profile("219.100.37.1", "")),
            row("219.100.37.2", 50, "JP", &profile("219.100.37.2", "")),
            // Points somewhere other than its listed address.
            row("219.100.37.3", 90, "JP", &profile("203.0.113.9", "")),
            // A private address.
            row("192.168.1.1", 90, "JP", &profile("192.168.1.1", "")),
            // An unsupported cipher.
            row("219.100.37.4", 90, "JP", &profile("219.100.37.4", "cipher BF-CBC")),
            row("219.100.37.5", 90, "J1", &profile("219.100.37.5", "")),
            "*".to_owned(),
        ].join("\n");
        let ips: Vec<_> = parse(&text).unwrap().into_iter().map(|(server, _)| server.ip.to_string()).collect();
        assert_eq!(ips, ["219.100.37.2", "219.100.37.1"]);
        assert!(parse("<html>").is_err());
    }

    #[test]
    fn summary_round_trips_and_filters_regions() {
        let servers = vec![
            Server { ip: "219.100.37.1".parse().unwrap(), port: 1194, tcp: false, country: "jp".into(), country_name: "Japan".into(), score: 9, speed: 80_000_000 },
            Server { ip: "198.51.100.2".parse().unwrap(), port: 443, tcp: true, country: "kr".into(), country_name: "Korea Republic of".into(), score: 5, speed: 0 },
        ];
        let text: String = servers.iter().map(|server| format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            server.ip, server.port, server.protocol(), server.country, server.score, server.speed, server.country_name)).collect();
        assert_eq!(parse_summary(&text), servers);
        // A service from before the speed column.
        let old = parse_summary("219.100.37.1\t1194\tudp\tjp\t9\tJapan\n");
        assert_eq!((old[0].speed, old[0].country_name.as_str()), (0, "Japan"));
        assert_eq!(candidates(servers.clone(), "kr", "auto", false), vec![servers[1].clone()]);
        assert_eq!(candidates(servers.clone(), "auto", "auto", false).len(), 2);
        assert_eq!(candidates(servers.clone(), "auto", "udp", false), vec![servers[0].clone()]);
        assert!(speed_factor(80_000_000) < speed_factor(10_000_000) && speed_factor(0) == 1.5);
        assert!(valid_region("jp") && valid_region("auto"));
        assert!(!valid_region("JP") && !valid_region("--config") && !valid_region("j"));
    }
}
