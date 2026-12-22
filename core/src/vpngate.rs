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
use crate::user;
use base64::Engine as _;
use std::{fs, net::{Ipv4Addr, SocketAddr, SocketAddrV4}, time::{Duration, Instant}};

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
    if !crate::riseup_servers::directory::public_ipv4(ip) { return Err("VPN Gate listed a non-public address".into()); }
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
        crate::riseup_servers::directory::pem_blocks(block.as_bytes(), labels).map(Some)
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
    Ok(summary(&service_list()?.into_iter().map(|(server, _)| server).collect::<Vec<_>>()))
}

fn summary(servers: &[Server]) -> String {
    servers.iter().map(|server| format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        server.ip, server.port, server.protocol(), server.country, server.score, server.speed, server.country_name)).collect()
}

/// The endpoint, transport and profile body of a listed server, for the service.
pub(crate) fn service_profile(ip: Ipv4Addr) -> Result<(SocketAddrV4, bool, String), String> {
    let file = cache_file();
    let text = fs::read_to_string(&file).map_err(|_| "Refresh the VPN Gate server list first.")?;
    let (server, body) = parse(&text)?.into_iter().find(|(server, _)| server.ip == ip)
        .ok_or("That VPN Gate server is no longer listed.")?;
    Ok((SocketAddrV4::new(server.ip, server.port), server.tcp, body))
}

pub(crate) fn parse_summary(text: &str) -> Vec<Server> {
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

pub(crate) fn servers() -> Result<Vec<Server>, String> {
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

/// How many answering servers one connect tries, until `BUDGET` is spent.
/// Of 99 listed servers, 29 never answered and about half of the others
/// refused at any one moment (AUTH_FAILED), so several refusals in a row are normal.
pub(crate) const MAX_TRIES: usize = 12;
pub(crate) const BUDGET: Duration = Duration::from_secs(60);
/// How long one server gets to connect.
pub(crate) const SERVER_WAIT: Duration = Duration::from_secs(10);
/// Most servers asked at once, which an entry layer has to route one by one.
const MAX_ASKED: usize = 48;
/// How long servers get to answer: a far TCP server takes two round trips.
pub(crate) const ANSWER_WAIT: Duration = Duration::from_millis(1500);
/// How much longer to listen once `MAX_TRIES` servers have answered.
const LAST_CALL: Duration = Duration::from_millis(200);
/// The service request for `answering`, followed by a region and a protocol.
/// The service asks, as it can open the kill switch for its own packets.
pub(crate) const ANSWERING: &str = "vpngate-answering ";

/// Servers that failed recently: encrypted DNS did not work through them
/// (some block the encrypted resolvers), or they did not connect or forward
/// traffic. Later connects try them last for a while. Not for long: a server
/// that refuses is often just full, and takes the next connection.
static FAILED: std::sync::Mutex<Vec<(Ipv4Addr, Instant)>> = std::sync::Mutex::new(Vec::new());
const RETRY_AFTER: Duration = Duration::from_secs(10 * 60);

/// Remembers that `ip` failed. Returns true when it was not already known to
/// fail, so another server is worth trying.
pub(crate) fn remember_failure(ip: Ipv4Addr) -> bool {
    let Ok(mut failed) = FAILED.lock() else { return false; };
    failed.retain(|(_, when)| when.elapsed() < RETRY_AFTER);
    if failed.iter().any(|(known, _)| *known == ip) { return false; }
    failed.push((ip, Instant::now()));
    true
}

/// Records that encrypted DNS failed on the server of session `uuid`.
/// Returns true when that server was not already known to fail, so another
/// server is worth trying.
pub(crate) fn record_dns_failure(uuid: &str) -> bool {
    let Some(ip) = crate::openvpn::connected_gateway(uuid) else { return false; };
    let first = remember_failure(ip);
    if first { crate::diagnostic("WARN", &format!("Encrypted DNS failed on VPN Gate server {ip}; trying it last for 10 minutes.")); }
    first
}

fn recently_failed(ip: Ipv4Addr) -> bool {
    FAILED.lock().is_ok_and(|failed| failed.iter().any(|(known, when)| *known == ip && when.elapsed() < RETRY_AFTER))
}

/// The servers worth asking for a region and protocol (udp, tcp or auto),
/// nearest first by this computer's time zone, a slow line counting as further.
pub(crate) fn nearest(list: Vec<Server>, region: &str, protocol: &str) -> Result<Vec<Server>, String> {
    let servers: Vec<Server> = list.into_iter().filter(|server| (region == "auto" || server.country == region)
        && (protocol == "auto" || server.protocol() == protocol)).collect();
    if servers.is_empty() { return Err("VPN Gate lists no servers for that region and protocol right now. Choose another region.".into()); }
    let choices: Vec<_> = servers.iter().map(|server| crate::auto::fastest::Candidate {
        place: crate::auto::fastest::country_place(&server.country),
        factor: speed_factor(server.speed),
        ..crate::auto::fastest::Candidate::new(server.endpoint(), server.country.clone())
    }).collect();
    Ok(crate::auto::fastest::order(&choices, false).into_iter().take(MAX_ASKED).map(|(index, _)| servers[index].clone()).collect())
}

/// The servers that answer OpenVPN's opening packet now, fastest first. All
/// are asked at once, so the many dead ones in the list cost nothing.
pub(crate) fn answering(servers: Vec<Server>) -> Result<Vec<Server>, String> {
    // A second round covers lost packets.
    for _ in 0..2 {
        crate::attempt::check()?;
        let answered = ask(&servers);
        if !answered.is_empty() {
            crate::diagnostic("INFO", &format!("{} of {} VPN Gate servers answered.", answered.len(), servers.len()));
            return Ok(answered);
        }
    }
    Err(format!("None of the {} VPN Gate servers for that region and protocol answered. Choose another region or protocol.", servers.len()))
}

fn ask(servers: &[Server]) -> Vec<Server> {
    let (sender, receiver) = std::sync::mpsc::channel();
    for (index, server) in servers.iter().enumerate() {
        let (sender, endpoint, tcp) = (sender.clone(), server.endpoint(), server.tcp);
        // Detached: each ends by itself within `ANSWER_WAIT`.
        let spawned = std::thread::Builder::new().name("mustela-probe".into()).spawn(move || {
            let _ = sender.send((index, crate::auto::udp_probe::openvpn_now(endpoint, tcp, ANSWER_WAIT)));
        });
        if spawned.is_err() { break; }
    }
    drop(sender);
    let mut deadline = Instant::now() + ANSWER_WAIT;
    let mut answered = Vec::new();
    while let Ok((index, time)) = receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        let Some(time) = time else { continue };
        answered.push((time.mul_f64(speed_factor(servers[index].speed)), index));
        if answered.len() == MAX_TRIES { deadline = deadline.min(Instant::now() + LAST_CALL); }
    }
    answered.sort_unstable();
    answered.into_iter().map(|(_, index)| servers[index].clone()).collect()
}

/// The service's answer to `ANSWERING`, in the form of `service_summary`.
pub(crate) fn service_answering(args: &str) -> Result<String, String> {
    let (region, protocol) = args.split_once(' ').filter(|(region, protocol)| valid_region(region) && matches!(*protocol, "auto" | "udp" | "tcp"))
        .ok_or("Invalid VPN Gate request.")?;
    let list = service_list()?.into_iter().map(|(server, _)| server).collect();
    Ok(summary(&answering(nearest(list, region, protocol)?)?))
}

/// The answering servers one connect tries, those that failed recently last.
pub(crate) fn to_try(mut answered: Vec<Server>) -> Vec<Server> {
    answered.sort_by_key(|server| recently_failed(server.ip));
    answered.truncate(MAX_TRIES);
    answered
}

/// 1.0 for a line of 50 Mbit/s or more, up to 1.5 for an unknown or very slow one.
fn speed_factor(speed: u64) -> f64 {
    const FULL: f64 = 50_000_000.0;
    1.0 + 0.5 * (1.0 - (speed as f64).min(FULL) / FULL)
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
        assert_eq!(parse_summary(&summary(&servers)), servers);
        // A service from before the speed column.
        let old = parse_summary("219.100.37.1\t1194\tudp\tjp\t9\tJapan\n");
        assert_eq!((old[0].speed, old[0].country_name.as_str()), (0, "Japan"));
        assert_eq!(nearest(servers.clone(), "kr", "auto").unwrap(), vec![servers[1].clone()]);
        assert_eq!(nearest(servers.clone(), "auto", "auto").unwrap().len(), 2);
        assert_eq!(nearest(servers.clone(), "auto", "udp").unwrap(), vec![servers[0].clone()]);
        assert!(nearest(servers.clone(), "us", "auto").is_err());
        assert!(speed_factor(80_000_000) < speed_factor(10_000_000) && speed_factor(0) == 1.5);
        assert!(valid_region("jp") && valid_region("auto"));
        assert!(!valid_region("JP") && !valid_region("--config") && !valid_region("j"));
    }

    /// A local OpenVPN server that answers one opening packet over TCP or UDP.
    fn local(tcp: bool) -> Server {
        use std::io::{Read, Write};
        const RESET: [u8; 14] = [8 << 3, 9, 9, 9, 9, 9, 9, 9, 9, 0, 0, 0, 0, 0];
        let port = if tcp {
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0u8; 16];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(request[..3], [0, 14, 7 << 3]);
                stream.write_all(&[&[0, 14], &RESET[..]].concat()).unwrap();
            });
            port
        } else {
            let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = socket.local_addr().unwrap().port();
            std::thread::spawn(move || {
                let (_, peer) = socket.recv_from(&mut [0u8; 64]).unwrap();
                socket.send_to(&RESET, peer).unwrap();
            });
            port
        };
        Server { ip: Ipv4Addr::LOCALHOST, port, tcp, country: "jp".into(), country_name: "Japan".into(), score: 1, speed: 80_000_000 }
    }

    #[test]
    fn only_servers_that_answer_openvpn_are_tried() {
        // Open, but not an OpenVPN server: it accepts and says nothing.
        let mute = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let silent = Server { port: mute.local_addr().unwrap().port(), ..local(true) };
        let (udp, tcp) = (local(false), local(true));
        let answered = answering(vec![silent.clone(), udp.clone(), tcp.clone()]).unwrap();
        assert!(answered.len() == 2 && answered.contains(&udp) && answered.contains(&tcp), "{answered:?}");
        assert!(answering(vec![silent]).is_err());
    }

    #[test]
    fn servers_that_failed_recently_are_tried_last() {
        let server = |ip: &str| Server { ip: ip.parse().unwrap(), port: 443, tcp: true, country: "jp".into(), country_name: "Japan".into(), score: 1, speed: 0 };
        let (failed, good) = (server("198.51.100.77"), server("198.51.100.78"));
        assert!(remember_failure(failed.ip) && !remember_failure(failed.ip));
        assert_eq!(to_try(vec![failed.clone(), good.clone()]), [good, failed]);
    }
}
