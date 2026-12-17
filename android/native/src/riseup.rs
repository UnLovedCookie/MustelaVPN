//! Riseup gateway choice, credentials and OpenVPN profile, as on the desktop.
//!
//! Gateway parsing, ordering and the DNS verdicts that steer encrypted DNS
//! away from exits where Quad9 refuses lookups are the desktop's own code
//! (riseup_directory.rs); this module adds the Android storage and pings.
use crate::riseup_directory::{current, gateways, now, order_by_dns, parse_verdicts, pem_blocks, prefer_saved_gateway,
    tcp_port_rank, valid_region, Gateway};
use crate::user;
use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const CREDENTIALS: &str = "/usr/local/mustela/state/riseup";
const VERDICTS: &str = "dns-verdicts";
/// Bumped when Android reports a new default network: rankings are per network.
static NETWORK: AtomicU64 = AtomicU64::new(0);

pub(crate) fn network_changed() { NETWORK.fetch_add(1, Ordering::Relaxed); }

fn riseup_dir() -> Result<std::path::PathBuf, String> {
    let dir = user::data_dir()?.join("riseup");
    user::private_dir(&dir)?;
    Ok(dir)
}


fn read_credential(path: &std::path::Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    fs::File::open(path).and_then(|file| file.take(65_537).read_to_end(&mut bytes)).map_err(|error| error.to_string())?;
    if bytes.len() > 65_536 { return Err("Riseup credential file is too large.".into()); }
    Ok(bytes)
}

/// Fetches Riseup's CA (refreshed daily) and a client certificate, as the
/// desktop service does, and checks both with OpenSSL before saving them.
fn prepare_credentials() -> Result<std::path::PathBuf, String> {
    use crate::riseup_pem::{validate_ca, validate_client};
    let dir = crate::sys::path(CREDENTIALS);
    user::private_dir(&dir)?;
    let (ca_path, client_path) = (dir.join("ca.pem"), dir.join("client.pem"));
    let fresh_ca = fs::metadata(&ca_path).ok().and_then(|meta| meta.modified().ok())
        .and_then(|modified| modified.elapsed().ok()).is_some_and(|age| age < Duration::from_secs(86_400));
    if (!fresh_ca && !crate::kill_switch::armed()) || read_credential(&ca_path).and_then(|bytes| validate_ca(&bytes)).is_err() {
        let ca = crate::control_http::control_get("riseup-ca")?;
        validate_ca(ca.as_bytes())?;
        user::write_private(&ca_path, ca.as_bytes())?;
    }
    if read_credential(&client_path).and_then(|bytes| validate_client(&bytes)).is_err() {
        let client = crate::control_http::control_get("riseup-cert")?;
        validate_client(client.as_bytes())?;
        user::write_private(&client_path, client.as_bytes())?;
    }
    Ok(dir)
}

/// Riseup's gateway list, fetched at most every five minutes and kept for
/// when it cannot be fetched.
fn directory() -> Result<String, String> {
    static CACHE: Mutex<Option<(Instant, String)>> = Mutex::new(None);
    let mut cache = CACHE.lock().map_err(|_| "Riseup directory cache is unavailable.")?;
    if let Some((since, text)) = cache.as_ref() {
        if since.elapsed() < Duration::from_secs(300) { return Ok(text.clone()); }
    }
    let file = riseup_dir()?.join("gateways.json");
    let text = match crate::control_http::control_get("riseup-gateways").and_then(|text| {
        gateways(&text, "auto", "udp").or_else(|_| gateways(&text, "auto", "tcp"))?;
        user::write_private(&file, text.as_bytes())?;
        Ok(text)
    }) {
        Ok(text) => text,
        Err(error) => {
            crate::attempt::check()?;
            crate::log::warn(&format!("Riseup directory: {error}; using the saved copy."));
            fs::read_to_string(&file).map_err(|_| error)?
        }
    };
    *cache = Some((Instant::now(), text.clone()));
    Ok(text)
}

pub(crate) fn regions(protocol: &str) -> Result<String, String> {
    if !matches!(protocol, "udp" | "tcp") { return Err("Unknown Riseup protocol.".into()); }
    let mut entries = gateways(&directory()?, "auto", protocol)?;
    entries.sort_by(|a, b| a.label.cmp(&b.label).then(a.region.cmp(&b.region)));
    entries.dedup_by(|a, b| a.region == b.region);
    let rows = entries.iter().map(|entry| crate::object(&[("id", crate::quote(&entry.region)), ("name", crate::quote(&entry.label))]))
        .collect::<Vec<_>>().join(",");
    Ok(crate::object(&[("ok", "true".into()), ("regions", format!("[{rows}]"))]))
}

/// One ICMP echo over a protected datagram socket, which Android allows
/// without privileges. Milliseconds, or None after 400 ms.
fn ping(ip: Ipv4Addr) -> Option<f64> {
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::IPPROTO_ICMP) };
    if raw < 0 { return None; }
    // SAFETY: socket() returned a new descriptor.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    if !crate::bridge::protect(socket.as_raw_fd()) { return None; }
    // Echo request; the kernel sets the identifier and checksum.
    let mut request = [0u8; 16];
    request[0] = 8;
    request[7] = 1;
    let address = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t, sin_port: 0,
        sin_addr: libc::in_addr { s_addr: u32::from(ip).to_be() }, sin_zero: [0; 8],
    };
    let started = Instant::now();
    let sent = unsafe { libc::sendto(socket.as_raw_fd(), request.as_ptr().cast(), request.len(), 0,
        std::ptr::addr_of!(address).cast(), std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t) };
    if sent < 0 { return None; }
    let deadline = started + Duration::from_millis(400);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() { return None; }
        let mut event = libc::pollfd { fd: socket.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        if unsafe { libc::poll(&mut event, 1, left.as_millis().max(1) as libc::c_int) } <= 0 { return None; }
        let mut reply = [0u8; 64];
        let read = unsafe { libc::recv(socket.as_raw_fd(), reply.as_mut_ptr().cast(), reply.len(), libc::MSG_DONTWAIT) };
        // A connected-less ping socket only receives replies to its own identifier.
        if read >= 8 && reply[0] == 0 { return Some(started.elapsed().as_secs_f64() * 1000.0); }
    }
}

/// Gateways for `region`, fastest first. With the kill switch on they are
/// not pinged, as on the desktop, so no packet leaves outside a tunnel.
fn ranked(region: &str, protocol: &str) -> Result<Vec<(Gateway, Option<f64>)>, String> {
    type Ranking = Vec<(Gateway, Option<f64>)>;
    static ORDER: Mutex<Option<(String, Instant, Ranking)>> = Mutex::new(None);
    let text = directory()?;
    let list = gateways(&text, region, protocol)?;
    if list.is_empty() { return Err("No Riseup gateways available".into()); }
    if crate::kill_switch::armed() { return Ok(list.into_iter().map(|gateway| (gateway, None)).collect()); }
    let key = format!("{region}/{protocol}/{}/{}", NETWORK.load(Ordering::Relaxed), text.len());
    if let Ok(order) = ORDER.lock() {
        if let Some((known, since, value)) = order.as_ref() {
            if *known == key && since.elapsed() < Duration::from_secs(120) { return Ok(value.clone()); }
        }
    }
    let mut results: Vec<_> = std::thread::scope(|scope| {
        let source = crate::attempt::source();
        let jobs: Vec<_> = list.into_iter().map(|gateway| scope.spawn(move || {
            let measured = crate::attempt::scoped(source, || if crate::attempt::cancelled() { None } else { ping(gateway.ip) });
            (gateway, measured)
        })).collect();
        jobs.into_iter().filter_map(|job| job.join().ok()).collect()
    });
    results.sort_by(|a: &(Gateway, Option<f64>), b| a.1.unwrap_or(f64::INFINITY).total_cmp(&b.1.unwrap_or(f64::INFINITY)));
    if let Ok(mut order) = ORDER.lock() { *order = Some((key, Instant::now(), results.clone())); }
    Ok(results)
}

fn hint(region: &str, mode: &str) -> Result<std::path::PathBuf, String> {
    Ok(riseup_dir()?.join(format!("last-udp-{region}-{mode}")))
}

// A refused gateway is never marked bad: refusals come and go. It only moves
// to the back while this connect retries on other gateways, as on the desktop.
static GOOD_CACHE: Mutex<Option<Vec<(Ipv4Addr, u64)>>> = Mutex::new(None);
static TRIED: Mutex<Vec<Ipv4Addr>> = Mutex::new(Vec::new());

fn with_good<T>(change: impl FnOnce(&mut Vec<(Ipv4Addr, u64)>) -> T) -> Option<T> {
    let path = riseup_dir().ok()?.join(VERDICTS);
    let mut cache = GOOD_CACHE.lock().ok()?;
    let list = cache.get_or_insert_with(|| parse_verdicts(&fs::read_to_string(&path).unwrap_or_default(), now()));
    // The app process can live for days, so expire entries in memory as well.
    let at = now();
    list.retain(|(_, when)| current(*when, at));
    Some(change(list))
}

/// Records whether encrypted DNS worked through `gateway`: `worked` false
/// means the resolver refused it (rcode 5). A refusal is kept only until this
/// connect ends. Returns true after a refusal, so another gateway is worth trying.
pub(crate) fn record_dns(gateway: Ipv4Addr, worked: bool) -> bool {
    if !worked {
        if let Ok(mut tried) = TRIED.lock() { if !tried.contains(&gateway) { tried.push(gateway); } }
    }
    with_good(|list| {
        let known = list.iter().any(|(known, _)| *known == gateway);
        list.retain(|(known, _)| *known != gateway);
        if worked { list.push((gateway, now())); }
        if worked || known {
            let text: String = list.iter().map(|(ip, when)| format!("{ip} good {when}\n")).collect();
            if let Err(error) = riseup_dir().and_then(|dir| user::write_private(&dir.join(VERDICTS), text.as_bytes())) {
                crate::log::warn(&format!("Could not save Riseup DNS results: {error}"));
            }
        }
    });
    !worked
}

/// Ends a connect's retries: the gateways refused in it are tried normally again.
pub(crate) fn forget_tried() {
    if let Ok(mut tried) = TRIED.lock() { tried.clear(); }
}

/// Remembers a UDP gateway that worked, tried first next time with the kill
/// switch on, when gateways cannot be pinged.
pub(crate) fn remember_gateway(gateway: Ipv4Addr, region: &str, protocol: &str, mode: &str) {
    if protocol != "udp" { return; }
    if let Err(error) = hint(region, mode).and_then(|path| user::write_private(&path, gateway.to_string().as_bytes())) {
        crate::log::warn(&format!("Could not save the working Riseup gateway: {error}"));
    }
}

/// The directory's name for a gateway's location, such as "Paris".
pub(crate) fn location(gateway: Ipv4Addr) -> Option<String> {
    let text = fs::read_to_string(riseup_dir().ok()?.join("gateways.json")).ok()?;
    ["udp", "tcp"].iter().find_map(|protocol| gateways(&text, "auto", protocol).ok()?
        .into_iter().find(|entry| entry.ip == gateway)).map(|entry| entry.label)
}

/// The OpenVPN 3 profile: the desktop's, with the Android tun builder.
fn profile(credentials: &std::path::Path, protocol: &str, endpoints: &[SocketAddr]) -> Result<String, String> {
    let ca = pem_blocks(&read_credential(&credentials.join("ca.pem"))?, &["CERTIFICATE"])?;
    let client = read_credential(&credentials.join("client.pem"))?;
    let key = pem_blocks(&client, &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"])?;
    let cert = pem_blocks(&client, &["CERTIFICATE"])?;
    let mut config = format!("client\ndev tun\nnobind\nremote-cert-tls server\ntls-version-min 1.2\nredirect-gateway def1\nblock-ipv6\n<ca>\n{ca}</ca>\n<cert>\n{cert}</cert>\n<key>\n{key}</key>\n");
    config.push_str(if protocol == "udp" { "server-poll-timeout 5\n" } else { "server-poll-timeout 8\n" });
    let transport = if protocol == "udp" { "udp4" } else { "tcp-client" };
    for endpoint in endpoints {
        config.push_str(&format!("remote {} {} {transport}\n", endpoint.ip(), endpoint.port()));
    }
    Ok(config)
}

pub(crate) struct Connected {
    pub(crate) session: crate::openvpn::Session,
    pub(crate) message: String,
}

pub(crate) fn connect(region: &str, protocol: &str, mode: &str, guard: bool) -> Result<Connected, String> {
    if !valid_region(region) || !matches!(protocol, "udp" | "tcp") {
        return Err("Choose a supported Riseup region and protocol.".into());
    }
    let source = crate::attempt::source();
    let (credentials, mut ranked) = std::thread::scope(|scope| {
        let credentials = scope.spawn(|| crate::attempt::scoped(source, prepare_credentials));
        let list = ranked(region, protocol);
        let credentials = credentials.join().map_err(|_| "Credential preparation failed".to_string())?;
        Ok::<_, String>((credentials?, list?))
    })?;
    crate::attempt::check()?;
    // Networks that block UDP usually also block 1194/tcp silently, so try web ports first.
    if protocol == "tcp" { for (gateway, _) in &mut ranked { gateway.ports.sort_by_key(|port| tcp_port_rank(*port)); } }
    let port_count = ranked.iter().map(|(gateway, _)| gateway.ports.len()).max().unwrap_or(0);
    let mut endpoints: Vec<SocketAddr> = (0..port_count).flat_map(|index| ranked.iter()
        .filter_map(move |(gateway, _)| gateway.ports.get(index).map(|port| SocketAddr::from((gateway.ip, *port))))).collect();
    if endpoints.is_empty() { return Err("No Riseup gateways available".into()); }
    if guard {
        let saved = hint(region, mode).ok().and_then(|path| fs::read_to_string(path).ok()).and_then(|value| value.parse().ok());
        prefer_saved_gateway(&mut endpoints, saved);
    }
    if mode != "default" {
        let tried = TRIED.lock().map(|tried| tried.clone()).unwrap_or_default();
        with_good(|good| order_by_dns(&mut endpoints, good, &tried));
    }
    endpoints.truncate(96);
    let session = crate::openvpn::start(&profile(&credentials, protocol, &endpoints)?, mode, guard)?;
    let gateway = session.server.and_then(|ip| ranked.iter().find(|(gateway, _)| gateway.ip == ip)
        .map(|(gateway, _)| (ip, gateway.host.clone())));
    let message = gateway.as_ref().map_or_else(|| "VPN activated.".to_owned(),
        |(ip, host)| format!("VPN activated. Connected to {host} ({ip})."));
    Ok(Connected { session, message })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_blocks_ipv6_and_lists_every_remote() {
        let dir = std::env::temp_dir().join(format!("mustela-riseup-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("ca.pem"), "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n").unwrap();
        fs::write(dir.join("client.pem"), "-----BEGIN PRIVATE KEY-----\nREVG\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nR0hJ\n-----END CERTIFICATE-----\n").unwrap();
        let text = profile(&dir, "tcp", &["198.51.100.4:443".parse().unwrap(), "198.51.100.5:80".parse().unwrap()]).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert!(text.contains("block-ipv6\n") && text.contains("dev tun\n") && text.contains("server-poll-timeout 8\n"));
        assert!(text.contains("remote 198.51.100.4 443 tcp-client\nremote 198.51.100.5 80 tcp-client\n"));
        assert!(text.contains("<key>\n-----BEGIN PRIVATE KEY-----\nREVG\n"));
    }
}
