//! Riseup gateway choice, credentials and OpenVPN profile, as on the desktop.
//!
//! Gateway parsing, ordering and the DNS verdicts that steer encrypted DNS
//! away from exits where Quad9 refuses lookups are the desktop's own code
//! (riseup_directory.rs); this module adds the Android storage and pings.
use crate::riseup_directory::{gateways, valid_region, Gateway};
use crate::riseup_state;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const CREDENTIALS: &str = "/usr/local/mustela/state/riseup";
/// Bumped when Android reports a new default network: rankings are per network.
static NETWORK: AtomicU64 = AtomicU64::new(0);

pub(crate) fn network_changed() { NETWORK.fetch_add(1, Ordering::Relaxed); }

/// Fetches Riseup's CA and client certificate as the desktop service does
/// (riseup_state.rs).
fn prepare_credentials() -> Result<std::path::PathBuf, String> {
    let dir = crate::sys::path(CREDENTIALS);
    crate::user::private_dir(&dir)?;
    riseup_state::prepare_credentials(&dir, crate::control_http::control_get)?;
    Ok(dir)
}

fn fetch_directory() -> Result<String, String> { crate::control_http::control_get("riseup-gateways") }

/// Riseup's gateway directory, cached as on the desktop (riseup_state.rs).
fn directory() -> Result<String, String> { riseup_state::directory(&fetch_directory, fetch_directory) }

pub(crate) fn regions(protocol: &str) -> Result<String, String> {
    if !matches!(protocol, "udp" | "tcp") { return Err("Unknown Riseup protocol.".into()); }
    riseup_state::regions(&directory()?, protocol)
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

pub(crate) use riseup_state::{forget_tried, location, record_dns, remember_gateway};

/// The OpenVPN 3 profile: the desktop's parts (openvpn_profile.rs), with
/// Android's tun builder and IPv6 blocked, as OpenVPN tunnels here carry none.
fn profile(credentials: &std::path::Path, protocol: &str, endpoints: &[SocketAddr]) -> Result<String, String> {
    Ok(format!("client\ndev tun\nnobind\nredirect-gateway def1\nblock-ipv6\n{}{}",
        crate::openvpn_profile::riseup_credentials(credentials)?, crate::openvpn_profile::remotes(protocol, endpoints)))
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
    let endpoints = riseup_state::endpoints(&mut ranked, region, protocol, mode, guard);
    if endpoints.is_empty() { return Err("No Riseup gateways available".into()); }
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
    use std::fs;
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
