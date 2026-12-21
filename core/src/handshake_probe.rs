//! Times a real WireGuard handshake, in process: a GotaTun device with no
//! adapter (its packets go to a channel nobody reads) sends the initiation
//! from the system UDP socket and waits for the server's reply. Unlike a TCP
//! round trip, it shows that this network passes WireGuard to that server and
//! how long the server takes, on every connect, with nothing cached.
//!
//! It runs in the service, which holds the keys. Several endpoints race at
//! once and the first handshake wins, so WARP's ports that a network drops
//! cost nothing.
use crate::wireguard::Provider;
#[cfg(unix)]
use crate::gota::MARK;
use gotatun::{device::{build, Peer}, x25519::{PublicKey, StaticSecret}};
use std::{net::SocketAddr, sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex}, time::{Duration, Instant}};

/// How long the endpoints get to answer.
const BUDGET: Duration = Duration::from_millis(900);
/// The speed burst: how long it counts, and how long setup and the burst may take.
const BURST: Duration = Duration::from_millis(700);
const SPEED_BUDGET: Duration = Duration::from_millis(3000);

/// The service's answer to `crate::auto::HANDSHAKE_REQUEST`: the handshake time
/// and port, and the download speed of a short burst through that same tunnel.
pub(crate) fn service_warp() -> Result<String, String> {
    let Ok((profile, endpoint)) = crate::wireguard::pinned_profile(Provider::Warp, true) else { return Ok(none()) };
    let endpoints = crate::wireguard_profile::endpoints(Provider::Warp, endpoint);
    Ok(match time(&profile, &endpoints, BUDGET, true) {
        Some(found) => {
            let mut fields = vec![("ms", format!("{:.1}", found.handshake.as_secs_f64() * 1000.0)), ("port", found.endpoint.port().to_string())];
            if let Some(mbps) = found.mbps { fields.push(("mbps", format!("{mbps:.1}"))); }
            crate::object(&fields)
        }
        None => none(),
    })
}

fn none() -> String { crate::object(&[("none", "true".into())]) }

struct Found { endpoint: SocketAddr, handshake: Duration, mbps: Option<f64> }

/// The fastest completed handshake of `profile`'s peer over any of `endpoints`
/// within `budget`, and with `speed`, a short download through that tunnel.
fn time(profile: &str, endpoints: &[SocketAddr], budget: Duration, speed: bool) -> Option<Found> {
    let key = crate::wireguard_profile::parse(profile, *endpoints.first()?).ok()?;
    let local = key.addresses.iter().find_map(|network| match network.ip() { std::net::IpAddr::V4(ip) => Some(ip), _ => None });
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().ok()?;
    // The server's address, looked up beside the handshakes.
    let server = Arc::new(Mutex::new(speed.then(|| std::thread::spawn(|| {
        std::net::ToSocketAddrs::to_socket_addrs(&(crate::tunnel_speed::HOST, 443)).ok()?
            .find_map(|address| match address.ip() { std::net::IpAddr::V4(ip) => Some(ip), _ => None })
    }))));
    let won = Arc::new(AtomicBool::new(false));
    let found = runtime.block_on(async {
        let mut probes = tokio::task::JoinSet::new();
        for &endpoint in endpoints {
            let (private, public, preshared) = (key.private_key, key.public_key, key.preshared_key);
            let (server, won) = (server.clone(), won.clone());
            probes.spawn(async move {
                let (link, deliver, collect) = crate::tunnel_speed::wire();
                let device = start(private, public, preshared, endpoint, true, deliver, collect).await?;
                let started = Instant::now();
                device.force_handshake(&PublicKey::from(public)).await.ok()?;
                let handshake = started.elapsed();
                // Only the first tunnel up reports, and gets the burst, so the other
                // ports neither share the line nor answer first without a speed.
                if won.swap(true, Ordering::SeqCst) { return None; }
                let mbps = match local {
                    Some(local) if speed => {
                        let lookup = server.lock().ok()?.take();
                        tokio::task::spawn_blocking(move || {
                            let server = lookup?.join().ok().flatten()?;
                            crate::tunnel_speed::download(link, local, server, BURST, SPEED_BUDGET)
                        }).await.ok().flatten()
                    }
                    _ => None,
                };
                drop(device);
                Some(Found { endpoint, handshake, mbps })
            });
        }
        tokio::time::timeout(if speed { SPEED_BUDGET + budget } else { budget }, async {
            while let Some(done) = probes.join_next().await {
                if let Ok(Some(found)) = done { return Some(found); }
            }
            None
        }).await.ok().flatten()
    });
    // Dropping the devices stops them; do not wait for the losers.
    runtime.shutdown_background();
    found
}

async fn start(private: [u8; 32], public: [u8; 32], preshared: Option<[u8; 32]>, endpoint: SocketAddr, marked: bool,
    deliver: crate::tunnel_speed::Deliver, collect: crate::tunnel_speed::Collect) -> Option<gotatun::device::Device<(crate::stealth::Factory, crate::tunnel_speed::Deliver, crate::tunnel_speed::Collect)>> {
    // Without allowed IPs the device drops every packet to and from the peer.
    let mut peer = Peer::new(PublicKey::from(public)).with_endpoint(endpoint)
        .with_allowed_ips(["0.0.0.0/0".parse::<ipnetwork::IpNetwork>().ok()?]);
    if let Some(psk) = preshared { peer = peer.with_preshared_key(psk); }
    let builder = build().with_udp(crate::stealth::Factory::Udp(crate::stealth::Udp::default()))
        .with_ip_pair(deliver, collect).with_private_key(StaticSecret::from(private)).with_peer(peer);
    // The service's own mark (which needs root) keeps the probe off the VPN's routes
    // and past the kill switch.
    #[cfg(unix)]
    let builder = if marked { builder.with_fwmark(MARK.parse().ok()?) } else { builder };
    #[cfg(not(unix))]
    let _ = marked;
    builder.build().await.ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use gotatun::{tun::{channel::new_udp_tun_channel, MtuWatcher}};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn keys() -> ([u8; 32], [u8; 32]) {
        let mut private = [0u8; 32];
        crate::sys::random(&mut private).unwrap();
        (private, PublicKey::from(&StaticSecret::from(private)).to_bytes())
    }

    async fn handshake(private: [u8; 32], public: [u8; 32], endpoint: SocketAddr) -> Option<Duration> {
        let (_link, deliver, collect) = crate::tunnel_speed::wire();
        let device = start(private, public, None, endpoint, false, deliver, collect).await?;
        let started = Instant::now();
        device.force_handshake(&PublicKey::from(public)).await.ok()?;
        Some(started.elapsed())
    }

    #[test]
    fn times_a_handshake_with_a_local_peer_and_not_a_silent_port() {
        let ((client, client_public), (server, server_public)) = (keys(), keys());
        let port = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port();
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let (tun_tx, tun_rx, _udp) = new_udp_tun_channel(1, Ipv4Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED, MtuWatcher::new(1280));
        let _peer = runtime.block_on(build().with_udp(crate::stealth::Factory::Udp(crate::stealth::Udp::default()))
            .with_ip_pair(tun_tx, tun_rx).with_private_key(StaticSecret::from(server)).with_listen_port(port)
            .with_peer(Peer::new(PublicKey::from(client_public))).build()).unwrap();
        let there = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let silent = SocketAddr::from((Ipv4Addr::LOCALHOST, port.wrapping_add(1).max(1024)));
        let ran = runtime.block_on(async { tokio::time::timeout(Duration::from_secs(3), handshake(client, server_public, there)).await });
        assert!(ran.unwrap().is_some());
        let none = runtime.block_on(async { tokio::time::timeout(Duration::from_millis(300), handshake(client, server_public, silent)).await });
        assert!(none.is_err() || none.unwrap().is_none());
    }
}
