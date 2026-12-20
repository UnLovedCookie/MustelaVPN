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
use gotatun::{device::{build, Peer}, tun::{channel::new_udp_tun_channel, MtuWatcher},
    x25519::{PublicKey, StaticSecret}};
use std::{net::{Ipv4Addr, Ipv6Addr, SocketAddr}, time::{Duration, Instant}};

/// How long the endpoints get to answer.
const BUDGET: Duration = Duration::from_millis(900);

/// The service's answer to `WARP_REQUEST`.
pub(crate) fn service_warp() -> Result<String, String> {
    let Ok((profile, endpoint)) = crate::wireguard::pinned_profile(Provider::Warp, true) else { return Ok(none()) };
    let endpoints = crate::wireguard_profile::endpoints(Provider::Warp, endpoint);
    Ok(match time(&profile, &endpoints, BUDGET) {
        Some((at, time)) => crate::object(&[("ms", format!("{:.1}", time.as_secs_f64() * 1000.0)), ("port", at.port().to_string())]),
        None => none(),
    })
}

fn none() -> String { crate::object(&[("none", "true".into())]) }

/// The fastest completed handshake of `profile`'s peer over any of `endpoints`
/// within `budget`: the endpoint that answered and how long it took.
fn time(profile: &str, endpoints: &[SocketAddr], budget: Duration) -> Option<(SocketAddr, Duration)> {
    let key = crate::wireguard_profile::parse(profile, *endpoints.first()?).ok()?;
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().ok()?;
    let found = runtime.block_on(async {
        let mut probes = tokio::task::JoinSet::new();
        for &endpoint in endpoints {
            let (private, public, preshared) = (key.private_key, key.public_key, key.preshared_key);
            probes.spawn(async move { handshake(private, public, preshared, endpoint, true).await.map(|time| (endpoint, time)) });
        }
        tokio::time::timeout(budget, async {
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

async fn handshake(private: [u8; 32], public: [u8; 32], preshared: Option<[u8; 32]>, endpoint: SocketAddr, marked: bool) -> Option<Duration> {
    let (tun_tx, tun_rx, _udp) = new_udp_tun_channel(1, Ipv4Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED, MtuWatcher::new(1280));
    let public = PublicKey::from(public);
    let mut peer = Peer::new(public).with_endpoint(endpoint);
    if let Some(psk) = preshared { peer = peer.with_preshared_key(psk); }
    let builder = build().with_udp(crate::stealth::Factory::Udp(crate::stealth::Udp::default()))
        .with_ip_pair(tun_tx, tun_rx).with_private_key(StaticSecret::from(private)).with_peer(peer);
    // The service's own mark (which needs root) keeps the probe off the VPN's routes
    // and past the kill switch.
    #[cfg(unix)]
    let builder = if marked { builder.with_fwmark(MARK.parse().ok()?) } else { builder };
    #[cfg(not(unix))]
    let _ = marked;
    let device = builder.build().await.ok()?;
    let started = Instant::now();
    device.force_handshake(&public).await.ok()?;
    Some(started.elapsed())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> ([u8; 32], [u8; 32]) {
        let mut private = [0u8; 32];
        crate::sys::random(&mut private).unwrap();
        (private, PublicKey::from(&StaticSecret::from(private)).to_bytes())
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
        let ran = runtime.block_on(async { tokio::time::timeout(Duration::from_secs(3), handshake(client, server_public, None, there, false)).await });
        assert!(ran.unwrap().is_some());
        let none = runtime.block_on(async { tokio::time::timeout(Duration::from_millis(300), handshake(client, server_public, None, silent, false)).await });
        assert!(none.is_err() || none.unwrap().is_none());
    }
}
