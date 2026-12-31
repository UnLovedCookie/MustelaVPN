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
#[cfg(all(unix, not(target_os = "android")))]
use crate::gota::MARK;
use gotatun::{device::{build, Peer}, x25519::{PublicKey, StaticSecret}};
use tokio_util::sync::CancellationToken;
use std::{net::SocketAddr, sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex}, time::{Duration, Instant}};

/// How long the endpoints get to answer.
const BUDGET: Duration = Duration::from_millis(900);
/// How long each further endpoint waits for the ones before it.
const STAGGER: Duration = Duration::from_millis(300);
/// How long an unanswered initiation waits before another is sent.
const RESEND: Duration = Duration::from_millis(500);
/// How long a tunnel's download may take with its wait for the others' (see `crate::auto::tunnel_speed`).
const WAIT_FOR_BURSTS: Duration = Duration::from_secs(8);
/// Proton's tunnels, over UDP or inside TLS, get a little longer to answer.
const PROFILE_BUDGET: Duration = Duration::from_millis(1000);
/// Stealth needs a TCP connection and TLS first, and Proton's entry sometimes drops the
/// first connection, which the transport retries after 500 ms.
const STEALTH_BUDGET: Duration = Duration::from_millis(2500);

/// The service's answer to `crate::auto::HANDSHAKE_REQUEST`: the handshake time
/// and port, and the download speed of a short burst through that same tunnel.
pub(crate) fn service_warp() -> Result<String, String> {
    let Ok((profile, endpoint)) = crate::wireguard::pinned_profile(Provider::Warp, true) else { return Ok(none()) };
    let endpoints = crate::wireguard_profile::endpoints(Provider::Warp, endpoint);
    Ok(match time(&profile, &endpoints, BUDGET, false, None, now()) {
        Some(found) => {
            let mut fields = vec![("ms", format!("{:.1}", found.handshake.as_secs_f64() * 1000.0)), ("port", found.endpoint.port().to_string())];
            if let Some(mbps) = found.mbps { fields.push(("mbps", format!("{mbps:.1}"))); }
            crate::object(&fields)
        }
        None => none(),
    })
}

fn none() -> String { crate::object(&[("none", "true".into())]) }

/// A completed handshake: how long it took and the burst's speed in Mbit/s, when one ran.
pub(crate) struct Found { pub(crate) endpoint: SocketAddr, pub(crate) handshake: Duration, pub(crate) mbps: Option<f64> }

/// The local agent's sign-in, shared by the tests of Proton's tunnels to one server with one key.
/// Once a tunnel has carried a download the server knows the key, and the next tunnel needs none.
pub(crate) struct Signin { tls: Arc<rustls::ClientConfig>, known: AtomicBool }
impl Signin {
    pub(crate) fn new(tls: Arc<rustls::ClientConfig>) -> Arc<Self> { Arc::new(Self { tls, known: AtomicBool::new(false) }) }
}

/// A WireGuard `profile`'s handshake and speed burst, over UDP or, with `stealth`,
/// inside Proton Stealth's TLS. `signin` signs in to Proton's local agent before the burst.
/// Everything up to the WireGuard handshake happens at once; the handshake waits until `turn` is
/// cancelled. None when nothing answered.
pub(crate) fn profile(profile: &str, stealth: bool, signin: Option<Arc<Signin>>, turn: CancellationToken) -> Option<Found> {
    let endpoint = crate::wireguard_profile::field(profile, "Endpoint")?.parse().ok()?;
    time(profile, &[endpoint], if stealth { STEALTH_BUDGET } else { PROFILE_BUDGET }, stealth, signin, turn)
}

/// A turn that has already come.
pub(crate) fn now() -> CancellationToken {
    let turn = CancellationToken::new();
    turn.cancel();
    turn
}

/// The fastest completed handshake of `profile`'s peer over any of `endpoints`
/// within `budget` of `turn`, and the speed of a short download through that tunnel.
fn time(profile: &str, endpoints: &[SocketAddr], budget: Duration, stealth: bool, signin: Option<Arc<Signin>>, turn: CancellationToken) -> Option<Found> {
    let key = crate::wireguard_profile::parse(profile, *endpoints.first()?).ok()?;
    let local = key.addresses.iter().find_map(|network| match network.ip() { std::net::IpAddr::V4(ip) => Some(ip), _ => None });
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().ok()?;
    // The server's address, looked up beside the handshakes.
    let server = Arc::new(Mutex::new(Some(std::thread::spawn(crate::auto::tunnel_speed::servers))));
    let won = Arc::new(AtomicBool::new(false));
    let cancel = CancellationToken::new();
    let found = runtime.block_on(async {
        let mut probes = tokio::task::JoinSet::new();
        for (index, &endpoint) in endpoints.iter().enumerate() {
            let (private, public, preshared) = (key.private_key, key.public_key, key.preshared_key);
            let (server, won, cancel, signin, turn) = (server.clone(), won.clone(), cancel.clone(), signin.clone(), turn.clone());
            probes.spawn(async move {
                // Each device costs tens of MB of buffers, so the next endpoint starts only when the
                // ones before it have had a moment: the first usually answers and the rest never start.
                tokio::select! {
                    () = tokio::time::sleep(STAGGER * index as u32) => {}
                    () = cancel.cancelled() => return None,
                }
                let (link, deliver, collect) = crate::auto::tunnel_speed::wire();
                let device = start(private, public, preshared, endpoint, true, stealth, deliver, collect).await?;
                tokio::select! {
                    () = turn.cancelled() => {}
                    () = cancel.cancelled() => {}
                }
                let started = Instant::now();
                let peer = PublicKey::from(public);
                // Each endpoint gives up after `budget`, and all stop once one has won.
                let answered = tokio::select! {
                    done = handshake_with_resends(&device, &peer, endpoint, preshared, budget) => done,
                    () = cancel.cancelled() => false,
                };
                let handshake = started.elapsed();
                if !answered && !cancel.is_cancelled() {
                    eprintln!("Mustela VPN probe: no {} handshake with {endpoint} within {} ms", if stealth { "Stealth" } else { "WireGuard" }, handshake.as_millis());
                }
                // Only the first tunnel up reports, and gets the burst, so the other
                // ports neither share the line nor answer first without a speed.
                let found = if answered && !won.swap(true, Ordering::SeqCst) {
                    cancel.cancel();
                    let tunnel = format!("{} to {endpoint}", if stealth { "Stealth" } else { "WireGuard" });
                    // Proton's WireGuard goes first: its Stealth test cannot start before this one ends.
                    let first = signin.is_some() && !stealth;
                    let link = match (signin.as_ref().filter(|signin| !signin.known.load(Ordering::Acquire)), local) {
                        (Some(signin), Some(local)) => crate::proton::agent_signin_in_process(&tunnel, signin.tls.clone(), link, local).await
                            .inspect_err(|why| eprintln!("Mustela VPN speed test over {tunnel}: no speed, {why}")).ok(),
                        _ => Some(link),
                    };
                    let mbps = match (local, link) {
                        (Some(local), Some(link)) => {
                            let lookup = server.lock().ok().and_then(|mut lookup| lookup.take());
                            tokio::task::spawn_blocking(move || {
                                let servers = lookup?.join().ok()?;
                                crate::auto::tunnel_speed::download(&tunnel, link, local, &servers, first)
                            }).await.ok().flatten()
                        }
                        _ => None,
                    };
                    if let (Some(signin), Some(_)) = (signin, mbps) { signin.known.store(true, Ordering::Release); }
                    Some(Found { endpoint, handshake, mbps })
                } else { None };
                // Stop the device properly: dropped on a runtime that is going away it
                // would never free its buffers.
                device.stop().await;
                found
            });
        }
        // Bursts run one at a time, so a burst may wait for the others' before its own.
        let limit = async {
            turn.cancelled().await;
            tokio::time::sleep(budget + WAIT_FOR_BURSTS).await;
        };
        tokio::pin!(limit);
        let mut found = None;
        loop {
            tokio::select! {
                done = probes.join_next() => match done {
                    Some(Ok(Some(winner))) => found = Some(winner),
                    Some(_) => {}
                    None => break,
                },
                () = &mut limit => { cancel.cancel(); probes.abort_all(); break; }
            }
        }
        found
    });
    runtime.shutdown_timeout(Duration::from_millis(300));
    crate::sys::release_memory();
    found
}

/// Waits for the handshake, sending a new initiation every `RESEND` when none was answered: a
/// lost first packet (or a Stealth connection dropped right after TLS) would otherwise cost
/// the whole wait, as WireGuard resends only after 5 s.
pub(crate) async fn handshake_with_resends<T: gotatun::device::DeviceTransports>(device: &gotatun::device::Device<T>, peer: &PublicKey,
    endpoint: SocketAddr, preshared: Option<[u8; 32]>, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|left| !left.is_zero()) else { return false };
        if tokio::time::timeout(left.min(RESEND), device.force_handshake(peer)).await.is_ok_and(|done| done.is_ok()) { return true; }
        // Reset the peer so the next force_handshake sends at once.
        if device.remove_peer(peer).await.is_err() { return false; }
        let Some(fresh) = new_peer(*peer, endpoint, preshared) else { return false };
        if device.add_peer(fresh).await.is_err() { return false; }
    }
}

fn new_peer(public: PublicKey, endpoint: SocketAddr, preshared: Option<[u8; 32]>) -> Option<Peer> {
    // Without allowed IPs the device drops every packet to and from the peer.
    let mut peer = Peer::new(public).with_endpoint(endpoint).with_allowed_ips(["0.0.0.0/0".parse::<ipnetwork::IpNetwork>().ok()?]);
    if let Some(psk) = preshared { peer = peer.with_preshared_key(psk); }
    Some(peer)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn start(private: [u8; 32], public: [u8; 32], preshared: Option<[u8; 32]>, endpoint: SocketAddr, marked: bool, stealth: bool,
    deliver: crate::auto::tunnel_speed::Deliver, collect: crate::auto::tunnel_speed::Collect) -> Option<gotatun::device::Device<(crate::proton::stealth::Factory, crate::auto::tunnel_speed::Deliver, crate::auto::tunnel_speed::Collect)>> {
    let peer = new_peer(PublicKey::from(public), endpoint, preshared)?;
    let outer = if stealth { crate::proton::stealth::Factory::Stealth(endpoint, Default::default()) } else { crate::proton::stealth::Factory::Udp(crate::proton::stealth::Udp::default()) };
    let builder = build().with_udp(outer)
        .with_ip_pair(deliver, collect).with_private_key(StaticSecret::from(private)).with_peer(peer);
    // The service's own mark (which needs root) keeps the probe off the VPN's routes
    // and past the kill switch. Android has no marks: its socket factory protects the socket.
    #[cfg(all(unix, not(target_os = "android")))]
    let builder = if marked { builder.with_fwmark(MARK.parse().ok()?) } else { builder };
    #[cfg(not(all(unix, not(target_os = "android"))))]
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
        let (_link, deliver, collect) = crate::auto::tunnel_speed::wire();
        let device = start(private, public, None, endpoint, false, false, deliver, collect).await?;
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
        let _peer = runtime.block_on(build().with_udp(crate::proton::stealth::Factory::Udp(crate::proton::stealth::Udp::default()))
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

#[cfg(test)]
mod leak {
    use super::*;

    fn rss_kb() -> u64 {
        std::fs::read_to_string("/proc/self/status").unwrap().lines().find(|l| l.starts_with("VmRSS"))
            .and_then(|l| l.split_whitespace().nth(1)?.parse().ok()).unwrap()
    }

    #[test]
    #[ignore]
    fn devices_do_not_leak() {
        let mut private = [0u8; 32];
        crate::sys::random(&mut private).unwrap();
        let public = PublicKey::from(&StaticSecret::from(private)).to_bytes();
        let endpoint: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let before = rss_kb();
        for round in 0..40 {
            let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
            runtime.block_on(async {
                let (_link, deliver, collect) = crate::auto::tunnel_speed::wire();
                let device = start(private, public, None, endpoint, false, false, deliver, collect).await.unwrap();
                let _ = tokio::time::timeout(Duration::from_millis(30), device.force_handshake(&PublicKey::from(public))).await;
                device.stop().await;
            });
            runtime.shutdown_timeout(Duration::from_millis(300));
            crate::sys::release_memory();
            if round % 10 == 9 { eprintln!("round {round}: RSS {} kB (start {before})", rss_kb()); }
        }
    }
}
