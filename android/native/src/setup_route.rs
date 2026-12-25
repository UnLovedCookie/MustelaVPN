//! Windscribe's account calls on Android: the API refuses Tor exits, so they ride an
//! in-process tunnel, never straight from the phone's address. The hops and their order
//! are the desktop's (`setup_hops`): WARP MASQUE, then Proton Stealth servers in turn.
//!
//! The tunnel has no VPN interface: a userspace TCP/IP stack (`tunnel_stream`) carries the
//! one HTTPS exchange, and the tunnel's own sockets are protected from the app's VPN.
use crate::auto::{handshake_probe::{handshake_with_resends, start}, tunnel_speed::wire};
use crate::setup_hops::{Entry, Hop};
use crate::setup_tunnel::{runtime, Stop, Tunnel, OPEN};
use std::net::{Ipv4Addr, SocketAddr};
use gotatun::x25519::PublicKey;

pub(crate) use crate::setup_hops::{run, PLAN};

/// The hop in use, until `close`.
pub(crate) struct Service { open: Option<Tunnel> }

impl Service { pub(crate) fn new() -> Self { Self { open: None } } }

impl Entry for Service {
    // The app's setup sockets are protected from any VPN, so a VPN already up carries nothing of it.
    fn busy(&self) -> bool { false }

    fn open(&mut self, hop: Hop, _: &[Ipv4Addr]) -> Result<(), String> {
        crate::attempt::check()?;
        self.open = Some(match hop {
            Hop::Masque => {
                crate::masque::prepare()?;
                Tunnel::masque(&crate::connect_ip::Identity::load()?)?
            }
            Hop::Stealth { another } => stealth(another)?,
        });
        Ok(())
    }

    fn close(&mut self) { self.open = None; }
}

/// A Proton Stealth guest server.
fn stealth(another: bool) -> Result<Tunnel, String> {
    let runtime = runtime()?;
    let (link, deliver, collect) = wire();
    let (profile, _) = crate::proton::enroll("auto", true, another)?;
    let endpoint: SocketAddr = crate::wireguard_profile::field(&profile, "Endpoint").and_then(|value| value.parse().ok())
        .ok_or("Proton named no Stealth endpoint.")?;
    let key = crate::wireguard_profile::parse(&profile, endpoint)?;
    let local = key.addresses.iter().find_map(|network| match network.ip() { std::net::IpAddr::V4(ip) => Some(ip), _ => None })
        .ok_or("Proton gave no IPv4 tunnel address.")?;
    let device = runtime.block_on(async {
        let device = start(key.private_key, key.public_key, key.preshared_key, endpoint, true, true, deliver, collect).await
            .ok_or("the Stealth device did not start")?;
        let peer = PublicKey::from(key.public_key);
        if handshake_with_resends(&device, &peer, endpoint, key.preshared_key, OPEN).await { Ok(device) }
        else { device.stop().await; Err("no Stealth handshake") }
    })?;
    let stop: Stop = Box::pin(async move { device.stop().await; });
    Tunnel::carry(runtime, link, local, Some(stop))
}
