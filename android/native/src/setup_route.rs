//! Windscribe's account calls on Android: the API refuses Tor exits, so they ride an
//! in-process tunnel, never straight from the phone's address. The hops and their order
//! are the desktop's (`setup_hops`): WARP MASQUE, then Proton Stealth servers in turn.
//!
//! The tunnel has no VPN interface: a userspace TCP/IP stack (`tunnel_stream`) carries the
//! one HTTPS exchange, and the tunnel's own sockets are protected from the app's VPN.
use crate::connect_ip::Identity;
use crate::auto::handshake_probe::{handshake_with_resends, start};
use crate::setup_hops::{Entry, Hop};
use crate::auto::tunnel_speed::wire;
use crate::tunnel_stream::{pump_masque, Dialer};
use std::{net::{Ipv4Addr, SocketAddr}, os::fd::AsRawFd, sync::Arc, time::Duration};
use gotatun::x25519::PublicKey;

pub(crate) use crate::setup_hops::{run, PLAN};

/// How long a hop gets to open: a MASQUE tunnel, or a Stealth connection and handshake.
const OPEN: Duration = Duration::from_millis(4000);

/// The hop in use: its runtime holds the tunnel until `close`.
pub(crate) struct Service { open: Option<Open> }

struct Open {
    runtime: tokio::runtime::Runtime,
    /// Stops the WireGuard device (Stealth); a MASQUE tunnel ends with its runtime.
    stop: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
}

impl Service { pub(crate) fn new() -> Self { Self { open: None } } }

impl Entry for Service {
    // The app's setup sockets are protected from any VPN, so a VPN already up carries nothing of it.
    fn busy(&self) -> bool { false }

    fn open(&mut self, hop: Hop, _: &[Ipv4Addr]) -> Result<(), String> {
        crate::attempt::check()?;
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|error| error.to_string())?;
        let (link, deliver, collect) = wire();
        let (local, stop) = match hop {
            Hop::Masque => {
                crate::masque::prepare()?;
                let identity = Identity::load()?;
                let exempt = |socket: socket2::SockRef<'_>, _: crate::connect_ip::open::Transport| -> Result<(), String> {
                    crate::sys::protect(socket.as_raw_fd()).map_err(|error| error.to_string())
                };
                let tunnel = runtime.block_on(async { tokio::time::timeout(OPEN, crate::connect_ip::open::open(&identity, true, &exempt)).await })
                    .map_err(|_| "the MASQUE tunnel did not open in time".to_owned())??;
                let tunnel = Arc::new(tunnel);
                let _enter = runtime.enter();
                pump_masque(&tunnel, deliver, collect);
                (identity.ipv4, None)
            }
            Hop::Stealth { another } => {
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
                (local, Some(Box::pin(async move { device.stop().await; }) as std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>))
            }
        };
        crate::control_http::set_tunnel(Some(Arc::new(Dialer::spawn(link, local)?)));
        self.open = Some(Open { runtime, stop });
        Ok(())
    }

    fn close(&mut self) {
        crate::control_http::set_tunnel(None);
        let Some(Open { runtime, stop }) = self.open.take() else { return };
        if let Some(stop) = stop { runtime.block_on(async { let _ = tokio::time::timeout(Duration::from_secs(2), stop).await; }); }
        runtime.shutdown_timeout(Duration::from_millis(300));
    }
}
