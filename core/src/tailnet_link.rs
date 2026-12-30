//! How Tailscale's packets (tailnet.rs) reach the computer's apps: through a network
//! adapter of its own beside the tunnel's, which only the tailnet's networks route to.
//! It has the computer's tailnet address, so apps see an ordinary network.
//!
//! The adapter is there from the start. Until the client is connected, packets for the
//! tailnet stop at it instead of going to the provider.
//!
//! The service loop calls [`sync`], which follows the tunnel, its DNS and the switch. A request that
//! stops the tunnel calls [`hold`] first, so that the client never runs without one.
use crate::routing_service::Selection;
use crate::sys::transport::{open_tun, Tun};
use crate::{switches, tailnet::{self, Change}, TAILNET_TUNNEL};
use ipnetwork::Ipv4Network;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};

/// Private to the service, unlike the state folder itself, which Windows lets users read.
const FOLDER: &str = "/usr/local/mustela/state/tailscale";
/// The computer's keys in the tailnet, and the options, as JSON.
pub(crate) const KEYS: &str = "/usr/local/mustela/state/tailscale/keys.json";
pub(crate) const OPTIONS: &str = "/usr/local/mustela/state/tailscale/options.json";
/// The computer's name until the user gives it one.
pub(crate) const NAME: &str = if cfg!(windows) { "mustela-windows" } else { "mustela-linux" };
/// The networks are the adapter's routes.
pub(crate) const NETWORKS_CHANGED: Change = Change::Restart;
/// Tailscale's addresses.
const RANGE: &str = "100.64.0.0/10";
/// A full packet and WireGuard's 80 bytes around it, over IPv6 even, fit a tunnel of 1280.
const MTU: u16 = 1200;
const _: () = assert!(MTU + 80 <= 1280);
/// The adapter's address until the tailnet gives it one, so that no packet leaves another way for want of it.
const WAITING: Ipv4Addr = Ipv4Addr::new(169, 254, 100, 64);
/// The official app's adapter.
const OFFICIAL: &str = if cfg!(windows) { "Tailscale" } else { "tailscale0" };

/// The request that reads the status, or with an id and a value changes something.
pub(crate) const REQUEST: &str = "tailscale";

/// The tunnel that the client was started in.
static CARRIER: Mutex<Option<Selection>> = Mutex::new(None);
/// The tunnel in use, once its DNS works.
static READY: Mutex<Option<Selection>> = Mutex::new(None);

pub(crate) struct Link {
    /// Dropped first: its routes lead to the adapter.
    _routes: platform::Routes,
    tun: Tun,
    address: Mutex<Ipv4Addr>,
}

impl Link {
    /// Creates the adapter. Call inside a Tokio runtime.
    pub(crate) fn open() -> Result<Self, String> {
        let tun = open_tun(TAILNET_TUNNEL)?;
        let networks: Vec<Ipv4Network> = std::iter::once(RANGE.parse().expect("fixed network")).chain(tailnet::networks()).collect();
        Ok(Self { _routes: platform::open(&networks)?, tun, address: Mutex::new(WAITING) })
    }

    pub(crate) async fn ready(&self) -> Result<(), String> {
        if tokio::task::block_in_place(platform::official_app_connected) {
            return Err("Disconnect the Tailscale app first. Both cannot run at once.".into());
        }
        if crate::tunnel_has_ipv4_route(crate::TUNNEL) { Ok(()) } else { Err("The VPN does not carry this computer's traffic yet.".into()) }
    }

    pub(crate) fn connected(&self, address: Ipv4Addr) -> Result<(), String> {
        let mut current = self.address.lock().unwrap_or_else(PoisonError::into_inner);
        if *current != address {
            tokio::task::block_in_place(|| platform::replace_address(*current, address))?;
            *current = address;
        }
        // The service loop then gives the resolver the tailnet's domain.
        crate::routing_service::notify_change();
        Ok(())
    }

    /// The next IPv4 packet. None once the adapter is gone.
    pub(crate) async fn receive(&self) -> Option<Vec<u8>> {
        let mut packet = [0; MTU as usize];
        loop {
            let size = self.tun.device.recv(&mut packet).await
                .inspect_err(|error| eprintln!("Mustela VPN Tailscale: reading the adapter failed: {error}")).ok()?;
            if size >= 20 && packet[0] >> 4 == 4 { return Some(packet[..size].to_vec()); }
        }
    }

    /// Its address is the adapter's already. One the system refuses is dropped, as on any link.
    pub(crate) async fn deliver(&self, packet: Vec<u8>) { let _ = self.tun.device.send(&packet).await; }
}

fn marker(switch: &str) -> PathBuf { crate::sys::path(FOLDER).join(switch) }

/// Applies the saved switches as the service starts.
pub(crate) fn load() {
    tailnet::enable(marker(switches::TAILSCALE).is_file());
    tailnet::block_incoming(marker(switches::TAILSCALE_BLOCK).is_file());
}

/// Starts or stops the client when the switch or `ready`, the tunnel once its DNS works, changed. Does not wait for it.
pub(crate) fn sync(ready: Option<Selection>) {
    *READY.lock().unwrap_or_else(PoisonError::into_inner) = ready;
    let changed = match CARRIER.try_lock() {
        Ok(carrier) => *carrier != wanted(),
        Err(TryLockError::Poisoned(_)) => true,
        // It is changing now. A stop wakes the service loop again.
        Err(TryLockError::WouldBlock) => false,
    };
    if changed { std::thread::spawn(settle); }
}

/// Stops the client until the next `sync`, before the tunnel's DNS goes.
pub(crate) fn withdraw() {
    READY.lock().unwrap_or_else(PoisonError::into_inner).take();
    drop(hold());
}

/// The tunnel to run over. It may have changed since `sync`.
fn wanted() -> Option<Selection> {
    if !tailnet::enabled() { return None; }
    let ready = READY.lock().unwrap_or_else(PoisonError::into_inner).clone()?;
    (crate::routing_service::tunnel().as_ref() == Some(&ready)).then_some(ready)
}

fn settle() {
    let mut carrier = CARRIER.lock().unwrap_or_else(PoisonError::into_inner);
    let wanted = wanted();
    if *carrier == wanted { return; }
    if carrier.take().is_some() { tailnet::stop(); }
    if wanted.is_some() { tailnet::start(); }
    *carrier = wanted;
}

/// Stops the client, and keeps it stopped until the guard is dropped.
pub(crate) fn hold() -> MutexGuard<'static, Option<Selection>> {
    let mut carrier = CARRIER.lock().unwrap_or_else(PoisonError::into_inner);
    if carrier.take().is_some() { tailnet::stop(); }
    carrier
}

/// Answers `tailscale`, or `tailscale <id> <value>` after the change, with the status.
pub(crate) fn request(args: &str) -> Result<String, String> {
    if let Some((id, value)) = args.trim_start().split_once(' ') {
        match id {
            switches::TAILSCALE | switches::TAILSCALE_BLOCK => switch(id, value == "on")?,
            _ => match tailnet::set(id, value)? {
                Change::Nothing => {}
                change => {
                    let _stopped = hold();
                    if change == Change::SignOut { tailnet::sign_out().map_err(|error| format!("Tailscale could not sign out: {error}"))?; }
                }
            },
        }
        crate::routing_service::notify_change();
    }
    Ok(tailnet::status())
}

fn switch(id: &str, on: bool) -> Result<(), String> {
    let marker = marker(id);
    if on { crate::user::write_private(&marker, b"on")?; }
    else if let Err(error) = std::fs::remove_file(&marker) {
        if error.kind() != std::io::ErrorKind::NotFound { return Err(error.to_string()); }
    }
    if id == switches::TAILSCALE { tailnet::enable(on); } else { tailnet::block_incoming(on); }
    Ok(())
}

/// Removes what a service that stopped left behind.
pub(crate) fn recover() -> Result<(), String> { platform::recover() }

#[cfg(unix)]
mod platform {
    use super::*;
    use crate::{checked, gota, System};
    pub(super) use gota::Routes;

    /// Before the tunnel's own rules (11026 to 11028).
    const TABLE: &str = "42424";
    const PRIORITY: &str = "11025";

    pub(super) fn open(networks: &[Ipv4Network]) -> Result<Routes, String> {
        checked(&System, "ip", &["address", "add", &format!("{WAITING}/32"), "dev", TAILNET_TUNNEL], 4)?;
        checked(&System, "ip", &["link", "set", "dev", TAILNET_TUNNEL, "alias", "Mustela VPN Tailscale", "mtu", &MTU.to_string(), "up"], 4)?;
        let mut routes = Routes::with(TABLE, PRIORITY);
        routes.add_networks(TAILNET_TUNNEL, networks)?;
        Ok(routes)
    }

    /// The new address comes first: without any, the kernel would drop the routes.
    pub(super) fn replace_address(old: Ipv4Addr, new: Ipv4Addr) -> Result<(), String> {
        checked(&System, "ip", &["address", "add", &format!("{new}/32"), "dev", TAILNET_TUNNEL], 4)?;
        checked(&System, "ip", &["address", "del", &format!("{old}/32"), "dev", TAILNET_TUNNEL], 4).map(drop)
    }

    pub(super) fn official_app_connected() -> bool {
        crate::sys::interface_exists(OFFICIAL)
            && checked(&System, "ip", &["-4", "-oneline", "address", "show", "dev", OFFICIAL], 4).is_ok_and(|addresses| !addresses.is_empty())
    }

    pub(super) fn recover() -> Result<(), String> {
        gota::remove_rules("-4", PRIORITY);
        crate::routing_service::remove_orphan_link(TAILNET_TUNNEL)
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use crate::sys::{dns, net};
    pub(super) use net::Routes;

    fn host(address: Ipv4Addr) -> Result<ipnetwork::IpNetwork, String> { ipnetwork::IpNetwork::new(address.into(), 32).map_err(|error| error.to_string()) }

    pub(super) fn open(networks: &[Ipv4Network]) -> Result<Routes, String> {
        net::configure(TAILNET_TUNNEL, MTU, &[host(WAITING)?])?;
        // The kill switch, and the filters that keep apps in the tunnel, can now admit the adapter.
        crate::kill_switch::refresh_tunnel()?;
        dns::permit(TAILNET_TUNNEL)?;
        let mut routes = Routes::default();
        routes.networks(TAILNET_TUNNEL, networks)?;
        Ok(routes)
    }

    pub(super) fn replace_address(old: Ipv4Addr, new: Ipv4Addr) -> Result<(), String> {
        net::configure(TAILNET_TUNNEL, MTU, &[host(new)?])?;
        net::remove_address(TAILNET_TUNNEL, old.into())
    }

    pub(super) fn official_app_connected() -> bool { net::interface_ipv4(OFFICIAL).is_some() }

    /// Wintun removes the adapter, and Windows its routes, when the service exits.
    pub(super) fn recover() -> Result<(), String> { Ok(()) }
}
