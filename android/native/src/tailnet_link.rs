//! How Tailscale's packets (core/src/tailnet.rs) reach the phone's apps.
//!
//! Android gives an app one VPN interface. Every engine hands the packets it reads from it
//! to [`intercept`], which takes the tailnet's. The interface has the provider's address, so
//! the phone's side of each packet is that address in here and the tailnet address out there.
use crate::tailnet::{self, Change};
use std::io;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::RwLock;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};

/// The device's keys in the tailnet, and the options, as JSON.
pub(crate) const KEYS: &str = "/usr/local/mustela/state/tailscale.json";
pub(crate) const OPTIONS: &str = "/usr/local/mustela/state/tailscale-options.json";
/// The device's name until the user gives it one.
pub(crate) const NAME: &str = "mustela-android";
/// `intercept` reads the user's networks for each packet.
pub(crate) const NETWORKS_CHANGED: Change = Change::Nothing;
const QUEUE: usize = 1024;

/// Packets on their way to the client.
static PACKETS: RwLock<Option<mpsc::Sender<Vec<u8>>>> = RwLock::new(None);

pub(crate) struct Link { packets: Mutex<mpsc::Receiver<Vec<u8>>> }

impl Link {
    pub(crate) fn open() -> Result<Self, String> {
        let (sender, packets) = mpsc::channel(QUEUE);
        *PACKETS.write().map_err(|error| error.to_string())? = Some(sender);
        Ok(Self { packets: Mutex::new(packets) })
    }

    /// Waits until Android routes this app's ordinary sockets through the tunnel,
    /// which it does a moment after the interface comes up. A UDP connect sends
    /// nothing; it only picks the route.
    pub(crate) async fn ready(&self) -> Result<(), String> {
        let through_tunnel = || -> io::Result<bool> {
            let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
            socket.connect((Ipv4Addr::new(9, 9, 9, 9), 53))?;
            Ok(crate::tun::current().is_some_and(|(_, address)| socket.local_addr().is_ok_and(|local| local.ip() == IpAddr::V4(address))))
        };
        for _ in 0..50 {
            if through_tunnel().unwrap_or(false) { return Ok(()); }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Err("The VPN does not carry this app's traffic yet.".into())
    }

    pub(crate) fn connected(&self, _: Ipv4Addr) -> Result<(), String> { Ok(()) }

    pub(crate) async fn receive(&self) -> Option<Vec<u8>> { self.packets.lock().await.recv().await }

    pub(crate) async fn deliver(&self, mut packet: Vec<u8>) {
        let Some((interface, address)) = crate::tun::current() else { return };
        if tailnet::rewrite(&mut packet, tailnet::DESTINATION, address) { crate::tun::deliver(&interface, &packet); }
    }
}

impl Drop for Link { fn drop(&mut self) { if let Ok(mut packets) = PACKETS.write() { *packets = None; } } }

/// Takes a packet read from the VPN interface when it is for the tailnet. While
/// Tailscale is switched on but not connected such packets are dropped, so the
/// provider never sees them.
#[inline]
pub(crate) fn intercept(packet: &[u8]) -> bool {
    if !tailnet::enabled() || packet.len() < 20 || packet[0] >> 4 != 4 { return false; }
    let address = Ipv4Addr::from([packet[16], packet[17], packet[18], packet[19]]);
    // The tunnel's own resolver may have an address in one of the user's networks, and stays reachable.
    if !tailnet::in_tailnet(address) && !(tailnet::in_networks(address) && !crate::tun::is_resolver(address)) { return false; }
    if let Ok(sender) = PACKETS.read() {
        if let Some(sender) = sender.as_ref() { let _ = sender.try_send(packet.to_vec()); }
    }
    true
}

#[cfg(test)]
mod tests {
    /// Switched off, everything goes to the provider.
    #[test]
    fn nothing_is_taken_while_switched_off() {
        let packet = crate::packet::udp_packets("10.2.0.2:5000".parse().unwrap(), "100.64.0.7:53".parse().unwrap(), b"x", 1280, 1).remove(0);
        assert!(!super::intercept(&packet));
    }
}
