//! Tailscale inside the VPN.
//!
//! Android runs one VPN app at a time, so the Tailscale app cannot run beside
//! Mustela. Instead Tailscale's Rust client (ts_runtime) runs in this app. Every
//! engine hands the packets it reads from the VPN interface to [`intercept`];
//! those for a tailnet address go to the client, and the rest to the provider.
//!
//! The client's own sockets are ordinary ones, neither protected nor bound, so
//! Android routes them through the VPN like any app's: Tailscale and the other
//! devices see the provider's address. The controller therefore starts the
//! client only once a tunnel is up, and stops it before the tunnel.
//!
//! The interface has the provider's address, not the tailnet's, so addresses
//! are rewritten on the way: the phone's side of each packet is the interface's
//! address in here and the tailnet address out there. Only IPv4 is carried.
use std::io;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::Duration;
use tokio::sync::mpsc;
use ts_netstack_smoltcp::CreateSocket;
use ts_runtime::control_runner::{AuthResponse, AuthUrl, Ipv4};
use ts_runtime::{ActorRef, GetChannel, PeerByName, Runtime, Spawn};

/// The node's keys: its identity in the tailnet, kept so signing in once is enough.
const KEYS: &str = "/usr/local/mustela/state/tailscale.json";
/// The largest TCP segment to and from the tailnet. With the headers of
/// WireGuard around it, it still fits a tunnel with an MTU of 1280.
const MSS: u16 = 1160;
const QUEUE: usize = 1024;
const RETRY: Duration = Duration::from_secs(15);
const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
/// Where an IPv4 header holds its addresses.
const SOURCE: usize = 12;
const DESTINATION: usize = 16;

enum State { Waiting, Connecting, SignIn(String), Connected(Ipv4Addr), Failed(String) }

/// The switch in the app's settings.
static ENABLED: AtomicBool = AtomicBool::new(false);
static STATE: Mutex<State> = Mutex::new(State::Waiting);
/// The threads that run the client; dropping them closes its sockets.
static RUNNING: Mutex<Option<tokio::runtime::Runtime>> = Mutex::new(None);
/// Packets on their way to the client.
static PACKETS: RwLock<Option<mpsc::Sender<Vec<u8>>>> = RwLock::new(None);
/// The connected client, for [`answer`].
static CLIENT: Mutex<Option<(tokio::runtime::Handle, ActorRef<Runtime>)>> = Mutex::new(None);

fn lock<T>(mutex: &'static Mutex<T>) -> MutexGuard<'static, T> { mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner) }

pub(crate) fn enable(on: bool) {
    ENABLED.store(on, Ordering::Release);
    if !on { stop(); }
}

/// Starts the client when it is switched on. Call with a tunnel up.
pub(crate) fn start() {
    let mut running = lock(&RUNNING);
    if !ENABLED.load(Ordering::Acquire) || running.is_some() { return; }
    let runtime = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("mustela-tailnet").enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => return *lock(&STATE) = State::Failed(error.to_string()),
    };
    *lock(&STATE) = State::Connecting;
    let (sender, mut packets) = mpsc::channel(QUEUE);
    if let Ok(mut current) = PACKETS.write() { *current = Some(sender); }
    runtime.spawn(async move {
        loop {
            let Err(error) = run(&mut packets).await;
            crate::log::warn(&format!("Tailscale: {error}"));
            lock(&CLIENT).take();
            *lock(&STATE) = State::Failed(error);
            tokio::time::sleep(RETRY).await;
        }
    });
    *running = Some(runtime);
}

/// Stops the client and closes its sockets.
pub(crate) fn stop() {
    let mut running = lock(&RUNNING);
    if let Ok(mut current) = PACKETS.write() { *current = None; }
    lock(&CLIENT).take();
    if let Some(runtime) = running.take() { runtime.shutdown_timeout(Duration::from_secs(1)); }
    *lock(&STATE) = State::Waiting;
}

/// What the app shows: "state", with the sign-in "url", the "address" or the "message".
pub(crate) fn status() -> String {
    if !ENABLED.load(Ordering::Acquire) { return crate::object(&[("state", crate::quote("off"))]); }
    let (state, key, value) = match &*lock(&STATE) {
        State::Waiting => ("waiting", "message", String::new()),
        State::Connecting => ("connecting", "message", String::new()),
        State::SignIn(url) => ("sign_in", "url", url.clone()),
        State::Connected(address) => ("connected", "address", address.to_string()),
        State::Failed(error) => ("failed", "message", error.clone()),
    };
    crate::object(&[("state", crate::quote(state)), (key, crate::quote(&value))])
}

/// Tailscale's address range, 100.64.0.0/10.
fn in_tailnet(address: &[u8]) -> bool { address[0] == 100 && address[1] & 0xc0 == 64 }

/// Takes a packet read from the VPN interface when it is for the tailnet. While
/// Tailscale is switched on but not connected such packets are dropped, so the
/// provider never sees them.
#[inline]
pub(crate) fn intercept(packet: &[u8]) -> bool {
    if packet.len() < 20 || packet[0] >> 4 != 4 || !in_tailnet(&packet[DESTINATION..]) || !ENABLED.load(Ordering::Acquire) { return false; }
    if let Ok(sender) = PACKETS.read() {
        if let Some(sender) = sender.as_ref() { let _ = sender.try_send(packet.to_vec()); }
    }
    true
}

/// The saved keys, or new ones.
fn keys() -> Result<ts_keys::NodeState, String> {
    let path = crate::sys::path(KEYS);
    let saved = std::fs::read(&path).ok().and_then(|text| serde_json::from_slice::<ts_keys::PersistState>(&text).ok());
    let keys = match saved {
        Some(keys) => keys,
        None => {
            let keys = ts_keys::PersistState::default();
            crate::user::write_private(&path, &serde_json::to_vec(&keys).map_err(|error| error.to_string())?)?;
            keys
        }
    };
    Ok((&keys).into())
}

/// Waits until Android routes this app's ordinary sockets through the tunnel,
/// which it does a moment after the interface comes up. A UDP connect sends
/// nothing; it only picks the route.
async fn routed() -> Result<(), String> {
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

/// Connects to the tailnet and carries packets until something fails.
async fn run(packets: &mut mpsc::Receiver<Vec<u8>>) -> Result<std::convert::Infallible, String> {
    routed().await?;
    let client = Runtime::spawn(ts_runtime::Config {
        control_config: ts_control::Config {
            hostname: Some("mustela-android".into()), client_name: Some("Mustela VPN".into()), ..Default::default()
        },
        auth_key: None,
        keys: keys()?,
    });
    client.wait_for_startup_result().await.map_err(|error| error.to_string())?;
    if let AuthResponse::InteractiveAuthRequired(url) = client.ask(AuthUrl).await.map_err(|error| error.to_string())? {
        crate::log::info("Tailscale is waiting for the sign-in.");
        *lock(&STATE) = State::SignIn(url.into());
    }
    // Answered once the sign-in is complete.
    let address = client.ask(Ipv4).await.map_err(|error| error.to_string())?.ok_or("Tailscale assigned no address.")?;
    let (channel,) = client.ask(GetChannel).await.map_err(|error| error.to_string())?;
    let mut receivers = tokio::task::JoinSet::new();
    let mut sockets = Vec::new();
    for protocol in [ICMP, TCP, UDP] {
        let socket = Arc::new(channel.raw_open(true, protocol.into()).await.map_err(|error| error.to_string())?);
        sockets.push((protocol, socket.clone()));
        receivers.spawn(async move {
            loop {
                let mut packet = match socket.recv_bytes().await { Ok(packet) => packet.to_vec(), Err(error) => break error.to_string() };
                let Some((interface, local)) = crate::tun::current() else { continue };
                if rewrite(&mut packet, DESTINATION, local) { crate::tun::deliver(&interface, &packet); }
            }
        });
    }
    *lock(&CLIENT) = Some((tokio::runtime::Handle::current(), client.clone()));
    *lock(&STATE) = State::Connected(address);
    crate::log::info("Tailscale is connected through the VPN.");
    loop {
        tokio::select! {
            Some(mut packet) = packets.recv() => {
                if !rewrite(&mut packet, SOURCE, address) { continue; }
                if let Some((_, socket)) = sockets.iter().find(|(protocol, _)| *protocol == packet[9]) {
                    // A packet too large for the tailnet is dropped, as on any link.
                    let _ = socket.send(&packet).await;
                }
            }
            Some(ended) = receivers.join_next() => return Err(ended.unwrap_or_else(|error| error.to_string())),
            () = client.wait_for_shutdown() => return Err("The client stopped.".into()),
        }
    }
}

/// Updates a checksum for a 16-bit field that changed (RFC 1624).
fn adjust(checksum: &mut [u8], old: [u8; 2], new: [u8; 2]) {
    let mut sum = u32::from(!u16::from_be_bytes([checksum[0], checksum[1]])) + u32::from(!u16::from_be_bytes(old)) + u32::from(u16::from_be_bytes(new));
    while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16); }
    checksum[..2].copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

/// Replaces the address at `at` in an IPv4 packet, and lowers a TCP handshake's
/// segment size to [`MSS`]. False for a malformed packet.
fn rewrite(packet: &mut [u8], at: usize, address: Ipv4Addr) -> bool {
    if packet.len() < 20 { return false; }
    let header = usize::from(packet[0] & 15) * 4;
    if header < 20 || packet.len() < header { return false; }
    let first = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff == 0;
    // Where the transport's checksum, which covers the addresses, is. Later fragments have none.
    let checksum = match packet[9] {
        TCP if first => Some(header + 16),
        UDP if first => Some(header + 6),
        _ => None,
    };
    if checksum.is_some_and(|checksum| packet.len() < checksum + 2) { return false; }
    // A UDP checksum of zero means there is none.
    let checksum = checksum.filter(|&checksum| packet[9] == TCP || packet[checksum..checksum + 2] != [0, 0]);
    for (index, new) in address.octets().as_chunks::<2>().0.iter().enumerate() {
        let field = at + index * 2;
        let old = [packet[field], packet[field + 1]];
        packet[field..field + 2].copy_from_slice(new);
        adjust(&mut packet[10..12], old, *new);
        if let Some(checksum) = checksum { adjust(&mut packet[checksum..], old, *new); }
    }
    if packet[9] == TCP && first { clamp(&mut packet[header..]); }
    true
}

/// Lowers the segment size a TCP SYN announces to [`MSS`].
fn clamp(segment: &mut [u8]) {
    if segment.len() < 20 || segment[13] & crate::packet::SYN == 0 { return; }
    let end = (usize::from(segment[12] >> 4) * 4).min(segment.len());
    let mut at = 20;
    while at + 4 <= end {
        match segment[at] {
            0 => return,
            1 => at += 1,
            2 => {
                let old = [segment[at + 2], segment[at + 3]];
                if u16::from_be_bytes(old) <= MSS { return; }
                let new = MSS.to_be_bytes();
                segment[at + 2..at + 4].copy_from_slice(&new);
                // The option may start at an odd offset, where its bytes sit in two checksum words.
                if at % 2 == 0 { return adjust(&mut segment[16..], old, new); }
                adjust(&mut segment[16..], [0, old[0]], [0, new[0]]);
                return adjust(&mut segment[16..], [old[1], 0], [new[1], 0]);
            }
            _ => at += usize::from(segment[at + 1]).max(2),
        }
    }
}

/// Answers a lookup of a tailnet device's full name, such as "laptop.tail1234.ts.net",
/// so names work and stay inside. None: the query is for the ordinary resolver.
pub(crate) fn answer(query: &[u8]) -> Option<Vec<u8>> {
    if !ENABLED.load(Ordering::Acquire) { return None; }
    let end = crate::dns::question_end(query)?;
    let name = name(&query[12..end - 4])?;
    if !name.ends_with(".ts.net") { return None; }
    let (handle, client) = lock(&CLIENT).clone()?;
    let peer = handle.block_on(async { tokio::time::timeout(Duration::from_secs(2), client.ask(PeerByName { name })).await }).ok()?.ok()??;
    Some(reply(query, end, peer.tailnet_address.ipv4.addr()))
}

/// A question's name in lower case, without the final dot.
fn name(mut labels: &[u8]) -> Option<String> {
    let mut name = String::new();
    while let [length @ 1..=63, rest @ ..] = labels {
        let (label, rest) = rest.split_at_checked(usize::from(*length))?;
        if !name.is_empty() { name.push('.'); }
        name.push_str(&std::str::from_utf8(label).ok()?.to_ascii_lowercase());
        labels = rest;
    }
    Some(name)
}

/// `address` for an A question, and an empty answer for any other type.
fn reply(query: &[u8], end: usize, address: Ipv4Addr) -> Vec<u8> {
    let found = query[end - 4..end] == [0, 1, 0, 1];
    let mut reply = query[..end].to_vec();
    reply[2] = 0x80 | (query[2] & 1);
    reply[3] = 0x80;
    reply[6..12].copy_from_slice(&[0, u8::from(found), 0, 0, 0, 0]);
    if found {
        // The question's name, type A, class IN, 60 seconds, 4 bytes.
        reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        reply.extend_from_slice(&address.octets());
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{tcp_packet, udp_packets, ACK, SYN};
    const PHONE: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 2);
    const TAILNET: Ipv4Addr = Ipv4Addr::new(100, 101, 102, 103);
    const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 7);

    /// `tcp_packet` answers from the resolver's address, so it stands in for the peer here.
    fn handshake(client: Ipv4Addr, mss: u16) -> Vec<u8> {
        tcp_packet(std::net::SocketAddrV4::new(client, 5000), 443, 1, 0, SYN, Some(mss), &[])
    }

    #[test]
    fn rewriting_an_address_keeps_every_checksum_right() {
        let udp = |source, id| udp_packets(std::net::SocketAddrV4::new(source, 5000), std::net::SocketAddrV4::new(PEER, 53), &[7; 1500], 1280, id);
        // The second fragment has no UDP header; its payload must stay as it is.
        for (mut packet, expected) in udp(PHONE, 9).into_iter().zip(udp(TAILNET, 9)) {
            assert!(rewrite(&mut packet, SOURCE, TAILNET));
            assert_eq!(packet, expected);
        }
        let mut data = tcp_packet(std::net::SocketAddrV4::new(TAILNET, 5000), 443, 1, 2, ACK, None, b"odd");
        assert!(rewrite(&mut data, DESTINATION, PHONE));
        assert_eq!(data, tcp_packet(std::net::SocketAddrV4::new(PHONE, 5000), 443, 1, 2, ACK, None, b"odd"));
        assert!(!rewrite(&mut [0x45; 19], SOURCE, PHONE));
        let mut short = udp(PHONE, 1).remove(0);
        short.truncate(24);
        assert!(!rewrite(&mut short, SOURCE, TAILNET));
    }

    #[test]
    fn handshakes_announce_segments_that_fit_the_tunnel() {
        let mut large = handshake(TAILNET, 1460);
        assert!(rewrite(&mut large, DESTINATION, PHONE));
        assert_eq!(large, handshake(PHONE, MSS));
        let mut small = handshake(TAILNET, 900);
        assert!(rewrite(&mut small, DESTINATION, PHONE));
        assert_eq!(small, handshake(PHONE, 900));
    }

    #[test]
    fn a_segment_size_at_an_odd_offset_keeps_its_checksum() {
        // Options: no-op, segment size, end.
        let mut segment = [&[0u8; 12][..], &[7 << 4, SYN, 0, 0, 0, 0, 0, 0], &[1, 2, 4, 0x05, 0xb4, 0, 0, 0]].concat();
        let sum = |data: &[u8]| {
            let mut sum: u32 = data.as_chunks::<2>().0.iter().map(|pair| u32::from(u16::from_be_bytes(*pair))).sum();
            while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16); }
            sum
        };
        let checksum = !(sum(&segment) as u16);
        segment[16..18].copy_from_slice(&checksum.to_be_bytes());
        clamp(&mut segment);
        assert_eq!(segment[23..25], MSS.to_be_bytes());
        assert_eq!(sum(&segment), 0xffff);
    }

    #[test]
    fn only_the_tailnets_range_is_taken() {
        for (address, inside) in [([100, 64, 0, 1], true), ([100, 127, 255, 254], true), ([100, 63, 0, 1], false), ([100, 128, 0, 1], false), ([10, 64, 0, 1], false)] {
            assert_eq!(in_tailnet(&address), inside);
        }
        // Switched off, everything goes to the provider.
        let packet = udp_packets("10.2.0.2:5000".parse().unwrap(), "100.64.0.7:53".parse().unwrap(), b"x", 1280, 1).remove(0);
        assert!(!intercept(&packet));
    }

    #[test]
    fn answers_a_devices_name() {
        let mut query = crate::dns::example_query();
        let end = query.len();
        assert_eq!(name(&query[12..end - 4]).as_deref(), Some("example.com"));
        let found = reply(&query, end, PEER);
        assert!(crate::dns::check_probe(&found, &query).is_ok());
        assert!(found.ends_with(&PEER.octets()));
        // An AAAA question exists but has no answer.
        query[end - 3] = 28;
        assert_eq!(reply(&query, end, PEER)[6..8], [0, 0]);
    }
}
