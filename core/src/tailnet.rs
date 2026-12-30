//! Tailscale inside the VPN, for both apps.
//!
//! Tailscale's own app and a VPN fight over the same routes (Android even runs only one
//! VPN app at a time), so Tailscale's Rust client (ts_runtime) runs in Mustela instead.
//! Packets for the tailnet go to it, and the rest to the provider. How packets get here and
//! back is the platform's own part, `tailnet_link::Link`: on the desktop a network adapter
//! of its own, on Android the VPN interface that every engine reads from.
//!
//! The client's sockets are ordinary ones, so the system routes them through the VPN like
//! any app's: Tailscale and the other devices see the provider's address, and the computer's
//! own addresses are never reported (see core/tailscale/netmon). So [`start`] is called only
//! once a tunnel is up, and [`stop`] before the tunnel goes.
//!
//! Only IPv4 is carried. The options in the apps are [`Options`]. Networks behind a device
//! ("subnet routes") are typed in by the user: the client carries and accepts them, but has
//! no way to list them.
use ipnetwork::Ipv4Network;
use std::collections::HashSet;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, RwLock};
use std::time::Duration;
use ts_runtime::control_runner::{AuthResponse, AuthUrl, SelfNode};
use ts_runtime::{ActorRef, GetChannel, PeerByName, Runtime, Spawn};
use crate::tailnet_link::{self, Link};

/// The largest TCP segment to and from the tailnet. With the headers of
/// WireGuard around it, it still fits a tunnel with an MTU of 1280.
const MSS: u16 = 1160;
const RETRY: Duration = Duration::from_secs(15);
const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
/// Where an IPv4 header holds its addresses.
const SOURCE: usize = 12;
pub(crate) const DESTINATION: usize = 16;

enum State { Waiting, Connecting, SignIn(String), Connected(Ipv4Addr), Failed(String) }

/// The switch in the app's settings.
static ENABLED: AtomicBool = AtomicBool::new(false);
static STATE: Mutex<State> = Mutex::new(State::Waiting);
/// The "Block incoming connections" switch.
static BLOCK_INCOMING: AtomicBool = AtomicBool::new(false);
static OPTIONS: LazyLock<RwLock<Options>> = LazyLock::new(|| RwLock::new(Options::load()));
/// An auth key to sign in with. Never saved, and dropped once it was used.
static AUTH_KEY: Mutex<Option<String>> = Mutex::new(None);
/// The threads that run the client, whose end closes its sockets, and its link to the system.
static RUNNING: Mutex<Option<(tokio::runtime::Runtime, Arc<Link>)>> = Mutex::new(None);
/// The connected client, for [`answer`].
static CLIENT: Mutex<Option<Client>> = Mutex::new(None);

#[derive(Clone)]
struct Client {
    handle: tokio::runtime::Handle,
    runtime: ActorRef<Runtime>,
    /// What device names end in, such as "tail1234.ts.net".
    domain: Option<String>,
    /// This device, which is not among its own peers.
    name: String,
    address: Ipv4Addr,
}

/// What the client needs after an option changed.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Change { Nothing, Restart, SignOut }

/// The options a user can type. Empty means the default.
#[derive(Clone, Default)]
struct Options {
    /// This device's name in the tailnet.
    name: String,
    /// The control server's address, for a self-hosted one such as Headscale.
    server: String,
    /// Networks to reach through other devices.
    networks: Vec<Ipv4Network>,
}

impl Options {
    fn load() -> Self {
        let mut options = Self::default();
        let saved = std::fs::read(crate::sys::path(tailnet_link::OPTIONS)).ok().and_then(|text| serde_json::from_slice::<serde_json::Value>(&text).ok());
        for (id, value) in saved.iter().filter_map(|saved| saved.as_object()).flatten() {
            if let Some(value) = value.as_str() { let _ = options.set(id, value); }
        }
        options
    }

    fn fields(&self) -> [(&'static str, String); 3] {
        let networks: Vec<_> = self.networks.iter().map(ToString::to_string).collect();
        [("name", crate::quote(&self.name)), ("server", crate::quote(&self.server)), ("networks", crate::quote(&networks.join(", ")))]
    }

    /// Checks and takes what the user typed.
    fn set(&mut self, id: &str, value: &str) -> Result<Change, String> {
        let value = value.trim();
        match id {
            "name" => {
                let name = value.to_ascii_lowercase().replace([' ', '_'], "-");
                let valid = name.len() <= 63 && !name.starts_with('-') && !name.ends_with('-') && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
                if !valid { return Err("A device name has only letters, digits and hyphens, 63 at most.".into()); }
                self.name = name;
                Ok(Change::Restart)
            }
            "server" => {
                let server = match value {
                    "" => String::new(),
                    value => {
                        let address = if value.contains("://") { value.to_owned() } else { format!("https://{value}") };
                        let url = url::Url::parse(&address).ok().filter(|url| url.scheme() == "https" && url.has_host());
                        url.ok_or("Enter the server's address, starting with https://.")?.to_string()
                    }
                };
                if server == self.server { return Ok(Change::Nothing); }
                self.server = server;
                // One server's keys mean nothing to another, and would link the two.
                Ok(Change::SignOut)
            }
            "networks" => {
                self.networks = value.split([',', ' ', '\n']).filter(|network| !network.is_empty()).map(network).collect::<Result<_, _>>()?;
                Ok(tailnet_link::NETWORKS_CHANGED)
            }
            _ => Err("Unknown Tailscale option.".into()),
        }
    }
}

/// A network such as "192.168.1.0/24".
fn network(text: &str) -> Result<Ipv4Network, String> {
    text.parse::<Ipv4Network>().ok().filter(|network| text.contains('/') && network.prefix() >= 8)
        .and_then(|given| Ipv4Network::new(given.network(), given.prefix()).ok())
        .ok_or_else(|| format!("\"{text}\" is not a network such as 192.168.1.0/24."))
}

fn options() -> Options { OPTIONS.read().map(|options| options.clone()).unwrap_or_default() }

/// Changes an option, takes an auth key ("key"), or signs out ("sign_out").
pub(crate) fn set(id: &str, value: &str) -> Result<Change, String> {
    match id {
        "sign_out" => return Ok(Change::SignOut),
        "key" => {
            let key = value.trim();
            if key.is_empty() { return Ok(Change::Nothing); }
            *lock(&AUTH_KEY) = Some(key.to_owned());
            return Ok(Change::Restart);
        }
        _ => {}
    }
    let mut options = OPTIONS.write().map_err(|error| error.to_string())?;
    let mut changed = options.clone();
    let change = changed.set(id, value)?;
    crate::user::write_private(&crate::sys::path(tailnet_link::OPTIONS), crate::object(&changed.fields()).as_bytes())?;
    *options = changed;
    Ok(change)
}

/// Forgets this device's identity in the tailnet. Call with the client stopped.
pub(crate) fn sign_out() -> io::Result<()> {
    match std::fs::remove_file(crate::sys::path(tailnet_link::KEYS)) { Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error), _ => Ok(()) }
}

fn lock<T>(mutex: &'static Mutex<T>) -> MutexGuard<'static, T> { mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner) }

/// Sets the switch, and says whether that changed it. The caller then starts or stops the client.
pub(crate) fn enable(on: bool) -> bool { ENABLED.swap(on, Ordering::AcqRel) != on }
pub(crate) fn block_incoming(on: bool) { BLOCK_INCOMING.store(on, Ordering::Release); }
pub(crate) fn enabled() -> bool { ENABLED.load(Ordering::Acquire) }
/// The networks to reach through other devices.
#[allow(dead_code)] // Android asks for each packet, below.
pub(crate) fn networks() -> Vec<Ipv4Network> { options().networks }
#[allow(dead_code)]
pub(crate) fn in_networks(address: Ipv4Addr) -> bool { OPTIONS.read().is_ok_and(|options| options.networks.iter().any(|network| network.contains(address))) }

/// Starts the client when it is switched on. Call with a tunnel up.
pub(crate) fn start() {
    let mut running = lock(&RUNNING);
    if !enabled() || running.is_some() { return; }
    let runtime = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("mustela-tailnet").enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => return *lock(&STATE) = State::Failed(error.to_string()),
    };
    let link = {
        let _context = runtime.enter();
        match Link::open() {
            Ok(link) => Arc::new(link),
            Err(error) => {
                crate::diagnostic("WARN", &format!("Tailscale: {error}"));
                return *lock(&STATE) = State::Failed(error);
            }
        }
    };
    *lock(&STATE) = State::Connecting;
    let carried = link.clone();
    runtime.spawn(async move {
        loop {
            let Err(error) = run(&carried).await;
            crate::diagnostic("WARN", &format!("Tailscale: {error}"));
            lock(&CLIENT).take();
            *lock(&STATE) = State::Failed(error);
            tokio::time::sleep(RETRY).await;
        }
    });
    *running = Some((runtime, link));
}

/// Stops the client and closes its sockets.
pub(crate) fn stop() {
    let mut running = lock(&RUNNING);
    lock(&CLIENT).take();
    if let Some((runtime, link)) = running.take() {
        runtime.shutdown_timeout(Duration::from_secs(1));
        drop(link);
    }
    *lock(&STATE) = State::Waiting;
}

/// What the app shows: "state", with the sign-in "url", the "address" or the "message", and the options.
pub(crate) fn status() -> String {
    let (state, key, value) = match &*lock(&STATE) {
        _ if !enabled() => ("off", "message", String::new()),
        State::Waiting => ("waiting", "message", String::new()),
        State::Connecting => ("connecting", "message", String::new()),
        State::SignIn(url) => ("sign_in", "url", url.clone()),
        State::Connected(address) => ("connected", "address", address.to_string()),
        State::Failed(error) => ("failed", "message", error.clone()),
    };
    let mut fields = vec![("state", crate::quote(state)), (key, crate::quote(&value)), ("default_name", crate::quote(tailnet_link::NAME)),
        ("block_incoming", BLOCK_INCOMING.load(Ordering::Acquire).to_string())];
    fields.extend(options().fields());
    crate::object(&fields)
}

/// Whether an address is in Tailscale's range, 100.64.0.0/10.
#[allow(dead_code)] // The desktop's routes decide.
#[inline]
pub(crate) fn in_tailnet(address: Ipv4Addr) -> bool { address.octets()[0] == 100 && address.octets()[1] & 0xc0 == 64 }

/// Whether this is the client's own search for a direct path (its "disco" messages).
/// A device's address may be in a network that this same device leads to; carried
/// there, the search would succeed and the client would send its tunnel into itself.
fn is_probe(packet: &[u8]) -> bool {
    let payload = usize::from(packet[0] & 15) * 4 + 8;
    packet[9] == UDP && packet.get(payload..).is_some_and(|payload| payload.starts_with("TS\u{1f4ac}".as_bytes()))
}

/// The UDP conversations this device began, so that their answers are let in while
/// incoming connections are blocked.
#[derive(Default)]
struct Conversations(HashSet<[u8; 8]>);

impl Conversations {
    const LIMIT: usize = 4096;

    /// The other device's address, its port and this one's.
    fn key(packet: &[u8], address: usize, theirs: usize, ours: usize) -> Option<[u8; 8]> {
        let ports = usize::from(packet[0] & 15) * 4;
        let mut key = [0; 8];
        key[..4].copy_from_slice(&packet[address..address + 4]);
        key[4..6].copy_from_slice(packet.get(ports + theirs..ports + theirs + 2)?);
        key[6..].copy_from_slice(packet.get(ports + ours..ports + ours + 2)?);
        Some(key)
    }

    fn sent(&mut self, packet: &[u8]) {
        if packet[9] != UDP || !starts(packet) { return; }
        if self.0.len() >= Self::LIMIT { self.0.clear(); }
        self.0.extend(Self::key(packet, DESTINATION, 2, 0));
    }

    /// Whether a packet from the tailnet answers this device rather than starting something.
    fn answers(&self, packet: &[u8]) -> bool {
        // The rest of a fragmented packet is useless without its start.
        if !starts(packet) { return true; }
        let header = usize::from(packet[0] & 15) * 4;
        match packet[9] {
            TCP => packet.get(header + 13).is_some_and(|flags| flags & (crate::packet::SYN | crate::packet::ACK) != crate::packet::SYN),
            UDP => Self::key(packet, SOURCE, 0, 2).is_some_and(|key| self.0.contains(&key)),
            // Echo reply, unreachable, time exceeded, bad parameter.
            ICMP => packet.get(header).is_some_and(|kind| matches!(kind, 0 | 3 | 11 | 12)),
            _ => false,
        }
    }
}

/// Whether an IPv4 packet is whole or a first fragment, and so has the transport's header.
fn starts(packet: &[u8]) -> bool { u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff == 0 }

/// The saved keys, or new ones.
fn keys() -> Result<ts_keys::NodeState, String> {
    let path = crate::sys::path(tailnet_link::KEYS);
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

/// Connects to the tailnet and carries packets until something fails.
async fn run(link: &Link) -> Result<std::convert::Infallible, String> {
    link.ready().await?;
    let options = options();
    let mut control = ts_control::Config {
        hostname: Some(if options.name.is_empty() { tailnet_link::NAME.into() } else { options.name }), client_name: Some("Mustela VPN".into()), ..Default::default()
    };
    if !options.server.is_empty() { control.server_url = options.server.parse().map_err(|_| "The control server's address is not valid.")?; }
    let _ = ts_runtime::ON_PATH_CHANGE.set(|direct| crate::diagnostic("INFO", if direct { "Tailscale reaches a device directly." } else { "Tailscale lost a direct path and uses a relay." }));
    let client = Runtime::spawn(ts_runtime::Config {
        control_config: control,
        auth_key: lock(&AUTH_KEY).clone(),
        keys: keys()?,
    });
    client.wait_for_startup_result().await.map_err(|error| error.to_string())?;
    match client.ask(AuthUrl).await.map_err(|error| error.to_string())? {
        AuthResponse::Authorized => {}
        AuthResponse::InteractiveAuthRequired(url) => {
            crate::diagnostic("INFO", "Tailscale is waiting for the sign-in.");
            *lock(&STATE) = State::SignIn(url.into());
        }
        AuthResponse::KeyRejected => {
            lock(&AUTH_KEY).take();
            return Err("The auth key was not accepted.".into());
        }
    }
    // Answered once the sign-in is complete.
    let node = client.ask(SelfNode).await.map_err(|error| error.to_string())?.ok_or("Tailscale assigned no address.")?;
    let address = node.tailnet_address.ipv4.addr();
    lock(&AUTH_KEY).take();
    let (channel,) = client.ask(GetChannel).await.map_err(|error| error.to_string())?;
    *lock(&CLIENT) = Some(Client { handle: tokio::runtime::Handle::current(), runtime: client.clone(), domain: node.tailnet.map(|domain| domain.to_ascii_lowercase()),
        name: node.hostname.to_ascii_lowercase(), address });
    link.connected(address)?;
    *lock(&STATE) = State::Connected(address);
    crate::diagnostic("INFO", "Tailscale is connected through the VPN.");
    let conversations = Mutex::new(Conversations::default());
    let conversations = || conversations.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let outgoing = async {
        while let Some(mut packet) = link.receive().await {
            if is_probe(&packet) || !rewrite(&mut packet, SOURCE, address) { continue; }
            conversations().sent(&packet);
            if !channel.send(packet).await { break; }
        }
    };
    let incoming = async {
        while let Some(packet) = channel.receive().await {
            if !is_for(&packet, address) || BLOCK_INCOMING.load(Ordering::Acquire) && !conversations().answers(&packet) { continue; }
            link.deliver(packet).await;
        }
    };
    // Together in one task but independent: a full queue one way never holds up the other.
    tokio::select! {
        () = outgoing => {}
        () = incoming => {}
        () = client.wait_for_shutdown() => {}
    }
    Err("The client stopped.".into())
}

/// Whether this is an IPv4 packet to `address`.
fn is_for(packet: &[u8], address: Ipv4Addr) -> bool { packet.len() >= 20 && packet[0] >> 4 == 4 && packet[DESTINATION..DESTINATION + 4] == address.octets() }

/// Updates a checksum for a 16-bit field that changed (RFC 1624).
fn adjust(checksum: &mut [u8], old: [u8; 2], new: [u8; 2]) {
    let mut sum = u32::from(!u16::from_be_bytes([checksum[0], checksum[1]])) + u32::from(!u16::from_be_bytes(old)) + u32::from(u16::from_be_bytes(new));
    while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16); }
    checksum[..2].copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

/// Replaces the address at `at` in an IPv4 packet, and lowers a TCP handshake's
/// segment size to [`MSS`]. False for a malformed packet.
pub(crate) fn rewrite(packet: &mut [u8], at: usize, address: Ipv4Addr) -> bool {
    if packet.len() < 20 { return false; }
    let header = usize::from(packet[0] & 15) * 4;
    if header < 20 || packet.len() < header { return false; }
    let first = starts(packet);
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

/// What the tailnet's device names end in, once connected.
#[allow(dead_code)] // For the desktop's resolver settings.
pub(crate) fn domain() -> Option<String> { lock(&CLIENT).as_ref()?.domain.clone() }

/// Answers a lookup of a tailnet device, by its short name such as "laptop" or its full
/// one such as "laptop.tail1234.ts.net", so names work and stay inside.
/// None: the query is for the ordinary resolver.
pub(crate) fn answer(query: &[u8]) -> Option<Vec<u8>> {
    if !enabled() { return None; }
    let end = crate::dns::question_end(query)?;
    let name = name(&query[12..end - 4])?;
    let client = lock(&CLIENT).clone()?;
    let (device, inside) = match name.split_once('.') {
        None => (name.as_str(), true),
        Some((device, domain)) => (device, client.domain.as_deref() == Some(domain)),
    };
    if inside && device == client.name { return Some(reply(query, end, client.address)); }
    if name.is_empty() || !(inside || name.ends_with(".ts.net")) { return None; }
    let peer = client.handle.block_on(async { tokio::time::timeout(Duration::from_secs(2), client.runtime.ask(PeerByName { name })).await }).ok()?.ok()??;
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
            assert_eq!(in_tailnet(address.into()), inside);
        }
    }

    /// Tailscale's crates move together: a stand-in left at an older version would go unused
    /// without an error, and the client would report the computer's own addresses again.
    #[test]
    fn the_stand_ins_are_used() {
        for lock in [include_str!("../../Cargo.lock"), include_str!("../../android/native/Cargo.lock")] {
            let packages: Vec<_> = lock.split("[[package]]").filter(|package| ["ts_netmon", "ts_netstack_smoltcp", "ts_runtime", "ts_tls_util"]
                .iter().any(|name| package.contains(&format!("name = \"{name}\"\n")))).collect();
            assert_eq!(packages.len(), 4);
            assert!(!packages.iter().any(|package| package.contains("\nsource = ")), "{packages:?}");
        }
    }

    #[test]
    fn options_are_checked_before_they_are_kept() {
        let mut options = Options::default();
        assert!(options.set("name", " Aidens Phone ").is_ok_and(|change| change == Change::Restart));
        assert!(options.set("server", "headscale.example.com").is_ok_and(|change| change == Change::SignOut));
        assert!(options.set("server", "https://headscale.example.com/").is_ok_and(|change| change == Change::Nothing));
        assert!(options.set("networks", "192.168.1.7/24, 10.8.0.0/16").is_ok_and(|change| change == tailnet_link::NETWORKS_CHANGED));
        for (id, value) in [("name", "-phone"), ("name", "phone.home"), ("server", "http://headscale.example.com"), ("networks", "0.0.0.0/0"), ("networks", "192.168.1.7"), ("nothing", "")] {
            assert!(options.set(id, value).is_err(), "{id} {value}");
        }
        let values = options.fields().map(|(_, value)| value);
        assert_eq!(values, ["\"aidens-phone\"".to_owned(), "\"https://headscale.example.com/\"".into(), "\"192.168.1.0/24, 10.8.0.0/16\"".into()]);
    }

    #[test]
    fn blocking_incoming_connections_lets_answers_in() {
        let udp = |from: &str, to: &str| udp_packets(from.parse().unwrap(), to.parse().unwrap(), b"x", 1280, 1).remove(0);
        let mut conversations = Conversations::default();
        conversations.sent(&udp("100.101.102.103:5000", "100.64.0.7:53"));
        assert!(conversations.answers(&udp("100.64.0.7:53", "100.101.102.103:5000")));
        assert!(!conversations.answers(&udp("100.64.0.7:54", "100.101.102.103:5000")));
        assert!(!conversations.answers(&handshake(TAILNET, 1160)));
        let mut answer = handshake(TAILNET, 1160);
        answer[33] = SYN | ACK;
        assert!(conversations.answers(&answer));
        let mut ping = answer.clone();
        ping[9] = ICMP;
        ping[20] = 8;
        assert!(!conversations.answers(&ping));
        ping[20] = 0;
        assert!(conversations.answers(&ping));
    }

    #[test]
    fn the_clients_own_search_for_a_path_is_recognised() {
        let udp = |payload: &[u8]| udp_packets("10.2.0.2:41641".parse().unwrap(), "192.168.1.5:41641".parse().unwrap(), payload, 1280, 1).remove(0);
        assert!(is_probe(&udp(b"TS\xf0\x9f\x92\xac rest")));
        assert!(!is_probe(&udp(b"TS")));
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
