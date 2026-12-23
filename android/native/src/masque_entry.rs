//! The Warp MASQUE entry layer for VPN Gate under Automatic: the volunteer server
//! sees Cloudflare's address instead of the phone's.
//!
//! The desktop gives the entry its own adapter. An Android app has one VPN interface,
//! which OpenVPN needs, so this tunnel runs in process: OpenVPN connects to a loopback
//! port, and what it sends there leaves through MASQUE. UDP datagrams are wrapped here
//! (`packet`); TCP goes over the userspace stack (`tunnel_stream`).
use crate::auto::tunnel_speed::Link;
use crate::connect_ip::{session, Identity, Tunnel};
use crate::masque::{follow_network, open};
use crate::packet::{udp_packets, udp_payload};
use crate::tunnel_stream::Dialer;
use std::{io, net::{Ipv4Addr, SocketAddr, SocketAddrV4}, sync::{atomic::{AtomicUsize, Ordering::Relaxed}, mpsc, Arc, Mutex, PoisonError}};
use tokio::{net::{TcpListener, UdpSocket}, runtime::Handle, sync::{mpsc as async_mpsc, Notify}, task::{JoinHandle, JoinSet}};

/// OpenVPN's interface MTU inside MASQUE: a full packet, with the most any cipher and digest
/// VPN Gate may name adds (AES-CBC with SHA512), fits the entry tunnel's 1280 bytes.
pub(crate) const MTU: u16 = 1148;

/// Where packets from the entry tunnel go: to the server being tried.
type Deliver = Box<dyn Fn(&[u8]) + Send>;

/// What the entry tunnel carried one way, to show in the log where a server's traffic stops.
#[derive(Default)]
struct Carried { packets: AtomicUsize, largest: AtomicUsize }

impl Carried {
    fn add(&self, size: usize) { self.packets.fetch_add(1, Relaxed); self.largest.fetch_max(size, Relaxed); }
    fn take(&self) -> String { format!("{} packets (largest {})", self.packets.swap(0, Relaxed), self.largest.swap(0, Relaxed)) }
}

/// The entry tunnel. It closes when this is dropped, so stop OpenVPN first.
pub(crate) struct Entry {
    session: Option<session::Session>,
    runtime: Handle,
    network: Arc<Notify>,
    local: Ipv4Addr,
    up: async_mpsc::UnboundedSender<Vec<u8>>,
    deliver: Arc<Mutex<Option<Deliver>>>,
    /// Sent and received since the last `carried`.
    traffic: Arc<[Carried; 2]>,
    /// The relay for the server being tried.
    relay: Mutex<Option<JoinHandle<()>>>,
}

/// The entry tunnel's device: the relay's packets.
struct Device {
    up: tokio::sync::Mutex<async_mpsc::UnboundedReceiver<Vec<u8>>>,
    deliver: Arc<Mutex<Option<Deliver>>>,
    network: Arc<Notify>,
    traffic: Arc<[Carried; 2]>,
}

impl session::Host for Device {
    async fn open(&self) -> Result<Tunnel, String> { open().await }
    async fn read(&self, packet: &mut [u8]) -> io::Result<usize> {
        let next = self.up.lock().await.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
        packet.get_mut(..next.len()).ok_or(io::ErrorKind::InvalidData)?.copy_from_slice(&next);
        self.traffic[0].add(next.len());
        Ok(next.len())
    }
    async fn write(&self, packet: &[u8]) -> io::Result<()> {
        self.traffic[1].add(packet.len());
        if let Some(deliver) = self.deliver.lock().unwrap_or_else(PoisonError::into_inner).as_ref() { deliver(packet); }
        Ok(())
    }
    async fn network_returned(&self) { self.network.notified().await; }
    async fn roam(&self, tunnel: &Tunnel) -> String { follow_network(tunnel, &self.network).await }
}

impl Entry {
    pub(crate) fn open() -> Result<Self, String> {
        crate::masque::prepare()?;
        let local = Identity::load()?.ipv4;
        let (runtime, tunnel) = session::connect(open()).map_err(|error|
            if error == crate::attempt::CANCELLED { error } else { format!("Could not start the Warp MASQUE entry layer: {error}") })?;
        let (up, packets) = async_mpsc::unbounded_channel();
        let (deliver, network, traffic) = (Arc::new(Mutex::new(None)), Arc::new(Notify::new()), Arc::<[Carried; 2]>::default());
        let handle = runtime.handle().clone();
        let device = Device { up: tokio::sync::Mutex::new(packets), deliver: deliver.clone(), network: network.clone(), traffic: traffic.clone() };
        let session = session::Session::start(runtime, tunnel, device);
        Ok(Self { session: Some(session), runtime: handle, network, local, up, deliver, traffic, relay: Mutex::new(None) })
    }

    /// The loopback address that reaches `server` through the entry tunnel, in place of
    /// the one for the server before it.
    pub(crate) fn relay(&self, server: SocketAddrV4, tcp: bool) -> Result<SocketAddr, String> {
        let (address, deliver, task) = self.runtime.block_on(async {
            if tcp { relay_tcp(self.local, server, self.up.clone()).await } else { relay_udp(self.local, server, self.up.clone()).await }
        }).map_err(|error| format!("Could not relay OpenVPN through Warp MASQUE: {error}"))?;
        *self.deliver.lock().unwrap_or_else(PoisonError::into_inner) = Some(deliver);
        if let Some(old) = self.relay.lock().unwrap_or_else(PoisonError::into_inner).replace(task) { old.abort(); }
        Ok(address)
    }

    /// What the tunnel sent and received since this was last asked.
    pub(crate) fn carried(&self) -> String { format!("MASQUE sent {}, received {}", self.traffic[0].take(), self.traffic[1].take()) }

    /// The device moved to another network: the entry tunnel follows it.
    pub(crate) fn network_changed(&self) { self.network.notify_one(); }
}

impl Drop for Entry {
    fn drop(&mut self) { if let Some(session) = self.session.take() { session.end(); } }
}

type Relay = (SocketAddr, Deliver, JoinHandle<()>);

async fn relay_udp(local: Ipv4Addr, server: SocketAddrV4, up: async_mpsc::UnboundedSender<Vec<u8>>) -> io::Result<Relay> {
    let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
    let address = socket.local_addr()?;
    // OpenVPN opens a new socket each time it reconnects: answers go to the latest. Its port is
    // kept through the tunnel, as a server may ignore a new session from a port it already knows.
    let client = Arc::new(Mutex::new(None::<SocketAddr>));
    let (answers, latest) = (socket.clone(), client.clone());
    let deliver = move |packet: &[u8]| {
        let client = *latest.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(client) = client else { return };
        if let Some(payload) = udp_payload(packet, server, SocketAddrV4::new(local, client.port())) { let _ = answers.try_send_to(payload, client); }
    };
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65535];
        let mut id = 0u16;
        // A receive error is an earlier answer refused by a socket OpenVPN has closed.
        loop {
            let Ok((size, from)) = socket.recv_from(&mut buffer).await else { continue };
            *client.lock().unwrap_or_else(PoisonError::into_inner) = Some(from);
            id = id.wrapping_add(1);
            for packet in udp_packets(SocketAddrV4::new(local, from.port()), server, &buffer[..size], usize::from(crate::connect_ip::MTU), id) {
                if up.send(packet).is_err() { return; }
            }
        }
    });
    Ok((address, Box::new(deliver), task))
}

async fn relay_tcp(local: Ipv4Addr, server: SocketAddrV4, up: async_mpsc::UnboundedSender<Vec<u8>>) -> io::Result<Relay> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let (to_stack, from_tunnel) = mpsc::channel();
    let dialer = Arc::new(Dialer::spawn(Link { from_tunnel, to_tunnel: up }, local).map_err(io::Error::other)?);
    let task = tokio::spawn(async move {
        // A new connection ends the last one, which a network change can leave waiting for a
        // server that no longer answers.
        let mut connection = JoinSet::new();
        while let Ok((mut client, _)) = listener.accept().await {
            connection.abort_all();
            let dialer = dialer.clone();
            connection.spawn(async move {
                match dialer.dial(*server.ip(), server.port()).await {
                    Ok(mut stream) => { let _ = tokio::io::copy_bidirectional(&mut client, &mut stream).await; }
                    Err(error) => crate::log::warn(&format!("{server} through Warp MASQUE: {error}")),
                }
            });
        }
    });
    Ok((address, Box::new(move |packet: &[u8]| { let _ = to_stack.send(packet.to_vec()); }), task))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(172, 16, 0, 2);

    #[tokio::test]
    async fn udp_datagrams_cross_the_tunnel_both_ways() {
        let server: SocketAddrV4 = "198.51.100.7:1194".parse().unwrap();
        let (up, mut sent) = async_mpsc::unbounded_channel();
        let (address, deliver, _task) = relay_udp(LOCAL, server, up).await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"hello", address).await.unwrap();
        let packet = sent.recv().await.unwrap();
        let local = SocketAddrV4::new(LOCAL, client.local_addr().unwrap().port());
        assert_eq!(udp_payload(&packet, local, server), Some(&b"hello"[..]));
        // Only the server's own datagrams come back.
        let other = "198.51.100.8:1194".parse().unwrap();
        deliver(&udp_packets(other, local, b"stray", 1280, 1)[0]);
        deliver(&udp_packets(server, local, b"answer", 1280, 2)[0]);
        let mut buffer = [0u8; 16];
        let size = tokio::time::timeout(Duration::from_secs(3), client.recv(&mut buffer)).await.unwrap().unwrap();
        assert_eq!(&buffer[..size], b"answer");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn tcp_connections_leave_as_packets_to_the_server() {
        let (up, mut sent) = async_mpsc::unbounded_channel();
        let (address, _deliver, _task) = relay_tcp(LOCAL, "198.51.100.7:443".parse().unwrap(), up).await.unwrap();
        let _client = tokio::net::TcpStream::connect(address).await.unwrap();
        let packet = tokio::time::timeout(Duration::from_secs(3), sent.recv()).await.unwrap().unwrap();
        assert_eq!((packet[9], &packet[12..16], &packet[16..20], &packet[22..24]), (6, &LOCAL.octets()[..], &[198, 51, 100, 7][..], &443u16.to_be_bytes()[..]));
        // A reconnect gets its own connection while the first still waits for the server.
        let _again = tokio::net::TcpStream::connect(address).await.unwrap();
        let first = packet[20..22].to_vec();
        tokio::time::timeout(Duration::from_secs(3), async { while sent.recv().await.unwrap()[20..22] == first[..] {} }).await.unwrap();
    }
}
