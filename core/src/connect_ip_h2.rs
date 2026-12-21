//! WARP's CONNECT-IP over HTTP/2 on TCP 443, for networks that block or
//! throttle UDP and so the HTTP/3 tunnel.
//!
//! Cloudflare's HTTP/2 variant, as its own client and usque use it: a plain
//! CONNECT to `cloudflareaccess.com` with `cf-connect-proto: cf-connect-ip`,
//! the same client certificate and server key pin as HTTP/3, and each IP
//! packet in a DATAGRAM capsule (RFC 9297, type 0) on the request stream,
//! without the context ID that HTTP/3 datagrams carry.
// Unit tests replace the live transport, so only the tests use parts of this.
#![cfg_attr(test, allow(dead_code))]
use crate::connect_ip::{put_varint, Identity, Sent, Tunnel, SNI};
use bytes::{Buf, Bytes, BytesMut};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

const URI: &str = "https://cloudflareaccess.com/";
const DATAGRAM: u64 = 0;
/// Capsules larger than any IP packet are refused rather than buffered.
const MAX_CAPSULE: usize = 65_535;
/// Packets waiting for the TCP connection. Beyond this the newest packet is
/// dropped, as a congested router would, rather than buffering without end.
const QUEUE: usize = 1024;
/// A batch written at once, so small packets share TLS records.
const BATCH: usize = 64 * 1024;
/// HTTP/2 PING keeps the connection alive and proves it still answers. A
/// TCP connection on a network that went away only fails after minutes.
/// Longer on Android, where each ping wakes the radio (see `connect_ip::KEEP_ALIVE`).
const PING_EVERY: Duration = Duration::from_secs(if cfg!(target_os = "android") { 25 } else { 5 });
const PONG_WAIT: Duration = Duration::from_secs(if cfg!(target_os = "android") { 10 } else { 5 });
const CLOSED: &str = "WARP closed the HTTP/2 tunnel";
const TLS_FAILED: &str = "WARP HTTP/2 TLS handshake failed";
/// TCP connections to try. Not every server behind WARP's TCP address does
/// MASQUE: about one connection in five reaches an ordinary Cloudflare
/// server, which presents the public cloudflareclient.com certificate (or
/// refuses the handshake). Each new connection is balanced afresh.
pub(crate) const ATTEMPTS: usize = 4;

/// Whether `error` from [`connect`] came from a server that does not do
/// MASQUE, so a new TCP connection may reach one that does.
pub(crate) fn other_server(error: &str) -> bool { error.starts_with(TLS_FAILED) }

/// CONNECT-IP over HTTP/2. Its tasks end when it is dropped.
pub(crate) struct Http2Tunnel {
    outgoing: mpsc::Sender<Bytes>,
    incoming: Mutex<mpsc::Receiver<Bytes>>,
    /// Cancelled once any part of the connection ends.
    ended: CancellationToken,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Http2Tunnel {
    fn drop(&mut self) {
        for task in &self.tasks { task.abort(); }
    }
}

impl Http2Tunnel {
    pub(crate) fn send(&self, packet: &[u8]) -> Sent {
        if self.ended.is_cancelled() { return Sent::Closed(CLOSED.into()); }
        match self.outgoing.try_send(capsule(packet)) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Sent::Ok,
            Err(mpsc::error::TrySendError::Closed(_)) => Sent::Closed(CLOSED.into()),
        }
    }

    pub(crate) async fn receive(&self) -> Result<Bytes, String> {
        let mut incoming = self.incoming.lock().await;
        tokio::select! {
            packet = incoming.recv() => packet.ok_or_else(|| CLOSED.to_owned()),
            () = self.ended.cancelled() => Err(CLOSED.to_owned()),
        }
    }
}

fn capsule(packet: &[u8]) -> Bytes {
    let mut capsule = BytesMut::with_capacity(packet.len() + 4);
    put_varint(&mut capsule, DATAGRAM);
    put_varint(&mut capsule, packet.len() as u64);
    capsule.extend_from_slice(packet);
    capsule.freeze()
}

/// A QUIC variable-length integer at the start of `bytes`, and its length.
fn varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    let length = 1usize << (first >> 6);
    let bytes = bytes.get(..length)?;
    let value = bytes[1..].iter().fold(u64::from(first & 0x3f), |value, byte| value << 8 | u64::from(*byte));
    Some((value, length))
}

/// Takes the next whole capsule from `buffer`: its type and payload. `None`
/// while more bytes are needed.
fn take_capsule(buffer: &mut BytesMut) -> Result<Option<(u64, Bytes)>, String> {
    let Some((kind, kind_length)) = varint(buffer) else { return Ok(None) };
    let Some((length, length_length)) = varint(&buffer[kind_length..]) else { return Ok(None) };
    let length = usize::try_from(length).ok().filter(|length| *length <= MAX_CAPSULE)
        .ok_or("WARP sent an oversized HTTP/2 capsule")?;
    let header = kind_length + length_length;
    if buffer.len() < header + length { return Ok(None); }
    buffer.advance(header);
    Ok(Some((kind, buffer.split_to(length).freeze())))
}

/// Opens the HTTP/2 CONNECT-IP tunnel over an established TCP connection to
/// WARP's HTTP/2 endpoint.
pub(crate) async fn connect(identity: &Identity, tcp: tokio::net::TcpStream) -> Result<Tunnel, String> {
    tcp.set_nodelay(true).map_err(|error| error.to_string())?;
    let mut tls = crate::connect_ip::tls(identity)?;
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let name = rustls::pki_types::ServerName::try_from(SNI).map_err(|error| error.to_string())?;
    let stream = tokio_rustls::TlsConnector::from(Arc::new(tls)).connect(name, tcp).await
        .map_err(|error| format!("{TLS_FAILED}: {error}"))?;
    // Cloudflare's endpoint takes HTTP/2 without always confirming it by
    // ALPN, so only another protocol is refused.
    if stream.get_ref().1.alpn_protocol().is_some_and(|protocol| protocol != b"h2") {
        return Err("WARP's TCP endpoint did not offer HTTP/2".into());
    }
    let (client, mut connection) = h2::client::Builder::new()
        .initial_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(8 * 1024 * 1024)
        .enable_push(false)
        .handshake::<_, Bytes>(stream).await.map_err(|error| format!("WARP HTTP/2 handshake failed: {error}"))?;
    let ended = CancellationToken::new();
    let mut ping = connection.ping_pong().ok_or("HTTP/2 PING unavailable")?;
    let mut tasks = Vec::new();
    let done = ended.clone();
    tasks.push(tokio::spawn(async move {
        if let Err(error) = connection.await { eprintln!("Mustela VPN MASQUE: HTTP/2 connection ended: {error}"); }
        done.cancel();
    }));
    let started = async {
        let mut client = client.ready().await.map_err(|error| error.to_string())?;
        let request = http::Request::builder().method(http::Method::CONNECT).uri(URI)
            .header("user-agent", "").header("cf-connect-proto", "cf-connect-ip").header("pq-enabled", "false")
            .body(()).map_err(|error| error.to_string())?;
        let (response, send) = client.send_request(request, false).map_err(|error| error.to_string())?;
        let response = response.await.map_err(|error| format!("WARP did not answer CONNECT-IP over HTTP/2: {error}"))?;
        if !response.status().is_success() {
            return Err(format!("WARP rejected CONNECT-IP over HTTP/2 ({})", response.status().as_u16()));
        }
        Ok::<_, String>((send, response.into_body()))
    };
    let (mut send, mut body) = match started.await {
        Ok(streams) => streams,
        Err(error) => { for task in &tasks { task.abort(); } return Err(error); }
    };
    let (outgoing, mut queued) = mpsc::channel::<Bytes>(QUEUE);
    let (arrived, incoming) = mpsc::channel::<Bytes>(QUEUE);
    // Device to WARP: batch what is queued and write it within the window.
    let done = ended.clone();
    tasks.push(tokio::spawn(async move {
        while let Some(first) = queued.recv().await {
            let mut batch = BytesMut::from(first);
            while batch.len() < BATCH {
                match queued.try_recv() { Ok(more) => batch.extend_from_slice(&more), Err(_) => break }
            }
            let mut data = batch.freeze();
            while !data.is_empty() {
                send.reserve_capacity(data.len());
                let granted = match std::future::poll_fn(|context| send.poll_capacity(context)).await {
                    Some(Ok(granted)) => granted,
                    _ => { done.cancel(); return; }
                };
                if granted == 0 { continue; }
                if send.send_data(data.split_to(granted.min(data.len())), false).is_err() { done.cancel(); return; }
            }
        }
        done.cancel();
    }));
    // WARP to device: unpack DATAGRAM capsules; others (address and route
    // assignments) are read and dropped, as over HTTP/3.
    let done = ended.clone();
    tasks.push(tokio::spawn(async move {
        let mut buffer = BytesMut::new();
        while let Some(Ok(chunk)) = body.data().await {
            let _ = body.flow_control().release_capacity(chunk.len());
            buffer.extend_from_slice(&chunk);
            loop {
                match take_capsule(&mut buffer) {
                    Ok(Some((DATAGRAM, packet))) => if arrived.send(packet).await.is_err() { done.cancel(); return; },
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(error) => { eprintln!("Mustela VPN MASQUE: {error}"); done.cancel(); return; }
                }
            }
        }
        done.cancel();
    }));
    let done = ended.clone();
    tasks.push(tokio::spawn(async move {
        loop {
            tokio::time::sleep(PING_EVERY).await;
            match tokio::time::timeout(PONG_WAIT, ping.ping(h2::Ping::opaque())).await {
                Ok(Ok(_)) => {}
                _ => {
                    eprintln!("Mustela VPN MASQUE: WARP stopped answering HTTP/2 PING");
                    done.cancel();
                    return;
                }
            }
        }
    }));
    Ok(Tunnel::Http2(Http2Tunnel { outgoing, incoming: Mutex::new(incoming), ended, tasks }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capsules_round_trip_across_split_reads() {
        let packet = vec![0x45u8; 1300];
        let first = capsule(&packet);
        assert_eq!(&first[..3], &[0x00, 0x45, 0x14]);
        let mut wire = BytesMut::new();
        wire.extend_from_slice(&first);
        // An address capsule (type 1) between datagrams is skipped by type.
        wire.extend_from_slice(&[0x01, 0x02, 0xaa, 0xbb]);
        wire.extend_from_slice(&capsule(&[0x60; 40]));
        let mut buffer = BytesMut::new();
        let mut taken = Vec::new();
        for piece in wire.chunks(7) {
            buffer.extend_from_slice(piece);
            while let Some(capsule) = take_capsule(&mut buffer).unwrap() { taken.push(capsule); }
        }
        assert_eq!(taken.len(), 3);
        assert_eq!(taken[0], (DATAGRAM, Bytes::from(packet)));
        assert_eq!(taken[1], (1, Bytes::from_static(&[0xaa, 0xbb])));
        assert_eq!(taken[2].1.len(), 40);
        assert!(buffer.is_empty());
    }

    /// An IPv4 DNS query for cloudflare.com to 1.1.1.1 from `source`.
    fn dns_query(source: std::net::Ipv4Addr, id: u16) -> Vec<u8> {
        let mut dns = id.to_be_bytes().to_vec();
        dns.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10]);
        dns.extend_from_slice(b"cloudflare\x03com\x00\x00\x01\x00\x01");
        let total = 20 + 8 + dns.len();
        let mut packet = vec![0x45, 0, (total >> 8) as u8, total as u8, 0, 0, 0x40, 0, 64, 17, 0, 0];
        packet.extend_from_slice(&source.octets());
        packet.extend_from_slice(&[1, 1, 1, 1]);
        let mut sum: u32 = packet.chunks(2).map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]]))).sum();
        while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16); }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        let udp = (8 + dns.len()) as u16;
        packet.extend_from_slice(&40000u16.to_be_bytes());
        packet.extend_from_slice(&53u16.to_be_bytes());
        packet.extend_from_slice(&udp.to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        packet.extend_from_slice(&dns);
        packet
    }

    /// Whether a DNS answer comes back through the tunnel within 5 s.
    async fn answers(tunnel: &Tunnel, source: std::net::Ipv4Addr, id: u16) -> bool {
        let mut query = dns_query(source, id);
        if !matches!(tunnel.send(&mut query), Sent::Ok) { return false; }
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let Ok(packet) = tunnel.receive().await else { return false };
                if packet.len() > 30 && packet[9] == 17 && packet[12..16] == [1, 1, 1, 1] && packet[28..30] == id.to_be_bytes() {
                    return true;
                }
            }
        }).await.unwrap_or(false)
    }

    /// Against Cloudflare, without root: `cargo test -p mustela-core --lib
    /// live_warp -- --ignored --nocapture`. Enrolls a WARP device once and
    /// keeps its identity in MUSTELA_TEST_IDENTITY (default
    /// /tmp/mustela-masque-test.json).
    #[test]
    #[ignore]
    fn live_warp_over_http2_and_http3() {
        let path = std::env::var("MUSTELA_TEST_IDENTITY").unwrap_or_else(|_| "/tmp/mustela-masque-test.json".into());
        let json = std::fs::read_to_string(&path).unwrap_or_else(|_| {
            let json = crate::warp::enroll_masque().expect("WARP enrollment");
            std::fs::write(&path, &json).expect("save the test identity");
            json
        });
        let identity = Identity::parse(&json).expect("test identity");
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let started = std::time::Instant::now();
            let mut attempt = 0;
            let tunnel = loop {
                attempt += 1;
                let tcp = tokio::net::TcpStream::connect(identity.tcp_peer()).await.expect("TCP to WARP's HTTP/2 endpoint");
                match connect(&identity, tcp).await {
                    Err(error) if other_server(&error) && attempt < ATTEMPTS => eprintln!("HTTP/2 attempt {attempt}: {error}"),
                    result => break result.expect("CONNECT-IP over HTTP/2"),
                }
            };
            eprintln!("HTTP/2 tunnel to {} in {:?}", identity.tcp_peer(), started.elapsed());
            assert!(answers(&tunnel, identity.ipv4, 0x1111).await, "DNS over the HTTP/2 tunnel");
            drop(tunnel);

            let socket = || {
                let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
                socket.set_nonblocking(true).unwrap();
                socket
            };
            let started = std::time::Instant::now();
            let tunnel = crate::connect_ip::connect(&identity, socket()).await.expect("CONNECT-IP over HTTP/3");
            eprintln!("HTTP/3 tunnel to {} in {:?}", identity.peer(), started.elapsed());
            assert!(answers(&tunnel, identity.ipv4, 0x2222).await, "DNS over the HTTP/3 tunnel");
            // As on another network: a new socket, same connection.
            let started = std::time::Instant::now();
            let attempt = tunnel.migrate(|| Ok(socket())).await.expect("move the QUIC connection");
            eprintln!("HTTP/3 tunnel moved to a new socket in {:?} (attempt {attempt})", started.elapsed());
            assert!(answers(&tunnel, identity.ipv4, 0x3333).await, "DNS after moving the QUIC connection");
            eprintln!("HTTP/3 tunnel kept working after moving to a new socket");
        });
    }

    #[test]
    fn oversized_capsules_are_refused() {
        let mut buffer = BytesMut::new();
        put_varint(&mut buffer, DATAGRAM);
        put_varint(&mut buffer, 70_000);
        assert!(take_capsule(&mut buffer).is_err());
    }
}
