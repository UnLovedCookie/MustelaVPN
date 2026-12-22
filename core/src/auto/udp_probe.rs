//! Times the UDP protocols Automatic compares, with a packet each server
//! answers without credentials, so a UDP protocol is ranked by its own round
//! trip and only counts as measured when UDP actually gets through.
//!
//! - QUIC (WARP MASQUE): a long-header packet with a reserved version, which
//!   a QUIC server answers with Version Negotiation (RFC 9000 §6). The
//!   datagram is padded to 1200 bytes, the size below which servers ignore it.
//! - OpenVPN over UDP (Riseup, VPN Gate): P_CONTROL_HARD_RESET_CLIENT_V2,
//!   which a server without tls-auth or tls-crypt answers with
//!   P_CONTROL_HARD_RESET_SERVER_V2. That opens no session: the server drops
//!   it when no TLS follows. VPN Gate's TCP servers are asked the same way.
//!
//! WireGuard answers nothing without a key the server knows, so it cannot be
//! timed this way; Automatic uses the QUIC answer from Cloudflare as the sign
//! that UDP gets through this network (see `crate::auto`).
use std::{
    io::{Read, Write},
    net::{SocketAddr, UdpSocket},
    sync::Mutex,
    time::{Duration, Instant},
};

/// How long an answer (or its absence) is reused, as for TCP timing.
const CACHE_FOR: Duration = Duration::from_secs(120);
/// QUIC servers ignore Initial-sized datagrams smaller than this.
const QUIC_DATAGRAM: usize = 1200;
/// A version that no server supports (the reserved 0x?a?a?a?a pattern), so the
/// server answers with Version Negotiation.
const RESERVED_VERSION: [u8; 4] = [0x1a, 0x2a, 0x3a, 0x4a];
/// OpenVPN opcodes in the high five bits, key id 0.
const HARD_RESET_CLIENT_V2: u8 = 7 << 3;
const HARD_RESET_SERVER_V2: u8 = 8 << 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind { Quic, OpenVpn }

/// The round trip to a QUIC server on `target`, or None when nothing answered
/// within `budget`.
pub(crate) fn quic(target: SocketAddr, budget: Duration) -> Option<Duration> {
    cached_or(Kind::Quic, target, || {
        let mut ids = [0u8; 16];
        crate::sys::random(&mut ids).ok()?;
        let (destination, source) = (ids[..8].to_vec(), ids[8..].to_vec());
        let request = quic_request(&destination, &source);
        exchange(target, &request, budget, |reply| is_version_negotiation(reply, &source))
    })
}

/// The round trip to an OpenVPN server on UDP `target`, or None when nothing
/// answered within `budget`.
pub(crate) fn openvpn(target: SocketAddr, budget: Duration) -> Option<Duration> {
    cached_or(Kind::OpenVpn, target, || openvpn_now(target, false, budget))
}

/// The round trip to an OpenVPN server on UDP or TCP `target`, asked afresh.
/// Over TCP the time leaves out connecting, so the two compare.
pub(crate) fn openvpn_now(target: SocketAddr, tcp: bool, budget: Duration) -> Option<Duration> {
    let mut session = [0u8; 8];
    crate::sys::random(&mut session).ok()?;
    let request = openvpn_request(&session);
    if !tcp { return exchange(target, &request, budget, |reply| is_server_reset(reply, &session)); }
    let started = Instant::now();
    let mut stream = super::fastest::connect(target, budget).ok()?;
    let left = budget.checked_sub(started.elapsed()).filter(|left| !left.is_zero())?;
    stream.set_read_timeout(Some(left)).ok()?;
    let sent = Instant::now();
    // Over TCP each OpenVPN packet follows its length.
    stream.write_all(&[&(request.len() as u16).to_be_bytes()[..], &request].concat()).ok()?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).ok()?;
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(length)).min(1500)];
    stream.read_exact(&mut reply).ok()?;
    is_server_reset(&reply, &session).then(|| sent.elapsed())
}

fn quic_request(destination: &[u8], source: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(QUIC_DATAGRAM);
    // Long header with the fixed bit set; the type bits do not matter to a
    // server that does not know the version.
    packet.push(0xc0);
    packet.extend_from_slice(&RESERVED_VERSION);
    packet.push(destination.len() as u8);
    packet.extend_from_slice(destination);
    packet.push(source.len() as u8);
    packet.extend_from_slice(source);
    packet.resize(QUIC_DATAGRAM, 0);
    packet
}

/// A Version Negotiation packet: long header, version 0, and our source
/// connection id echoed back as its destination.
fn is_version_negotiation(reply: &[u8], source: &[u8]) -> bool {
    reply.len() >= 6 + source.len() && reply[0] & 0x80 != 0 && reply[1..5] == [0; 4]
        && usize::from(reply[5]) == source.len() && reply[6..6 + source.len()] == *source
}

fn openvpn_request(session: &[u8; 8]) -> Vec<u8> {
    let mut packet = vec![HARD_RESET_CLIENT_V2];
    packet.extend_from_slice(session);
    // No acknowledgements, packet id 0.
    packet.push(0);
    packet.extend_from_slice(&[0; 4]);
    packet
}

/// P_CONTROL_HARD_RESET_SERVER_V2 that acknowledges our session id.
fn is_server_reset(reply: &[u8], session: &[u8; 8]) -> bool {
    if reply.len() < 10 || reply[0] & 0xf8 != HARD_RESET_SERVER_V2 { return false; }
    let acks = usize::from(reply[9]);
    // Server session (8), ack count, ack ids (4 each), then our session id.
    let remote = 10 + acks * 4;
    acks == 0 || reply.get(remote..remote + 8).is_some_and(|echo| echo == session)
}

fn exchange(target: SocketAddr, request: &[u8], budget: Duration, answers: impl Fn(&[u8]) -> bool) -> Option<Duration> {
    let local: SocketAddr = if target.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { (std::net::Ipv6Addr::UNSPECIFIED, 0).into() };
    let socket = UdpSocket::bind(local).ok()?;
    crate::sys::probe_socket(socket2::SockRef::from(&socket)).ok()?;
    socket.connect(target).ok()?;
    let started = Instant::now();
    socket.send(request).ok()?;
    let mut buffer = [0u8; 1500];
    loop {
        let left = budget.checked_sub(started.elapsed()).filter(|left| !left.is_zero())?;
        socket.set_read_timeout(Some(left)).ok()?;
        match socket.recv(&mut buffer) {
            Ok(size) if answers(&buffer[..size]) => return Some(started.elapsed()),
            Ok(_) => continue,
            // An ICMP unreachable shows as a refused receive: UDP does not
            // get through there, so no time.
            Err(_) => return None,
        }
    }
}

/// Forgets every answer: Automatic times afresh on every connect.
pub(crate) fn forget() {
    if let Ok(mut cache) = CACHE.lock() { cache.clear(); }
}

type Entry = (Kind, SocketAddr, Option<Duration>, Instant);
static CACHE: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

fn cached_or(kind: Kind, target: SocketAddr, measure: impl FnOnce() -> Option<Duration>) -> Option<Duration> {
    if let Some(known) = CACHE.lock().ok().and_then(|cache| cache.iter()
        .find(|(k, address, _, at)| *k == kind && *address == target && at.elapsed() < CACHE_FOR).map(|entry| entry.2)) {
        return known;
    }
    let time = measure();
    if let Ok(mut cache) = CACHE.lock() {
        cache.retain(|(k, address, _, at)| !(*k == kind && *address == target) && at.elapsed() < CACHE_FOR);
        cache.push((kind, target, time, Instant::now()));
    }
    time
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// A UDP server on localhost that answers each datagram with `reply`.
    fn server(reply: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static) -> SocketAddr {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            while let Ok((size, peer)) = socket.recv_from(&mut buffer) {
                if let Some(answer) = reply(&buffer[..size]) { let _ = socket.send_to(&answer, peer); }
            }
        });
        address
    }

    #[test]
    fn quic_probe_reads_version_negotiation() {
        let address = server(|request| {
            assert_eq!(request.len(), QUIC_DATAGRAM);
            assert_eq!(request[1..5], RESERVED_VERSION);
            let (dcid_len, dcid) = (usize::from(request[5]), &request[6..6 + usize::from(request[5])]);
            let scid_len = usize::from(request[6 + dcid_len]);
            let scid = &request[7 + dcid_len..7 + dcid_len + scid_len];
            // Version Negotiation swaps the connection ids and lists versions.
            let mut reply = vec![0x80 | 0x2b, 0, 0, 0, 0, scid_len as u8];
            reply.extend_from_slice(scid);
            reply.push(dcid.len() as u8);
            reply.extend_from_slice(dcid);
            reply.extend_from_slice(&[0, 0, 0, 1]);
            Some(reply)
        });
        assert!(quic(address, Duration::from_millis(500)).is_some());
        // Cached: a silent server at the same address still answers from cache.
        assert!(quic(address, Duration::from_millis(1)).is_some());
    }

    #[test]
    fn openvpn_probe_reads_server_reset() {
        let address = server(|request| {
            assert_eq!(request[0], HARD_RESET_CLIENT_V2);
            let mut reply = vec![HARD_RESET_SERVER_V2, 9, 9, 9, 9, 9, 9, 9, 9, 1, 0, 0, 0, 0];
            reply.extend_from_slice(&request[1..9]);
            reply.extend_from_slice(&[0, 0, 0, 0]);
            Some(reply)
        });
        assert!(openvpn(address, Duration::from_millis(500)).is_some());
    }

    #[test]
    fn silent_or_wrong_answers_do_not_count() {
        let silent = server(|_| None);
        let started = Instant::now();
        assert!(quic(silent, Duration::from_millis(150)).is_none());
        assert!(started.elapsed() < Duration::from_millis(400));
        let wrong = server(|_| Some(vec![0x20; 30]));
        assert!(openvpn(wrong, Duration::from_millis(150)).is_none());
        assert!(!is_version_negotiation(&[0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8], &[1, 2, 3, 4, 5, 6, 7, 8]));
        assert!(is_version_negotiation(&[0xc0, 0, 0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8], &[1, 2, 3, 4, 5, 6, 7, 8]));
    }
}
