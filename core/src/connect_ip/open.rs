//! Opening WARP's CONNECT-IP tunnel, shared by the desktop service
//! (masque.rs) and the Android app (android/native/src/masque.rs).
//!
//! HTTP/3 is tried first; HTTP/2 over TCP starts after a head start and
//! whichever connects first carries the tunnel. The caller decides how the
//! sockets reach WARP outside the tunnel through `exempt`: the desktop binds
//! them to the physical uplink, Android protects them from its VPN.
use crate::connect_ip::{self, Identity};
use std::time::Duration;

/// How long a handshake, over either protocol, may take.
pub(crate) const HANDSHAKE: Duration = Duration::from_secs(12);
/// How long HTTP/3 gets to connect before HTTP/2 starts too.
pub(crate) const TCP_HEAD_START: Duration = Duration::from_millis(1500);
const TCP_CONNECT: Duration = Duration::from_secs(6);

/// The socket `exempt` is given.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Transport { Quic, Tcp }

/// Makes a socket reach WARP directly rather than through the tunnel. Called
/// before the socket sends anything: on a reconnect the tunnel's routes
/// already exist and would otherwise carry the handshake into itself.
pub(crate) type Exempt<'a> = &'a (dyn Fn(socket2::SockRef<'_>, Transport) -> Result<(), String> + Sync);

/// Opens the tunnel over HTTP/3, or over HTTP/2 when HTTP/3 has not
/// connected within `TCP_HEAD_START`, whichever connects first. With
/// `http2` false (inside Proton Stealth, which carries only the HTTP/3
/// endpoint) HTTP/2 is not tried.
pub(crate) async fn open(identity: &Identity, http2: bool, exempt: Exempt<'_>) -> Result<connect_ip::Tunnel, String> {
    let quic = open_quic(identity, exempt);
    let tcp = async {
        if !http2 { return std::future::pending().await; }
        tokio::time::sleep(TCP_HEAD_START).await;
        open_tcp(identity, exempt).await
    };
    tokio::pin!(quic, tcp);
    let (mut quic_error, mut tcp_error) = (None::<String>, None::<String>);
    loop {
        tokio::select! {
            result = &mut quic, if quic_error.is_none() => match result {
                Ok(tunnel) => return Ok(tunnel),
                Err(error) => quic_error = Some(error),
            },
            result = &mut tcp, if tcp_error.is_none() => match result {
                Ok(tunnel) => {
                    crate::diagnostic("INFO", &format!("MASQUE: HTTP/3 had not connected ({}), using HTTP/2 over TCP.",
                        quic_error.as_deref().unwrap_or("still waiting")));
                    return Ok(tunnel);
                }
                Err(error) => tcp_error = Some(error),
            },
        }
        match (&quic_error, &tcp_error) {
            (Some(quic), Some(tcp)) => return Err(format!("{quic} (over HTTP/2: {tcp})")),
            (Some(quic), None) if !http2 => return Err(quic.clone()),
            _ => {}
        }
    }
}

/// A UDP socket for QUIC, made to reach WARP directly. Also the new socket
/// an HTTP/3 tunnel moves to when the network changes.
pub(crate) fn quic_socket(exempt: Exempt<'_>) -> Result<std::net::UdpSocket, String> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
        .map_err(|error| error.to_string())?;
    socket.bind(&std::net::SocketAddr::from(([0, 0, 0, 0], 0)).into()).map_err(|error| error.to_string())?;
    socket.set_nonblocking(true).map_err(|error| error.to_string())?;
    crate::sys::grow_udp_buffers(socket2::SockRef::from(&socket));
    exempt(socket2::SockRef::from(&socket), Transport::Quic)?;
    Ok(socket.into())
}

async fn open_quic(identity: &Identity, exempt: Exempt<'_>) -> Result<connect_ip::Tunnel, String> {
    let socket = quic_socket(exempt)?;
    tokio::time::timeout(HANDSHAKE, connect_ip::connect(identity, socket)).await
        .map_err(|_| "Timed out connecting to WARP over MASQUE".to_owned())?
}

async fn open_tcp(identity: &Identity, exempt: Exempt<'_>) -> Result<connect_ip::Tunnel, String> {
    tokio::time::timeout(HANDSHAKE, async {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match open_tcp_once(identity, exempt).await {
                Err(error) if crate::connect_ip::h2::other_server(&error) && attempt < crate::connect_ip::h2::ATTEMPTS => {
                    crate::diagnostic("INFO", &format!(
                        "MASQUE: HTTP/2 attempt {attempt} reached a server without MASQUE ({error}), trying another."));
                }
                result => return result,
            }
        }
    }).await.map_err(|_| "Timed out opening CONNECT-IP over HTTP/2".to_owned())?
}

async fn open_tcp_once(identity: &Identity, exempt: Exempt<'_>) -> Result<connect_ip::Tunnel, String> {
    let socket = tokio::net::TcpSocket::new_v4().map_err(|error| error.to_string())?;
    exempt(socket2::SockRef::from(&socket), Transport::Tcp)?;
    crate::sys::use_bbr(socket2::SockRef::from(&socket));
    let peer = identity.tcp_peer();
    let tcp = tokio::time::timeout(TCP_CONNECT, socket.connect(peer)).await
        .map_err(|_| format!("TCP connect to {peer} timed out"))?.map_err(|error| format!("TCP connect to {peer}: {error}"))?;
    crate::connect_ip::h2::connect(identity, tcp).await
}
