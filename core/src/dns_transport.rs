//! Encrypted DNS connections belong to a single tunnel session.
use bytes::{Buf, Bytes};
use futures::{future::{self, Either}, stream, StreamExt};
use http::{header, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::{crypto::rustls::QuicClientConfig, Endpoint};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{net::{IpAddr, SocketAddr, UdpSocket}, sync::Arc, time::Duration};
use tokio::{net::TcpSocket, sync::Mutex};
use tokio_rustls::TlsConnector;

const LIMIT: usize = u16::MAX as usize;
const DNS_TYPE: &str = "application/dns-message";
const ATTEMPT: Duration = Duration::from_millis(1100);
/// How long a query waits on the pooled connection before it also tries a new
/// one. Most answers come back within 150 ms; a slower one is an uncached
/// lookup at the resolver or a connection that died silently. Racing a new
/// connection covers the second without giving up on the first, which used to
/// cost a full `ATTEMPT` (about 1.2 s in bursts of lookups).
const HEDGE: Duration = Duration::from_millis(600);
/// A new DNS-over-HTTPS (TCP) connection needs three round trips (TCP, TLS,
/// the query). Through a layered VPN (Proton Stealth, then OpenVPN over TCP)
/// one round trip can reach 300 ms, so HTTPS/2 gets most of its budget.
const ATTEMPT_H2: Duration = Duration::from_millis(2000);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProtocolKind { H3, H2, Doq }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Resolver { Quad9, AdGuard, ControlD, Cloudflare }

impl Resolver {
    pub(crate) const ALL: [Self; 4] = [Self::Quad9, Self::AdGuard, Self::ControlD, Self::Cloudflare];

    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::Quad9 => "quad9",
            Self::AdGuard => "adguard",
            Self::ControlD => "controld",
            Self::Cloudflare => "cloudflare",
        }
    }

    pub(crate) fn supports(self, protocol: ProtocolKind) -> bool {
        self != Self::Cloudflare || protocol != ProtocolKind::Doq
    }

    fn endpoint(self, protocol: ProtocolKind) -> (&'static str, &'static str, [&'static str; 4]) {
        match self {
            Self::Quad9 => ("dns.quad9.net", "/dns-query",
                ["2620:fe::fe", "9.9.9.9", "2620:fe::9", "149.112.112.112"]),
            Self::AdGuard => ("dns.adguard-dns.com", "/dns-query",
                ["2a10:50c0::ad1:ff", "94.140.14.14", "2a10:50c0::ad2:ff", "94.140.15.15"]),
            Self::ControlD => (
                if protocol == ProtocolKind::Doq { "p0.freedns.controld.com" } else { "freedns.controld.com" },
                "/p0", ["2606:1a40::11", "76.76.2.11", "2606:1a40:1::11", "76.76.10.11"]),
            Self::Cloudflare => ("cloudflare-dns.com", "/dns-query",
                ["2606:4700:4700::1111", "1.1.1.1", "2606:4700:4700::1001", "1.0.0.1"]),
        }
    }
}

#[derive(Clone)]
enum Connection {
    H3(h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>, quinn::Connection, Arc<Endpoint>),
    H2(http2::SendRequest<Full<Bytes>>),
    Doq(quinn::Connection, Arc<Endpoint>),
}

impl Connection {
    /// False once the connection is known to be closed (idle timeout, GOAWAY,
    /// reset), so a query goes straight to a new one.
    fn alive(&self) -> bool {
        match self {
            Connection::H3(_, quic, _) | Connection::Doq(quic, _) => quic.close_reason().is_none(),
            Connection::H2(sender) => !sender.is_closed(),
        }
    }
}

pub(crate) struct Upstream {
    device: &'static str,
    resolver: Resolver,
    ipv6: bool,
    primary: ProtocolKind,
    fallback: bool,
    preferred: Mutex<Option<(usize, Connection)>>,
    alternate: Mutex<Option<(usize, Connection)>>,
}

impl Upstream {
    pub(crate) fn new(device: &'static str, resolver: Resolver, ipv6: bool, primary: ProtocolKind, fallback: bool) -> Self {
        Self { device, resolver, ipv6, primary, fallback, preferred: Mutex::new(None), alternate: Mutex::new(None) }
    }

    pub(crate) fn query(&self, query: &[u8]) -> Result<(Vec<u8>, i32), String> {
        crate::control_http::runtime()?.block_on(self.query_async(query))
    }

    pub(crate) async fn query_async(&self, query: &[u8]) -> Result<(Vec<u8>, i32), String> {
        let primary_budget = if self.fallback { 2300 } else { 4600 };
        let primary = tokio::time::timeout(Duration::from_millis(primary_budget),
            self.try_protocol(self.primary, &self.preferred, query)).await
            .unwrap_or_else(|_| Err("Encrypted DNS query timed out.".into()));
        if primary.is_err() && self.fallback {
            tokio::time::timeout(Duration::from_millis(2300),
                self.try_protocol(ProtocolKind::H2, &self.alternate, query)).await
                .unwrap_or_else(|_| Err("Encrypted DNS fallback timed out.".into()))
        } else {
            primary
        }
    }

    async fn try_protocol(&self, protocol: ProtocolKind, pool: &Mutex<Option<(usize, Connection)>>,
                          query: &[u8]) -> Result<(Vec<u8>, i32), String> {
        let cached = pool.lock().await.clone().filter(|(_, connection)| connection.alive());
        let Some((index, connection)) = cached else { return self.fresh(protocol, pool, query).await };
        let reused = tokio::time::timeout(ATTEMPT, self.exchange(connection, protocol, query));
        tokio::pin!(reused);
        match tokio::time::timeout(HEDGE, &mut reused).await {
            Ok(Ok(Ok(reply))) => return Ok(reply),
            Ok(_) => {
                // A different worker might already have published a new connection.
                let mut pooled = pool.lock().await;
                if pooled.as_ref().is_some_and(|(current, _)| *current == index) { *pooled = None; }
                drop(pooled);
                return self.fresh(protocol, pool, query).await;
            }
            Err(_) => {}
        }
        let reused = async { reused.await.unwrap_or_else(|_| Err("Encrypted DNS query timed out.".into())) };
        let fresh = self.fresh(protocol, pool, query);
        future::select_ok([Either::Left(Box::pin(reused)), Either::Right(Box::pin(fresh))]).await.map(|(reply, _)| reply)
    }

    /// Opens a new connection (two addresses at a time, IPv6 first), asks it,
    /// and pools it for the next query.
    async fn fresh(&self, protocol: ProtocolKind, pool: &Mutex<Option<(usize, Connection)>>,
                   query: &[u8]) -> Result<(Vec<u8>, i32), String> {
        let mut last = String::from("No reachable encrypted DNS address.");
        let (_, _, addresses) = self.resolver.endpoint(protocol);
        let attempts = addresses.into_iter().enumerate()
            .filter(|(index, _)| self.ipv6 || index % 2 == 1)
            .map(|(index, ip)| async move {
                let limit = if matches!(protocol, ProtocolKind::H2) { ATTEMPT_H2 } else { ATTEMPT };
                tokio::time::timeout(limit, async {
                    // Give IPv6 a chance without making a broken IPv6 path delay IPv4.
                    if self.ipv6 && index % 2 == 1 { tokio::time::sleep(Duration::from_millis(30)).await; }
                    let conn = self.connect(ip.parse().expect("fixed resolver IP"), protocol).await?;
                    let reply = self.exchange(conn.clone(), protocol, query).await?;
                    *pool.lock().await = Some((index, conn));
                    Ok(reply)
                }).await
            });
        let mut attempts = Box::pin(stream::iter(attempts).buffer_unordered(2));
        while let Some(result) = attempts.next().await {
            match result {
                Ok(Ok(reply)) => return Ok(reply),
                Ok(Err(error)) => last = error,
                Err(_) => {}
            }
        }
        Err(last)
    }

    async fn connect(&self, ip: IpAddr, protocol: ProtocolKind) -> Result<Connection, String> {
        let (host, _, _) = self.resolver.endpoint(protocol);
        let port = if matches!(protocol, ProtocolKind::Doq) { 853 } else { 443 };
        let peer = SocketAddr::new(ip, port);
        let mut tls = (*crate::control_http::tls()).clone();
        if matches!(protocol, ProtocolKind::H2) {
            let socket = if ip.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }
                .map_err(|e| e.to_string())?;
            crate::sys::bind_device(SockRef::from(&socket), self.device, ip.is_ipv6()).map_err(|e| e.to_string())?;
            let stream = socket.connect(peer).await.map_err(|e| e.to_string())?;
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let host = rustls::pki_types::ServerName::try_from(host).map_err(|e| e.to_string())?;
            let stream = TlsConnector::from(Arc::new(tls)).connect(host, stream).await.map_err(|e| e.to_string())?;
            if stream.get_ref().1.alpn_protocol() != Some(&b"h2"[..]) { return Err("Resolver did not negotiate HTTP/2.".into()); }
            let (sender, driver) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await.map_err(|e| e.to_string())?;
            tokio::spawn(driver);
            return Ok(Connection::H2(sender));
        }
        let domain = if ip.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
        let address = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let udp = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
        crate::sys::bind_device(SockRef::from(&udp), self.device, ip.is_ipv6()).map_err(|e| e.to_string())?;
        udp.bind(&address.parse::<SocketAddr>().expect("fixed bind address").into()).map_err(|e| e.to_string())?;
        udp.set_nonblocking(true).map_err(|e| e.to_string())?;
        let mut endpoint = Endpoint::new(quinn::EndpointConfig::default(), None, UdpSocket::from(udp),
            Arc::new(quinn::TokioRuntime)).map_err(|e| e.to_string())?;
        tls.alpn_protocols = vec![if port == 853 { b"doq".to_vec() } else { b"h3".to_vec() }];
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(tls).map_err(|e| e.to_string())?)));
        let conn = endpoint.connect(peer, host).map_err(|e| e.to_string())?
            .await.map_err(|e| e.to_string())?;
        if port == 853 {
            return Ok(Connection::Doq(conn, Arc::new(endpoint)));
        }
        let quic = conn.clone();
        let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(conn)).await.map_err(|e| e.to_string())?;
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await; });
        Ok(Connection::H3(sender, quic, Arc::new(endpoint)))
    }

    fn doh<T>(&self, protocol: ProtocolKind, body: T) -> Result<Request<T>, String> {
        let (host, path, _) = self.resolver.endpoint(protocol);
        Request::post(format!("https://{host}{path}"))
            .header(header::CONTENT_TYPE, DNS_TYPE).header(header::ACCEPT, DNS_TYPE)
            .body(body).map_err(|e| e.to_string())
    }

    async fn exchange(&self, connection: Connection, protocol: ProtocolKind, query: &[u8]) -> Result<(Vec<u8>, i32), String> {
        let (reply, version) = match connection {
            Connection::H2(mut sender) => {
                let reply = sender.send_request(self.doh(protocol, Full::new(Bytes::copy_from_slice(query)))?)
                    .await.map_err(|e| e.to_string())?;
                check_doh(reply.status(), reply.headers())?;
                let body = Limited::new(reply.into_body(), LIMIT).collect().await.map_err(|e| e.to_string())?;
                (body.to_bytes().to_vec(), 2)
            }
            Connection::H3(mut sender, _, _endpoint) => {
                let mut stream = sender.send_request(self.doh(protocol, ())?).await.map_err(|e| e.to_string())?;
                stream.send_data(Bytes::copy_from_slice(query)).await.map_err(|e| e.to_string())?;
                stream.finish().await.map_err(|e| e.to_string())?;
                let reply = stream.recv_response().await.map_err(|e| e.to_string())?;
                check_doh(reply.status(), reply.headers())?;
                let mut body = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await.map_err(|e| e.to_string())? {
                    if chunk.remaining() > LIMIT - body.len() { return Err("Oversized HTTP/3 DNS response.".into()); }
                    let length = chunk.remaining();
                    body.extend_from_slice(&chunk.copy_to_bytes(length));
                }
                (body, 3)
            }
            Connection::Doq(connection, _endpoint) => {
                let (mut send, mut recv) = connection.open_bi().await.map_err(|e| e.to_string())?;
                send.write_all(&doq_query(query)).await.map_err(|e| e.to_string())?;
                send.finish().map_err(|e| e.to_string())?;
                let frame = recv.read_to_end(LIMIT + 2).await.map_err(|e| e.to_string())?;
                (doq_reply(frame, [query[0], query[1]])?, 4)
            }
        };
        check_reply(&reply, query)?;
        Ok((reply, version))
    }
}

/// Checks a resolver's reply to `query`. A SERVFAIL is the resolver's answer
/// for that one name (Quad9 gives it for names whose DNSSEC fails), so it goes
/// back to the client like any other answer. Treating it as a failed
/// connection dropped the shared connection and reconnected to every address
/// over both protocols for each such name, which stalled the other lookups
/// in flight. A REFUSED says the resolver will not serve this tunnel's
/// address at all, so the next address is tried, and setup fails when none
/// answers.
fn check_reply(reply: &[u8], query: &[u8]) -> Result<(), String> {
    if reply.len() < 12 || query.len() < 2 || reply[..2] != query[..2] || reply[2] & 0x80 == 0 {
        return Err("Invalid encrypted DNS reply.".into());
    }
    if reply[3] & 15 == 5 { return Err("Encrypted resolver returned DNS rcode 5.".into()); }
    Ok(())
}

fn doq_query(query: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(query.len() + 2);
    frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
    frame.extend_from_slice(query);
    frame[2..4].fill(0);
    frame
}

fn doq_reply(mut frame: Vec<u8>, id: [u8; 2]) -> Result<Vec<u8>, String> {
    if frame.len() < 14 || frame.len() > LIMIT + 2 ||
        frame[..2] != ((frame.len() - 2) as u16).to_be_bytes() || frame[2..4] != [0, 0] {
        return Err("Invalid DoQ frame.".into());
    }
    frame[2..4].copy_from_slice(&id);
    Ok(frame.split_off(2))
}

fn check_doh(status: StatusCode, headers: &http::HeaderMap) -> Result<(), String> {
    if status != StatusCode::OK { return Err(format!("DoH resolver returned HTTP {status}.")); }
    if !headers.get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.split(';').next().is_some_and(|kind| kind.trim().eq_ignore_ascii_case(DNS_TYPE))) {
        return Err("DoH resolver returned an invalid content type.".into());
    }
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passes_servfail_through_but_not_refused() {
        let query = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let reply = |rcode: u8| { let mut reply = query; reply[2] = 0x81; reply[3] = 0x80 | rcode; reply };
        assert!(check_reply(&reply(0), &query).is_ok());
        assert!(check_reply(&reply(2), &query).is_ok());
        assert!(check_reply(&reply(3), &query).is_ok());
        assert!(check_reply(&reply(5), &query).unwrap_err().contains("rcode 5"));
        assert!(check_reply(&query, &query).is_err());
        let mut other = reply(0); other[1] = 0;
        assert!(check_reply(&other, &query).is_err());
    }

    #[test]
    fn doq_enforces_wire_id_and_length() {
        let mut message = [0; 12];
        message[..2].copy_from_slice(&[0x12, 0x34]);
        let mut frame = doq_query(&message);
        assert_eq!(&frame[..4], &[0, 12, 0, 0]);
        assert_eq!(doq_reply(frame.clone(), [0x12, 0x34]).unwrap(), message);
        frame[3] = 1;
        assert!(doq_reply(frame.clone(), [0, 0]).is_err());
        frame[3] = 0;
        frame.pop();
        assert!(doq_reply(frame, [0, 0]).is_err());
    }
}
