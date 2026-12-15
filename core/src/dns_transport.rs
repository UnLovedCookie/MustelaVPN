//! Encrypted DNS connections belong to a single tunnel session.
use bytes::{Buf, Bytes};
use futures::{stream, StreamExt};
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
/// Each protocol's time budget; one address gets just under half of it,
/// so two rounds of attempts (four addresses, two at a time) fit. Without the
/// HTTP/2 fallback the primary protocol gets both budgets, which gives a
/// slow path (a far resolver, a tunnel inside another) time to finish a
/// QUIC handshake.
const BUDGET: Duration = Duration::from_millis(2300);
fn per_address(budget: Duration) -> Duration { budget / 2 - Duration::from_millis(50) }

#[derive(Clone, Copy)]
pub(crate) enum ProtocolKind { H3, H2, Doq }

#[derive(Clone)]
enum Connection {
    H3(h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>, Arc<Endpoint>),
    H2(http2::SendRequest<Full<Bytes>>),
    Doq(quinn::Connection, Arc<Endpoint>),
}

pub(crate) struct Upstream {
    device: &'static str,
    host: &'static str,
    addresses: &'static [&'static str],
    primary: ProtocolKind,
    fallback: bool,
    preferred: Mutex<Option<(usize, Connection)>>,
    alternate: Mutex<Option<(usize, Connection)>>,
}

impl Upstream {
    pub(crate) fn new(device: &'static str, adguard: bool, ipv6: bool, primary: ProtocolKind, fallback: bool) -> Self {
        let (host, addresses): (_, &[_]) = if adguard {
            ("dns.adguard-dns.com", &["2a10:50c0::ad1:ff", "94.140.14.14", "2a10:50c0::ad2:ff", "94.140.15.15"])
        } else {
            ("dns.quad9.net", &["2620:fe::fe", "9.9.9.9", "2620:fe::9", "149.112.112.112"])
        };
        let addresses = if ipv6 { addresses } else if adguard { &["94.140.14.14", "94.140.15.15"] }
            else { &["9.9.9.9", "149.112.112.112"] };
        Self { device, host, addresses, primary, fallback, preferred: Mutex::new(None), alternate: Mutex::new(None) }
    }

    pub(crate) fn query(&self, query: &[u8]) -> Result<(Vec<u8>, i32), String> {
        let runtime = crate::control_http::runtime()?;
        runtime.block_on(async {
            let primary_budget = if self.fallback { BUDGET } else { BUDGET * 2 };
            let primary = tokio::time::timeout(primary_budget,
                self.try_protocol(self.primary, &self.preferred, query, per_address(primary_budget))).await
                .unwrap_or_else(|_| Err("Encrypted DNS query timed out.".into()));
            if primary.is_err() && self.fallback {
                tokio::time::timeout(BUDGET,
                    self.try_protocol(ProtocolKind::H2, &self.alternate, query, per_address(BUDGET))).await
                    .unwrap_or_else(|_| Err("Encrypted DNS fallback timed out.".into()))
            } else {
                primary
            }
        })
    }

    async fn try_protocol(&self, protocol: ProtocolKind, pool: &Mutex<Option<(usize, Connection)>>,
                          query: &[u8], attempt: Duration) -> Result<(Vec<u8>, i32), String> {
        let cached = pool.lock().await.clone();
        let mut last = String::from("No reachable encrypted DNS address.");
        let name = match protocol { ProtocolKind::H3 => "DoH3", ProtocolKind::H2 => "DoH", ProtocolKind::Doq => "DoQ" };
        let timed_out = |index: usize| format!("{name} to {} timed out after {} ms.",
            self.addresses[index], attempt.as_millis());
        if let Some((index, conn)) = &cached {
            match tokio::time::timeout(attempt, self.exchange(conn.clone(), query)).await {
                Ok(Ok(reply)) => return Ok(reply),
                Ok(Err(error)) => last = format!("{name} to {}: {error}", self.addresses[*index]),
                Err(_) => last = timed_out(*index),
            }
            // A different worker might already have published a new connection.
            let mut pool = pool.lock().await;
            if pool.as_ref().is_some_and(|(current, _)| current == index) { *pool = None; }
        }
        let attempts = self.addresses.iter().enumerate().map(|(index, ip)| async move {
            let result = tokio::time::timeout(attempt, async {
                // Give IPv6 a chance without making a broken IPv6 path delay IPv4.
                if self.addresses.len() == 4 && index % 2 == 1 { tokio::time::sleep(Duration::from_millis(30)).await; }
                let conn = self.connect(ip.parse().expect("fixed resolver IP"), protocol).await?;
                let reply = self.exchange(conn.clone(), query).await?;
                *pool.lock().await = Some((index, conn));
                Ok::<_, String>(reply)
            }).await;
            (index, result)
        });
        let mut attempts = Box::pin(stream::iter(attempts).buffer_unordered(2));
        while let Some((index, result)) = attempts.next().await {
            match result {
                Ok(Ok(reply)) => return Ok(reply),
                Ok(Err(error)) => last = format!("{name} to {}: {error}", self.addresses[index]),
                Err(_) => last = timed_out(index),
            }
        }
        Err(last)
    }

    async fn connect(&self, ip: IpAddr, protocol: ProtocolKind) -> Result<Connection, String> {
        let port = if matches!(protocol, ProtocolKind::Doq) { 853 } else { 443 };
        let peer = SocketAddr::new(ip, port);
        let mut tls = (*crate::control_http::tls()).clone();
        if matches!(protocol, ProtocolKind::H2) {
            let socket = if ip.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }
                .map_err(|e| e.to_string())?;
            crate::sys::bind_device(SockRef::from(&socket), self.device, ip.is_ipv6()).map_err(|e| e.to_string())?;
            let stream = socket.connect(peer).await.map_err(|e| e.to_string())?;
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let host = rustls::pki_types::ServerName::try_from(self.host).map_err(|e| e.to_string())?;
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
        let conn = endpoint.connect(peer, self.host).map_err(|e| e.to_string())?
            .await.map_err(|e| e.to_string())?;
        if port == 853 {
            return Ok(Connection::Doq(conn, Arc::new(endpoint)));
        }
        let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(conn)).await.map_err(|e| e.to_string())?;
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await; });
        Ok(Connection::H3(sender, Arc::new(endpoint)))
    }

    fn doh<T>(&self, body: T) -> Result<Request<T>, String> {
        Request::post(format!("https://{}/dns-query", self.host))
            .header(header::CONTENT_TYPE, DNS_TYPE).header(header::ACCEPT, DNS_TYPE)
            .body(body).map_err(|e| e.to_string())
    }

    async fn exchange(&self, connection: Connection, query: &[u8]) -> Result<(Vec<u8>, i32), String> {
        let (reply, version) = match connection {
            Connection::H2(mut sender) => {
                let reply = sender.send_request(self.doh(Full::new(Bytes::copy_from_slice(query)))?)
                    .await.map_err(|e| e.to_string())?;
                check_doh(reply.status(), reply.headers())?;
                let body = Limited::new(reply.into_body(), LIMIT).collect().await.map_err(|e| e.to_string())?;
                (body.to_bytes().to_vec(), 2)
            }
            Connection::H3(mut sender, _endpoint) => {
                let mut stream = sender.send_request(self.doh(())?).await.map_err(|e| e.to_string())?;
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
        if reply.len() < 12 || reply[..2] != query[..2] || reply[2] & 0x80 == 0 {
            return Err("Invalid encrypted DNS reply.".into());
        }
        let rcode = reply[3] & 15;
        if matches!(rcode, 2 | 5) { return Err(format!("Encrypted resolver returned DNS rcode {rcode}.")); }
        Ok((reply, version))
    }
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
