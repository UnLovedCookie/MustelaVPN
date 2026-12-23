//! Tor bridges for networks that block Tor: unlisted relays reached through
//! WebTunnel, which looks like a browser opening a WebSocket on an HTTPS site.
//! After the server's `101` reply the connection carries Tor's bytes as they are.
//!
//! Tor's bridge service hands out the bridges. Networks that block Tor block
//! its website too, so it is asked the way Tor Browser does ("meek"): over
//! HTTPS to an ordinary site on the same CDN, naming Tor's reflector only
//! inside. The service's own TLS runs within that, so the CDN cannot read or
//! change the bridges.
use super::{chrome_tls::{connect_as, AppTls, Profile}, tor::RELAY_MARK, Driver, LIMIT};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use http::{header, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::{io, net::SocketAddr, path::PathBuf, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt, DuplexStream}, net::TcpStream};

const SERVICE: &str = "bridges.torproject.org";
/// Tor Browser's reflector to the bridge service, and a site on the same CDN.
const REFLECTOR: &str = "1723079976.rsc.cdn77.org";
const FRONT: &str = "www.phpmyadmin.net";
/// How often the reflector is asked for the rest of a reply.
const POLL: Duration = Duration::from_millis(100);

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Bridge {
    /// A made-up address that only names the bridge to Arti; `host` is the real one.
    pub address: SocketAddr,
    pub fingerprint: String,
    host: String,
    path: String,
}

impl Bridge {
    /// Reads `webtunnel <address> <fingerprint> url=https://<host>/<path> ...`.
    fn parse(line: &str) -> Option<Bridge> {
        let mut words = line.split_whitespace();
        if words.next()? != "webtunnel" { return None; }
        let (address, fingerprint) = (words.next()?.parse().ok()?, words.next()?);
        let (host, path) = words.find_map(|word| word.strip_prefix("url=https://"))?.split_once('/')?;
        let valid = fingerprint.len() == 40 && fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit())
            && !host.is_empty() && host.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
            && path.bytes().all(|byte| byte.is_ascii_graphic());
        valid.then(|| Bridge { address, fingerprint: fingerprint.into(), host: host.into(), path: format!("/{path}") })
    }

    /// A connection to the bridge that carries Tor's bytes.
    pub(super) async fn connect(&self) -> io::Result<AppTls<TcpStream>> {
        let mut stream = browse(&self.host).await?;
        let key = STANDARD.encode(random()?);
        stream.write_all(format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
            Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n", self.path, self.host).as_bytes()).await?;
        stream.flush().await?;
        // Byte by byte, as Tor's own bytes may follow the reply's head at once.
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() > 8192 { return Err(io::Error::other("the bridge's reply is too long")); }
            head.push(stream.read_u8().await?);
        }
        if !head.starts_with(b"HTTP/1.1 101 ") { return Err(io::Error::other("the bridge refused the connection")); }
        Ok(stream)
    }
}

fn random() -> io::Result<[u8; 16]> {
    let mut bytes = [0; 16];
    crate::sys::random(&mut bytes)?;
    Ok(bytes)
}

/// HTTPS to `host` as Chrome opens it for a WebSocket.
async fn browse(host: &str) -> io::Result<AppTls<TcpStream>> {
    let mark = if cfg!(test) { None } else { Some(RELAY_MARK) };
    let stream = super::direct_connect(host, mark).await.map_err(io::Error::other)?;
    connect_as(Profile::WebSocket, stream, host).await
}

/// A byte stream to the bridge service through the CDN. Each POST carries what
/// was written since the last one, and its reply what the service sent.
async fn reflected() -> Result<DuplexStream, String> {
    let stream = browse(FRONT).await.map_err(|error| error.to_string())?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await.map_err(|error| error.to_string())?;
    let driver = Driver(tokio::spawn(connection).abort_handle());
    let session = STANDARD.encode(random().map_err(|error| error.to_string())?);
    let (near, mut far) = tokio::io::duplex(LIMIT);
    tokio::spawn(async move {
        let _driver = driver;
        let mut buffer = vec![0; 16 * 1024];
        loop {
            let length = match tokio::time::timeout(POLL, far.read(&mut buffer)).await {
                Ok(Ok(0) | Err(_)) => break,
                Ok(Ok(length)) => length,
                Err(_) => 0,
            };
            let Ok(request) = Request::post("/").header(header::HOST, REFLECTOR).header("X-Session-Id", &session)
                .body(Full::new(Bytes::copy_from_slice(&buffer[..length]))) else { break };
            if sender.ready().await.is_err() { break; }
            let Ok(reply) = sender.send_request(request).await else { break };
            if reply.status() != StatusCode::OK { break; }
            let Ok(body) = Limited::new(reply.into_body(), 4 * LIMIT).collect().await else { break };
            if far.write_all(&body.to_bytes()).await.is_err() { break; }
        }
    });
    Ok(near)
}

/// Asks Tor's bridge service for WebTunnel bridges.
async fn fetch() -> Result<String, String> {
    let request = Request::post("/moat/circumvention/defaults").header(header::HOST, SERVICE)
        .header(header::CONNECTION, "close").header(header::CONTENT_TYPE, "application/vnd.api+json")
        .body(Full::new(Bytes::from_static(br#"{"transports":["webtunnel"]}"#))).map_err(|error| error.to_string())?;
    let reply = super::send(reflected().await?, SERVICE, request, LIMIT).await?;
    if reply.status != 200 { return Err(format!("HTTP {}", reply.status)); }
    lines(&reply.body)
}

/// The bridge lines in the service's reply, one per line.
fn lines(body: &str) -> Result<String, String> {
    use crate::json::Json;
    let data = crate::json::parse(body)?;
    Ok(data.get("settings").and_then(Json::array).unwrap_or_default().iter()
        .filter_map(|setting| setting.get("bridges")?.get("bridge_strings")?.array()).flatten()
        .filter_map(Json::text).collect::<Vec<_>>().join("\n"))
}

fn parse(lines: &str) -> Vec<Bridge> { lines.lines().filter_map(Bridge::parse).collect() }

fn saved() -> PathBuf { super::tor::state("tor-bridges") }

/// The bridges that worked last time, or else new ones. The saved ones are
/// taken: `keep` puts them back once they work again, so dead ones are not
/// tried twice.
pub(super) async fn take() -> Result<Vec<Bridge>, String> {
    let known = std::fs::read_to_string(saved()).map(|lines| parse(&lines)).unwrap_or_default();
    let _ = std::fs::remove_file(saved());
    if !known.is_empty() { return Ok(known); }
    let bridges = parse(&fetch().await.map_err(|error| format!("Tor's bridge service: {error}"))?);
    if bridges.is_empty() { return Err("Tor's bridge service offered no bridge.".into()); }
    Ok(bridges)
}

pub(super) fn keep(bridges: &[Bridge]) {
    let lines: Vec<String> = bridges.iter().map(|bridge|
        format!("webtunnel {} {} url=https://{}{}", bridge.address, bridge.fingerprint, bridge.host, bridge.path)).collect();
    let _ = crate::user::write_private_file(&saved(), lines.join("\n").as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "webtunnel [2001:db8::1]:443 AB3D0B5C32CB3B33AC16DCFD8C7A77A4E8B9B326 url=https://example.com/secret ver=0.0.7";

    #[test]
    fn reads_the_services_reply() {
        let body = format!(r#"{{"settings":[{{"bridges":{{"type":"webtunnel","source":"bridgedb","bridge_strings":["{LINE}"]}}}}]}}"#);
        let bridges = parse(&lines(&body).unwrap());
        assert_eq!(bridges.len(), 1);
        assert_eq!((bridges[0].host.as_str(), bridges[0].path.as_str()), ("example.com", "/secret"));
        assert_eq!(bridges[0].address, "[2001:db8::1]:443".parse().unwrap());
        assert_eq!(lines(r#"{"settings":[]}"#).unwrap(), "");
    }

    #[test]
    fn refuses_other_or_unsafe_bridge_lines() {
        for line in ["", "webtunnel", &LINE.replace("webtunnel", "obfs4"), &LINE.replace("https", "http"),
            &LINE.replace("AB3D", "XY"), &LINE.replace("example.com", "exa\u{7f}mple"), &LINE.replace("example.com", "")] {
            assert_eq!(Bridge::parse(line), None, "{line}");
        }
    }

    #[test]
    fn saved_bridges_are_taken_once() {
        let bridges = parse(LINE);
        keep(&bridges);
        assert_eq!(crate::control_http::runtime().unwrap().block_on(take()).unwrap(), bridges);
        assert!(!saved().exists());
    }

    /// `cargo test -p mustela-core --lib live_bridge_service -- --ignored`
    #[test]
    #[ignore = "needs the Internet"]
    fn live_bridge_service_offers_webtunnel() {
        let bridges = parse(&crate::control_http::wait(Duration::from_secs(20), fetch()).unwrap());
        assert!(!bridges.is_empty());
    }
}
