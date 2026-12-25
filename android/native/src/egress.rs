//! Checks where traffic leaves once a tunnel is up, as the desktop service
//! does with curl through the tunnel interface.
//!
//! The probe's sockets are bound to the tunnel's network. Android routes the app
//! into a new tunnel only a moment after it comes up, so an unbound probe left
//! over the phone's own connection, showed Cloudflare its address and hung.
//! It connects to a fixed Cloudflare address, so no DNS lookup is involved.
use bytes::Bytes;
use http::{header, Request};
use http_body_util::Full;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

const HOST: &str = "www.cloudflare.com";
const ADDRESSES: [Ipv4Addr; 2] = crate::wireguard_profile::TRACE_ADDRESSES;

/// Cloudflare's trace page, fetched through the tunnel.
pub(crate) fn trace() -> Result<String, String> { trace_within(Duration::from_secs(8)) }

/// `trace` with its own time limit, for a caller that has other servers to try.
/// Waiting for Android to route the tunnel comes before it and does not count.
pub(crate) fn trace_within(limit: Duration) -> Result<String, String> {
    let sockets = ADDRESSES.into_iter().map(|address| {
        let socket = tokio::net::TcpSocket::new_v4()?;
        crate::sys::bind_device(socket2::SockRef::from(&socket), crate::sys::TUNNEL_DEVICE, false)?;
        Ok((address, socket))
    }).collect::<std::io::Result<Vec<_>>>().map_err(|error| error.to_string())?;
    crate::control_http::wait(limit, async {
        let mut last = String::from("No route through the tunnel.");
        for (address, socket) in sockets {
            let stream = match tokio::time::timeout(Duration::from_secs(3),
                socket.connect(SocketAddr::from((address, 443)))).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => { last = error.to_string(); continue; }
                Err(_) => { last = "Connection through the tunnel timed out.".into(); continue; }
            };
            let request = Request::get("/cdn-cgi/trace").header(header::HOST, HOST)
                .header(header::CONNECTION, "close").header(header::USER_AGENT, crate::control_http::APP_AGENT)
                .body(Full::new(Bytes::new())).map_err(|error| error.to_string())?;
            match tokio::time::timeout(Duration::from_secs(4), crate::control_http::send(stream, HOST, request, crate::control_http::LIMIT)).await {
                Ok(Ok(reply)) if reply.status == 200 => return Ok(reply.body),
                Ok(Ok(reply)) => last = format!("The egress check returned HTTP {}.", reply.status),
                Ok(Err(error)) => last = error,
                Err(_) => last = "The egress check timed out.".into(),
            }
        }
        Err(last)
    })
}

/// The exit's country code and Cloudflare data center, read as the desktop
/// reads them (wireguard_profile.rs).
pub(crate) use crate::wireguard_profile::trace_location as location;

/// Retries a probe that timed out once, as the desktop does: the first
/// packets through a new tunnel can be slow on mobile networks.
pub(crate) fn trace_with_retry() -> Result<String, String> {
    let started = std::time::Instant::now();
    let trace = trace().or_else(|error| {
        if !crate::is_timeout(&error) { return Err(error); }
        crate::log::info("The first egress check timed out; retrying.");
        trace()
    })?;
    crate::timing("Egress check", started);
    Ok(trace)
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_only_plain_location_codes() {
        assert_eq!(super::location("ip=1.2.3.4\nloc=NL\ncolo=AMS\nwarp=on\n"), ("NL".into(), "AMS".into()));
        assert_eq!(super::location("loc=<script>\n"), (String::new(), String::new()));
    }
}
