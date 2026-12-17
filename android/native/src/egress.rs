//! Checks where traffic leaves once a tunnel is up, as the desktop service
//! does with curl through the tunnel interface.
//!
//! The probe socket is deliberately not protected, so Android routes it
//! through the new tunnel like any app's traffic. It connects to a fixed
//! Cloudflare address, so no DNS lookup is involved.
use bytes::Bytes;
use http::{header, Request};
use http_body_util::Full;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

const HOST: &str = "www.cloudflare.com";
const ADDRESSES: [Ipv4Addr; 2] = [Ipv4Addr::new(104, 16, 123, 96), Ipv4Addr::new(104, 16, 124, 96)];

/// Cloudflare's trace page, fetched through the tunnel.
pub(crate) fn trace() -> Result<String, String> {
    crate::control_http::wait(Duration::from_secs(8), async {
        let mut last = String::from("No route through the tunnel.");
        for address in ADDRESSES {
            let stream = match tokio::time::timeout(Duration::from_secs(3),
                tokio::net::TcpStream::connect(SocketAddr::from((address, 443)))).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => { last = error.to_string(); continue; }
                Err(_) => { last = "Connection through the tunnel timed out.".into(); continue; }
            };
            let request = Request::get("/cdn-cgi/trace").header(header::HOST, HOST)
                .header(header::CONNECTION, "close").header(header::USER_AGENT, "Mustela VPN")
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

/// The exit's country code and Cloudflare data center, when the trace has them.
pub(crate) fn location(trace: &str) -> (String, String) {
    let field = |key: &str| trace.lines().find_map(|line| line.strip_prefix(key)).map(str::trim)
        .filter(|value| (2..=4).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_alphanumeric()))
        .unwrap_or("").to_owned();
    (field("loc="), field("colo="))
}

/// Retries a probe that timed out once, as the desktop does: the first
/// packets through a new tunnel can be slow on mobile networks.
pub(crate) fn trace_with_retry() -> Result<String, String> {
    trace().or_else(|error| {
        if !crate::is_timeout(&error) { return Err(error); }
        crate::log::info("The first egress check timed out; retrying.");
        trace()
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_only_plain_location_codes() {
        assert_eq!(super::location("ip=1.2.3.4\nloc=NL\ncolo=AMS\nwarp=on\n"), ("NL".into(), "AMS".into()));
        assert_eq!(super::location("loc=<script>\n"), (String::new(), String::new()));
    }
}
