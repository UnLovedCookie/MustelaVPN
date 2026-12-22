//! Speed-tests Riseup the one way OpenVPN allows: a real system tunnel. It
//! connects like any Riseup connect, downloads for a moment through the
//! tunnel and disconnects, so Automatic can weigh Riseup beside the tunnels
//! it runs in process (`crate::tunnel_speed`). When Riseup wins, the desktop
//! connects it again. Desktop only.
use crate::{System, Runner};
use std::time::Duration;

const BURST: Duration = Duration::from_millis(800);
/// A burst counts from this many bytes.
const MIN_BYTES: f64 = 50_000.0;

/// Mbit/s through a Riseup tunnel to `region` over `protocol`, or None when it
/// cannot connect or nothing came through. Never with a VPN up or a kill switch on.
pub(crate) fn download(region: &str, protocol: &str) -> Option<f64> {
    if crate::sys::interface_exists(crate::TUNNEL) || crate::kill_switch::armed() { return None; }
    crate::change(&System, true, "riseup", &format!("{region}/{protocol}")).ok()?;
    let mbps = burst(&System);
    if let Err(error) = crate::change(&System, false, "riseup", "") {
        crate::diagnostic("WARN", &format!("Riseup speed test could not disconnect: {error}"));
    }
    mbps
}

fn burst<R: Runner>(r: &R) -> Option<f64> {
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let max = format!("{:.1}", BURST.as_secs_f64() + 1.0);
    for server in crate::tunnel_speed::servers_by_system() {
        let url = format!("https://{}{}", server.host, server.path);
        let resolve = format!("{}:443:{}", server.host, server.ip);
        let reply = r.run("curl", &["--disable", "--noproxy", "*", "--silent", "--proto", "=https", "--connect-timeout", "3",
            "--resolve", &resolve, "--max-time", &max, "--output", null, "--write-out", "%{http_code} %{size_download} %{time_total} %{time_starttransfer}", &url], 6);
        match reply.as_ref().map(|reply| reply.out.split_once(' ')) {
            Ok(Some(("200", figures))) => if let Some(mbps) = speed(figures) { return Some(mbps); },
            Ok(Some((status, _))) => crate::diagnostic("WARN", &format!("Riseup speed test: {} answered {status}", server.host)),
            _ => crate::diagnostic("WARN", &format!("Riseup speed test: {} did not answer", server.host)),
        }
    }
    None
}

/// Mbit/s from curl's "size total start", counting from the first byte.
fn speed(out: &str) -> Option<f64> {
    let values: Vec<f64> = out.split_whitespace().map(|value| value.parse().ok()).collect::<Option<_>>()?;
    let [size, total, start] = values[..] else { return None };
    let seconds = total - start;
    (size >= MIN_BYTES && seconds > 0.05).then(|| size * 8.0 / seconds / 1_000_000.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_curl_speed_from_the_first_byte() {
        assert!((speed("10000000 1.000 0.200").unwrap() - 100.0).abs() < 0.01);
        assert!(speed("10000 1.0 0.2").is_none());
        assert!(speed("").is_none());
    }
}
