//! The desktop's speed measurements, filed in `crate::protocol_history`:
//! `protocol_speed` (one short download through Automatic's tunnel) and
//! `protocol_benchmark` ("Benchmark now": download, upload and round trip).
//! They run curl through the tunnel, so the Android app has no use for them.
use crate::protocol_history::{SPEED_FOR, compared_network, current_network, load, now, record_failure, update};
use std::{fs, time::{Duration, Instant}};

/// After this long a measured speed is measured again on the next connect.
const REMEASURE_AFTER: u64 = 7 * 24 * 3600;
/// The download used to measure a tunnel's speed. Cloudflare serves it from
/// the data center nearest the tunnel's exit, without logging in.
const SPEED_URL: &str = "https://speed.cloudflare.com/__down?bytes=10000000";
/// Downloads smaller than this did not run long enough to show the speed.
const SPEED_MIN_BYTES: f64 = 1_000_000.0;
/// The benchmark's download: large enough to fill a fast tunnel for its time limit.
const BENCH_DOWN_URL: &str = "https://speed.cloudflare.com/__down?bytes=50000000";
/// The benchmark's upload goes to Cloudflare's speed test too, which discards it.
const BENCH_UP_URL: &str = "https://speed.cloudflare.com/__up";
const BENCH_UP_BYTES: usize = 25_000_000;
/// Windscribe's free account has a 2 GB data cap, so its benchmark moves a
/// small sample (about 7 MB in all) and not up to 75 MB like the others.
const BENCH_SMALL_DOWN_URL: &str = "https://speed.cloudflare.com/__down?bytes=5000000";
const BENCH_SMALL_UP_BYTES: usize = 2_000_000;
/// The benchmark's time limit for each transfer. Over a slow moment the
/// first byte can take 2-3 s, so this leaves a few seconds of transfer.
const BENCH_TIME: u64 = 8;
/// A benchmark transfer counts from this much: a slow tunnel is a result to
/// rank, not a missing one (WARP MASQUE once moved 0.9 MB in 5 s on a busy
/// Wi-Fi and was left unmeasured).
const BENCH_MIN_BYTES: f64 = 200_000.0;
/// One extra TCP handshake to complement those measured by the transfers.
const PING_URL: &str = "https://speed.cloudflare.com/__down?bytes=0";
const BENCH_PING_TIME: u64 = 2;
const BENCH_TIMINGS: &str = "%{time_namelookup} %{time_connect}";
/// The host every benchmark request goes to, and how long to wait for the
/// tunnel's DNS to answer for it before measuring anyway.
const BENCH_HOST: &str = "speed.cloudflare.com";
const DNS_WAIT: Duration = Duration::from_secs(2);
fn record_speed(network: &str, provider: &str, protocol: &str, mbps: f64) {
    let at = now();
    update(|entry| {
        // Smooth over a busy moment, but follow a lasting change.
        entry.mbps = Some(entry.mbps.filter(|_| at.saturating_sub(entry.speed_at) < SPEED_FOR).map_or(mbps, |old| old * 0.3 + mbps * 0.7));
        entry.speed_at = at;
        entry.failed_at = 0;
    }, network, provider, protocol);
}

/// A benchmark replaces what was known: it ran on purpose, on an idle tunnel.
fn record_benchmark(network: &str, provider: &str, protocol: &str, result: &Benchmark) {
    let at = now();
    update(|entry| {
        entry.mbps = result.down;
        entry.up_mbps = result.up;
        entry.ping_ms = result.ping;
        entry.speed_at = at;
        entry.failed_at = 0;
    }, network, provider, protocol);
}

#[derive(Debug, Default, PartialEq)]
struct Benchmark { down: Option<f64>, up: Option<f64>, ping: Option<f64> }

fn json_number(value: Option<f64>) -> String { value.map_or_else(|| "null".to_owned(), |value| format!("{value:.1}")) }

/// `protocol_benchmark start`: notes the network before the first tunnel
/// is up, so every result is filed under it.
/// `protocol_benchmark <provider> <protocol>`: with that connection up,
/// times download and upload (up to 8 s each) and takes the median TCP
/// handshake from both transfers and one empty request.
pub(crate) fn benchmark<R: crate::Runner>(r: &R, provider: &str, protocol: &str) -> Result<String, String> {
    if provider == "start" {
        current_network();
        return Ok(crate::object(&[("ok", "true".into())]));
    }
    if !valid(provider, protocol) { return Err("Unknown provider or protocol to benchmark.".into()); }
    let network = compared_network();
    let up = || crate::sys::interface_exists(crate::TUNNEL) && !crate::layer::layered();
    if !up() { return Err("The VPN is not connected.".into()); }
    wait_for_dns(BENCH_HOST, DNS_WAIT);
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let curl = |extra: &[&str], write_out: &str, url: &str, limit: u64| {
        let mut args = vec!["--disable", "--noproxy", "*", "--silent", "--proto", "=https", "--connect-timeout", "4", "--output", null];
        args.extend_from_slice(extra);
        let limit_text = limit.to_string();
        args.extend_from_slice(&["--max-time", &limit_text, "--write-out", write_out, url]);
        r.run("curl", &args, limit + 4).map(|reply| reply.out)
    };
    let ping = curl(&[], BENCH_TIMINGS, PING_URL, BENCH_PING_TIME).ok().and_then(|out| handshake_ms(&out));
    let down_format = format!("%{{size_download}} %{{time_total}} %{{time_starttransfer}}\n{BENCH_TIMINGS}");
    let metered = provider == "windscribe";
    let down_url = if metered { BENCH_SMALL_DOWN_URL } else { BENCH_DOWN_URL };
    let up_bytes = if metered { BENCH_SMALL_UP_BYTES } else { BENCH_UP_BYTES };
    let (down, down_ping) = curl(&[], &down_format, down_url, BENCH_TIME).ok()
        .map_or((None, None), |out| benchmark_transfer(&out));
    let (upload, up_ping) = (|| {
        let dir = crate::user::data_dir().ok()?;
        crate::user::private_dir(&dir).ok()?;
        let path = dir.join("benchmark-upload");
        fs::write(&path, vec![0u8; up_bytes]).ok()?;
        let body = format!("@{}", path.display());
        let up_format = format!("%{{size_upload}} %{{time_total}} %{{time_pretransfer}}\n{BENCH_TIMINGS}");
        let out = curl(&["--request", "POST", "--header", "Content-Type: application/octet-stream", "--data-binary", &body],
            &up_format, BENCH_UP_URL, BENCH_TIME);
        let _ = fs::remove_file(&path);
        Some(benchmark_transfer(&out.ok()?))
    })().unwrap_or((None, None));
    if !up() { return Err("The VPN disconnected during the benchmark.".into()); }
    let mut pings: Vec<_> = [ping, down_ping, up_ping].into_iter().flatten().collect();
    pings.sort_by(f64::total_cmp);
    let ping = pings.get(pings.len() / 2).copied();
    let result = Benchmark { down, up: upload, ping };
    if result == Benchmark::default() { return Err("Nothing answered through the tunnel.".into()); }
    record_benchmark(&network, provider, protocol, &result);
    let shown = |value: Option<f64>, unit: &str| value.map_or_else(|| "–".to_owned(), |value| format!("{value:.1} {unit}"));
    crate::diagnostic("INFO", &format!("Benchmark {provider} {protocol}: {} down, {} up, {}",
        shown(result.down, "Mbit/s"), shown(result.up, "Mbit/s"), shown(result.ping, "ms")));
    Ok(crate::object(&[("ok", "true".into()), ("down", json_number(result.down)), ("up", json_number(result.up)), ("ping", json_number(result.ping))]))
}

/// `protocol_failed <provider> <protocol>`: the benchmark could not connect
/// with this pair, so Automatic counts it as failed on the benchmark's network.
pub(crate) fn benchmark_failed(provider: &str, protocol: &str) -> Result<String, String> {
    if !valid(provider, protocol) { return Err("Unknown provider or protocol.".into()); }
    record_failure(provider, protocol);
    Ok(crate::object(&[("ok", "true".into())]))
}

/// The TCP handshake in milliseconds from curl's "namelookup connect" write-out.
fn handshake_ms(out: &str) -> Option<f64> {
    let values: Vec<f64> = out.split_whitespace().map(|value| value.parse().ok()).collect::<Option<_>>()?;
    let [lookup, connect] = values[..] else { return None };
    (connect > lookup).then(|| (connect - lookup) * 1000.0)
}

/// Returns as soon as `host` resolves, or after `limit`. A tunnel that just
/// came up may not answer DNS yet, and a failed lookup would cost a whole
/// transfer; this replaces a fixed pause, so a ready tunnel waits ~0 ms.
fn wait_for_dns(host: &str, limit: Duration) {
    use std::net::ToSocketAddrs;
    let start = Instant::now();
    while (host, 443).to_socket_addrs().map_or(true, |mut found| found.next().is_none()) && start.elapsed() < limit {
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Reads the throughput and handshake independently from the same transfer.
fn benchmark_transfer(out: &str) -> (Option<f64>, Option<f64>) {
    let Some((transfer, timing)) = out.split_once('\n') else { return (None, None) };
    (speed_from(transfer, BENCH_MIN_BYTES), handshake_ms(timing))
}

fn valid(provider: &str, protocol: &str) -> bool {
    matches!((provider, protocol), ("proton", "wireguard" | "stealth") | ("warp", "wireguard" | "masque") | ("windscribe", "wireguard")
        | ("riseup" | "vpngate", "udp" | "tcp"))
}

/// `protocol_speed <provider> <protocol>`: once Automatic's connection is up,
/// measures its download speed when this network has no recent one for it.
/// Runs in the background; the reply only says what happened.
pub(crate) fn measure_speed<R: crate::Runner>(r: &R, provider: &str, protocol: &str) -> Result<String, String> {
    if !valid(provider, protocol) { return Err("Unknown provider or protocol to measure.".into()); }
    let network = compared_network();
    let measured = load().into_iter().find(|e| e.network == network && e.provider == provider && e.protocol == protocol)
        .is_some_and(|e| e.mbps.is_some() && now().saturating_sub(e.speed_at) < REMEASURE_AFTER);
    if measured { return Ok(crate::object(&[("ok", "true".into()), ("measured", "false".into())])); }
    // Only through the tunnel: a download after a disconnect would time this
    // network without the VPN.
    let up = || crate::sys::interface_exists(crate::TUNNEL) && !crate::layer::layered();
    if !up() { return Err("The VPN is not connected.".into()); }
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    // Straight through the tunnel: no proxy, and nothing that Tor would carry.
    let reply = r.run("curl", &["--disable", "--noproxy", "*", "--silent", "--proto", "=https", "--connect-timeout", "4",
        "--max-time", "8", "--output", null, "--write-out", "%{size_download} %{time_total} %{time_starttransfer}", SPEED_URL], 12)?;
    if !up() { return Err("The VPN disconnected while its speed was measured.".into()); }
    let mbps = speed(&reply.out).ok_or("The tunnel's speed could not be measured.")?;
    record_speed(&network, provider, protocol, mbps);
    crate::diagnostic("INFO", &format!("Automatic measured {provider} {protocol} at {mbps:.0} Mbit/s."));
    Ok(crate::object(&[("ok", "true".into()), ("measured", "true".into()), ("mbps", format!("{mbps:.1}"))]))
}

/// Mbit/s from curl's "size total start" write-out, counting from the first
/// byte so connection setup does not count against the tunnel. A download cut
/// off by the time limit still shows its speed.
fn speed(out: &str) -> Option<f64> { speed_from(out, SPEED_MIN_BYTES) }

/// As `speed`, counting a transfer of at least `minimum` bytes.
fn speed_from(out: &str, minimum: f64) -> Option<f64> {
    let values: Vec<f64> = out.split_whitespace().map(|value| value.parse().ok()).collect::<Option<_>>()?;
    let [size, total, start] = values[..] else { return None };
    let seconds = total - start;
    (size >= minimum && seconds > 0.05).then(|| size * 8.0 / seconds / 1_000_000.0)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_handshakes() {
        assert_eq!(handshake_ms("0.010 0.040").map(|ms| ms.round()), Some(30.0));
        assert!(handshake_ms("0.010").is_none());
    }

    #[test]
    fn benchmark_transfer_keeps_handshakes_from_partial_transfers() {
        let (speed, ping) = benchmark_transfer("900000 8.000 2.000\n0.010 0.510");
        assert_eq!(speed, Some(1.2));
        assert_eq!(ping, Some(500.0));
        let (speed, ping) = benchmark_transfer("10000 8.000 2.000\n0.010 0.510");
        assert_eq!(speed, None);
        assert_eq!(ping, Some(500.0));
        assert_eq!(benchmark_transfer("0 4.000 0.000\n0.010 0.000"), (None, None));
    }

    #[test]
    fn reads_curl_speed() {
        // 10 MB in 0.8 s after the first byte: 100 Mbit/s.
        assert!((speed("10000000 1.000 0.200").unwrap() - 100.0).abs() < 0.01);
        assert!(speed("200000 0.3 0.2").is_none());
        // The benchmark keeps a slow tunnel's speed: 0.9 MB in the 3.3 s after a late first byte.
        assert!((speed_from("900000 5.0 1.7", BENCH_MIN_BYTES).unwrap() - 900000.0 * 8.0 / 3.3 / 1e6).abs() < 0.01);
        assert!(speed("").is_none());
        assert!(valid("warp", "masque") && !valid("warp", "stealth"));
        assert!(valid("windscribe", "wireguard") && !valid("windscribe", "stealth"));
    }
}
