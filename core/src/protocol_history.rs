//! What Automatic has learned about each provider's protocols on each network:
//! the download speed a connection reached, and whether it recently failed.
//!
//! Round trips (see `crate::fastest` and `crate::udp_probe`) show which
//! server is closest and whether a protocol's packets get through, but not
//! how fast the tunnel then runs: a network can throttle UDP, and a TCP-based
//! protocol slows down under loss. So after Automatic connects with a protocol
//! that has no recent speed on this network, the desktop asks for one short
//! download through the tunnel (`measure_speed`), and Automatic's comparison
//! then weighs every protocol by how far its speed falls short of the fastest
//! one measured here (`factor`). A protocol never measured here counts as fast
//! as the best, so it gets its turn when its round trip wins.
//!
//! The desktop's "Benchmark now" connects with each of Automatic's protocols in
//! turn and asks for `benchmark` on each: the tunnel's round trip, download and
//! upload, which then all count in `factor`.
use std::{
    fs,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const FILE: &str = "protocol-history";
/// Speeds older than this no longer count.
const SPEED_FOR: u64 = 14 * 24 * 3600;
/// After this long a measured speed is measured again on the next connect.
const REMEASURE_AFTER: u64 = 7 * 24 * 3600;
/// A protocol that failed to connect here counts as slower for this long.
const FAILED_FOR: u64 = 24 * 3600;
const FAILED_FACTOR: f64 = 3.0;
/// The most a slow measured speed multiplies a protocol's cost.
const MAX_SPEED_FACTOR: f64 = 3.0;
/// Lines kept in the file.
const KEEP: usize = 200;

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
/// How much each measurement counts in `factor` when it is known.
const DOWN_WEIGHT: f64 = 0.6;
const UP_WEIGHT: f64 = 0.2;
const PING_WEIGHT: f64 = 0.2;

#[derive(Clone, Debug, PartialEq)]
struct Entry {
    network: String,
    provider: String,
    protocol: String,
    /// Download speed in Mbit/s and when it was measured (Unix seconds).
    mbps: Option<f64>,
    speed_at: u64,
    failed_at: u64,
    /// From the last benchmark (same time as `speed_at`): upload speed in
    /// Mbit/s and the tunnel's round trip in milliseconds.
    up_mbps: Option<f64>,
    ping_ms: Option<f64>,
}

/// The network Automatic last compared on. A speed is measured while the
/// tunnel is up, when the default route may point into it, so it is filed
/// under the network the comparison saw.
static NETWORK: Mutex<Option<String>> = Mutex::new(None);

fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()) }

/// This network, as a short hash of its gateway (see `crate::sys::network_id`),
/// so the file does not list the networks this computer has joined.
pub(crate) fn current_network() -> String {
    let network = crate::sys::network_id().map_or_else(|| "any".to_owned(), |id| {
        // FNV-1a: stable across builds, unlike the standard hasher.
        let hash = id.bytes().fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3));
        format!("{hash:016x}")
    });
    if let Ok(mut known) = NETWORK.lock() { *known = Some(network.clone()); }
    network
}

fn compared_network() -> String {
    NETWORK.lock().ok().and_then(|known| known.clone()).unwrap_or_else(current_network)
}

fn parse(text: &str) -> Vec<Entry> {
    text.lines().filter_map(|line| {
        let fields: Vec<&str> = line.split('\t').collect();
        // Builds before the benchmark wrote six fields.
        let (network, provider, protocol, mbps, speed_at, failed_at, up, ping) = match fields[..] {
            [network, provider, protocol, mbps, speed_at, failed_at] => (network, provider, protocol, mbps, speed_at, failed_at, "-", "-"),
            [network, provider, protocol, mbps, speed_at, failed_at, up, ping] => (network, provider, protocol, mbps, speed_at, failed_at, up, ping),
            _ => return None,
        };
        let positive = |text: &str| text.parse().ok().filter(|value: &f64| value.is_finite() && *value > 0.0);
        Some(Entry {
            network: network.into(), provider: provider.into(), protocol: protocol.into(),
            mbps: positive(mbps), speed_at: speed_at.parse().ok()?, failed_at: failed_at.parse().ok()?,
            up_mbps: positive(up), ping_ms: positive(ping),
        })
    }).collect()
}

fn format(entries: &[Entry]) -> String {
    let value = |value: Option<f64>| value.map_or_else(|| "-".to_owned(), |value| format!("{value:.1}"));
    entries.iter().map(|e| format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n", e.network, e.provider, e.protocol,
        value(e.mbps), e.speed_at, e.failed_at, value(e.up_mbps), value(e.ping_ms))).collect()
}

fn load() -> Vec<Entry> {
    crate::user::data_dir().ok().and_then(|dir| fs::read_to_string(dir.join(FILE)).ok()).map(|text| parse(&text)).unwrap_or_default()
}

fn update(change: impl FnOnce(&mut Entry), network: &str, provider: &str, protocol: &str) {
    static WRITE: Mutex<()> = Mutex::new(());
    let _guard = WRITE.lock();
    let Ok(dir) = crate::user::data_dir() else { return };
    if crate::user::private_dir(&dir).is_err() { return; }
    let mut entries = load();
    let index = entries.iter().position(|e| e.network == network && e.provider == provider && e.protocol == protocol)
        .unwrap_or_else(|| {
            entries.push(Entry { network: network.into(), provider: provider.into(), protocol: protocol.into(),
                mbps: None, speed_at: 0, failed_at: 0, up_mbps: None, ping_ms: None });
            entries.len() - 1
        });
    change(&mut entries[index]);
    // The entry just changed goes last; the oldest fall off the front.
    let changed = entries.remove(index);
    entries.push(changed);
    let skip = entries.len().saturating_sub(KEEP);
    let path = dir.join(FILE);
    let temporary = dir.join(format!("{FILE}.tmp"));
    if fs::write(&temporary, format(&entries[skip..])).is_ok() { let _ = fs::rename(&temporary, &path); }
}

/// How much slower than the best measured protocol on `network` this one is
/// expected to run: 1.0 for the fastest or one never measured, more for a
/// slower one, and more again after a recent failure here. Download, upload
/// and the tunnel's round trip each count by their weight, among those known
/// for this protocol.
fn factor_in(entries: &[Entry], network: &str, provider: &str, protocol: &str, now: u64) -> f64 {
    let here = entries.iter().filter(|e| e.network == network);
    let fresh = |e: &&Entry| now.saturating_sub(e.speed_at) < SPEED_FOR;
    let best_down = here.clone().filter(fresh).filter_map(|e| e.mbps).fold(0.0, f64::max);
    let best_up = here.clone().filter(fresh).filter_map(|e| e.up_mbps).fold(0.0, f64::max);
    let best_ping = here.clone().filter(fresh).filter_map(|e| e.ping_ms).fold(f64::INFINITY, f64::min);
    let Some(entry) = here.clone().find(|e| e.provider == provider && e.protocol == protocol) else { return 1.0 };
    let speed = if fresh(&entry) {
        let shortfalls = [
            (entry.mbps.filter(|_| best_down > 0.0).map(|mbps| best_down / mbps), DOWN_WEIGHT),
            (entry.up_mbps.filter(|_| best_up > 0.0).map(|mbps| best_up / mbps), UP_WEIGHT),
            (entry.ping_ms.filter(|_| best_ping.is_finite()).map(|ping| ping / best_ping), PING_WEIGHT),
        ];
        let known: f64 = shortfalls.iter().filter(|(ratio, _)| ratio.is_some()).map(|(_, weight)| weight).sum();
        let combined = shortfalls.iter().filter_map(|(ratio, weight)| ratio.map(|ratio| ratio.powf(weight / known))).product::<f64>();
        if known > 0.0 { combined.clamp(1.0, MAX_SPEED_FACTOR) } else { 1.0 }
    } else { 1.0 };
    let failed = if entry.failed_at > 0 && now.saturating_sub(entry.failed_at) < FAILED_FOR { FAILED_FACTOR } else { 1.0 };
    speed * failed
}

/// Factors for every (provider, protocol) on `network`, read once.
pub(crate) struct Learned { entries: Vec<Entry>, network: String, now: u64 }

impl Learned {
    pub(crate) fn load(network: String) -> Self { Self { entries: load(), network, now: now() } }
    pub(crate) fn factor(&self, provider: &str, protocol: &str) -> f64 {
        factor_in(&self.entries, &self.network, provider, protocol, self.now)
    }
    /// The measured speed, for the comparison's log line.
    pub(crate) fn mbps(&self, provider: &str, protocol: &str) -> Option<f64> {
        self.entries.iter().find(|e| e.network == self.network && e.provider == provider && e.protocol == protocol)
            .filter(|e| self.now.saturating_sub(e.speed_at) < SPEED_FOR).and_then(|e| e.mbps)
    }
}

/// Notes that `protocol` failed to connect to `provider` on this network.
pub(crate) fn record_failure(provider: &str, protocol: &str) {
    let at = now();
    update(|entry| entry.failed_at = at, &compared_network(), provider, protocol);
}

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

    fn entry(provider: &str, protocol: &str, mbps: Option<f64>, failed_at: u64) -> Entry {
        Entry { network: "n".into(), provider: provider.into(), protocol: protocol.into(), mbps, speed_at: 1000, failed_at, up_mbps: None, ping_ms: None }
    }

    #[test]
    fn benchmarks_weigh_download_upload_and_ping() {
        let bench = |provider: &str, down, up, ping| Entry { up_mbps: Some(up), ping_ms: Some(ping), ..entry(provider, "wireguard", Some(down), 0) };
        let entries = vec![bench("warp", 100.0, 40.0, 20.0), bench("proton", 50.0, 40.0, 20.0), bench("riseup", 100.0, 10.0, 80.0)];
        assert_eq!(factor_in(&entries, "n", "warp", "wireguard", 2000), 1.0);
        // Half the download: 2^0.6.
        assert!((factor_in(&entries, "n", "proton", "wireguard", 2000) - 2f64.powf(0.6)).abs() < 1e-9);
        // A quarter of the upload and four times the round trip: 4^0.2 * 4^0.2.
        assert!((factor_in(&entries, "n", "riseup", "wireguard", 2000) - 4f64.powf(0.4)).abs() < 1e-9);
    }

    #[test]
    fn reads_old_and_new_lines() {
        let old = parse("n\twarp\tmasque\t50.0\t1000\t0\n");
        assert_eq!(old[0].mbps, Some(50.0));
        assert_eq!((old[0].up_mbps, old[0].ping_ms), (None, None));
        let new = Entry { up_mbps: Some(12.5), ping_ms: Some(31.0), ..entry("warp", "masque", Some(50.0), 0) };
        assert_eq!(parse(&format(&[new.clone()])), vec![new]);
        assert_eq!(handshake_ms("0.010 0.040").map(|ms| ms.round()), Some(30.0));
        assert!(handshake_ms("0.010").is_none());
    }

    #[test]
    fn slower_protocols_cost_more_and_unknown_ones_get_a_turn() {
        let entries = vec![entry("warp", "masque", Some(110.0), 0), entry("warp", "wireguard", Some(55.0), 0),
            entry("proton", "stealth", Some(10.0), 0), entry("riseup", "udp", None, 1000)];
        let now = 2000;
        assert_eq!(factor_in(&entries, "n", "warp", "masque", now), 1.0);
        assert!((factor_in(&entries, "n", "warp", "wireguard", now) - 2.0).abs() < 1e-9);
        // Capped, so a slow measurement cannot rule a protocol out for good.
        assert_eq!(factor_in(&entries, "n", "proton", "stealth", now), MAX_SPEED_FACTOR);
        assert_eq!(factor_in(&entries, "n", "proton", "wireguard", now), 1.0);
        // Failed an hour ago here.
        assert_eq!(factor_in(&entries, "n", "riseup", "udp", now), FAILED_FACTOR);
        assert_eq!(factor_in(&entries, "n", "riseup", "udp", 1000 + FAILED_FOR + 1), 1.0);
        // Another network learned nothing.
        assert_eq!(factor_in(&entries, "other", "warp", "wireguard", now), 1.0);
        // Old speeds stop counting.
        assert_eq!(factor_in(&entries, "n", "warp", "wireguard", 1000 + SPEED_FOR + 1), 1.0);
    }

    #[test]
    fn file_round_trips() {
        let entries = vec![entry("warp", "masque", Some(110.0), 0), entry("riseup", "udp", None, 1000)];
        assert_eq!(parse(&format(&entries)), entries);
        assert!(parse("junk\nn\twarp\tmasque\t-\tx\t0\n").is_empty());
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
