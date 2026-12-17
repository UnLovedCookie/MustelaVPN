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
use std::{
    fs,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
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

#[derive(Clone, Debug, PartialEq)]
struct Entry {
    network: String,
    provider: String,
    protocol: String,
    /// Download speed in Mbit/s and when it was measured (Unix seconds).
    mbps: Option<f64>,
    speed_at: u64,
    failed_at: u64,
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
        let [network, provider, protocol, mbps, speed_at, failed_at] = fields[..] else { return None };
        Some(Entry {
            network: network.into(), provider: provider.into(), protocol: protocol.into(),
            mbps: mbps.parse().ok().filter(|mbps: &f64| mbps.is_finite() && *mbps > 0.0),
            speed_at: speed_at.parse().ok()?, failed_at: failed_at.parse().ok()?,
        })
    }).collect()
}

fn format(entries: &[Entry]) -> String {
    entries.iter().map(|e| format!("{}\t{}\t{}\t{}\t{}\t{}\n", e.network, e.provider, e.protocol,
        e.mbps.map_or_else(|| "-".to_owned(), |mbps| format!("{mbps:.1}")), e.speed_at, e.failed_at)).collect()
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
                mbps: None, speed_at: 0, failed_at: 0 });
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
/// slower one, and more again after a recent failure here.
fn factor_in(entries: &[Entry], network: &str, provider: &str, protocol: &str, now: u64) -> f64 {
    let here = entries.iter().filter(|e| e.network == network);
    let fresh = |e: &&Entry| now.saturating_sub(e.speed_at) < SPEED_FOR;
    let best = here.clone().filter(fresh).filter_map(|e| e.mbps).fold(0.0, f64::max);
    let Some(entry) = here.clone().find(|e| e.provider == provider && e.protocol == protocol) else { return 1.0 };
    let speed = match entry.mbps.filter(|_| fresh(&entry)) {
        Some(mbps) if best > 0.0 => (best / mbps).clamp(1.0, MAX_SPEED_FACTOR),
        _ => 1.0,
    };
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

fn valid(provider: &str, protocol: &str) -> bool {
    matches!((provider, protocol), ("proton", "wireguard" | "stealth") | ("warp", "wireguard" | "masque")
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
fn speed(out: &str) -> Option<f64> {
    let values: Vec<f64> = out.split_whitespace().map(|value| value.parse().ok()).collect::<Option<_>>()?;
    let [size, total, start] = values[..] else { return None };
    let seconds = total - start;
    (size >= SPEED_MIN_BYTES && seconds > 0.05).then(|| size * 8.0 / seconds / 1_000_000.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(provider: &str, protocol: &str, mbps: Option<f64>, failed_at: u64) -> Entry {
        Entry { network: "n".into(), provider: provider.into(), protocol: protocol.into(), mbps, speed_at: 1000, failed_at }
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
    fn reads_curl_speed() {
        // 10 MB in 0.8 s after the first byte: 100 Mbit/s.
        assert!((speed("10000000 1.000 0.200").unwrap() - 100.0).abs() < 0.01);
        assert!(speed("200000 0.3 0.2").is_none());
        assert!(speed("").is_none());
        assert!(valid("warp", "masque") && !valid("warp", "stealth"));
    }
}
