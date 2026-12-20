//! What Automatic has learned about each provider's protocols on each network:
//! the download speed a connection reached, and whether it recently failed.
//!
//! Round trips (see `crate::fastest` and `crate::udp_probe`) show which
//! server is closest and whether a protocol's packets get through, but not
//! how fast the tunnel then runs: a network can throttle UDP, and a TCP-based
//! protocol slows down under loss. So after Automatic connects with a protocol
//! that has no recent speed on this network, the desktop asks for one short
//! download through the tunnel (`crate::protocol_bench::measure_speed`), and Automatic's comparison
//! then weighs every protocol by how far its speed falls short of the fastest
//! one measured here (`factor`). A protocol never measured here counts as fast
//! as the best, so it gets its turn when its round trip wins.
//!
//! The desktop's "Benchmark now" (`crate::protocol_bench`) connects with each of Automatic's protocols in
//! turn and asks for `benchmark` on each: the tunnel's round trip, download and
//! upload, which then all count in `factor`.
use std::{
    fs,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

const FILE: &str = "protocol-history";
/// Speeds older than this no longer count.
pub(crate) const SPEED_FOR: u64 = 14 * 24 * 3600;
/// A protocol that failed to connect here counts as slower for this long.
const FAILED_FOR: u64 = 24 * 3600;
const FAILED_FACTOR: f64 = 3.0;
/// The most a slow measured speed multiplies a protocol's cost.
const MAX_SPEED_FACTOR: f64 = 3.0;
/// Lines kept in the file.
const KEEP: usize = 200;

/// How much each measurement counts in `factor` when it is known.
const DOWN_WEIGHT: f64 = 0.6;
const UP_WEIGHT: f64 = 0.2;
const PING_WEIGHT: f64 = 0.2;

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Entry {
    pub(crate) network: String,
    pub(crate) provider: String,
    pub(crate) protocol: String,
    /// Download speed in Mbit/s and when it was measured (Unix seconds).
    pub(crate) mbps: Option<f64>,
    pub(crate) speed_at: u64,
    pub(crate) failed_at: u64,
    /// From the last benchmark (same time as `speed_at`): upload speed in
    /// Mbit/s and the tunnel's round trip in milliseconds.
    pub(crate) up_mbps: Option<f64>,
    pub(crate) ping_ms: Option<f64>,
}

/// The network Automatic last compared on. A speed is measured while the
/// tunnel is up, when the default route may point into it, so it is filed
/// under the network the comparison saw.
static NETWORK: Mutex<Option<String>> = Mutex::new(None);

pub(crate) fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()) }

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

pub(crate) fn compared_network() -> String {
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

pub(crate) fn load() -> Vec<Entry> {
    crate::user::data_dir().ok().and_then(|dir| fs::read_to_string(dir.join(FILE)).ok()).map(|text| parse(&text)).unwrap_or_default()
}

pub(crate) fn update(change: impl FnOnce(&mut Entry), network: &str, provider: &str, protocol: &str) {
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
        assert_eq!(parse(&format(std::slice::from_ref(&new))), vec![new]);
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

}
