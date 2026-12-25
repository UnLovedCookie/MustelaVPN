//! Picks the fastest server when a provider's region is "Automatic".
//!
//! Every provider hands over its candidates with a TCP address to time, a
//! group (usually the country), an optional map position and a provider hint
//! (a cost factor from server load or listed speed). The selector:
//!
//! 1. shortlists a few candidates per group, closest first when the computer's
//!    position is known (from its time zone), so far countries are still timed
//!    but only once or twice each;
//! 2. times a TCP handshake to each one in parallel, within a short budget,
//!    and stops waiting once nothing still running could win;
//! 3. orders measured candidates by round trip × hint, then the rest by
//!    estimated round trip from distance × hint.
//!
//! A refused connection (RST) still measures the round trip on Linux, so the
//! port only has to be one the server answers on, open or closed (Windows
//! retries a refused connect for about a second, so there it has to be open).
//! Results are cached
//! briefly, so a reconnect does not time the same servers again.
//!
//! Timing a server shows it this computer's address, which a direct tunnel
//! does anyway, so it is fine with Tor on. Callers skip timing when an entry
//! layer should hide that address or the kill switch blocks direct traffic,
//! and the order then falls back to geography and the provider hint.
use std::{
    net::SocketAddr,
    sync::{mpsc, Mutex, OnceLock},
    time::{Duration, Instant},
};

/// Longest wait for any handshake.
pub(crate) const BUDGET: Duration = Duration::from_millis(700);
/// Most servers timed for one choice.
const MAX_PROBES: usize = 16;
/// How long a measured round trip (or a timeout) is reused.
const CACHE_FOR: Duration = Duration::from_secs(120);

/// One server a provider could connect to.
#[derive(Clone, Debug)]
pub(crate) struct Candidate {
    /// A TCP address on the server to time.
    pub probe: SocketAddr,
    /// Servers in one group (a country or city) are shortlisted together.
    pub group: String,
    /// Latitude and longitude in degrees, when known.
    pub place: Option<(f64, f64)>,
    /// Cost multiplier from the provider: 1.0 is neutral, higher is worse.
    pub factor: f64,
}

impl Candidate {
    pub(crate) fn new(probe: SocketAddr, group: impl Into<String>) -> Self {
        Self { probe, group: group.into(), place: None, factor: 1.0 }
    }
}

/// The order to try `candidates` in, best first, as indices into the slice,
/// with the measured round trip of each where there is one. With `probe`
/// false nothing is timed (cached times are still used).
pub(crate) fn order(candidates: &[Candidate], probe: bool) -> Vec<(usize, Option<Duration>)> {
    let here = home();
    let estimate: Vec<Option<f64>> = candidates.iter()
        .map(|candidate| Some(estimate_ms(here?, candidate.place?))).collect();
    let mut measured: Vec<Option<Duration>> = candidates.iter().map(|c| cached(c.probe).flatten()).collect();
    if probe {
        let shortlist: Vec<usize> = shortlist(candidates, &estimate).into_iter()
            .filter(|&index| cached(candidates[index].probe).is_none()).collect();
        let targets: Vec<SocketAddr> = shortlist.iter().map(|&index| candidates[index].probe).collect();
        let best_hint = candidates.iter().map(|c| c.factor).fold(f64::INFINITY, f64::min).max(0.1);
        let worst_hint = candidates.iter().map(|c| c.factor).fold(0.0, f64::max).max(best_hint);
        let known_best = measured.iter().flatten().min().copied();
        let times = measure(&targets, BUDGET, worst_hint / best_hint, known_best);
        for (&index, time) in shortlist.iter().zip(times) {
            remember(candidates[index].probe, time);
            measured[index] = time;
        }
    }
    let mut ranked: Vec<(usize, Option<Duration>)> = measured.into_iter().enumerate().collect();
    // Measured first, by round trip × hint; then by estimate × hint; then
    // by hint alone, keeping the provider's own order for ties.
    let cost = |&(index, time): &(usize, Option<Duration>)| {
        let factor = candidates[index].factor;
        match (time, estimate[index]) {
            (Some(time), _) => (0, time.as_secs_f64() * 1000.0 * factor),
            (None, Some(ms)) => (1, ms * factor),
            (None, None) => (2, factor),
        }
    };
    ranked.sort_by(|a, b| {
        let (a, b) = (cost(a), cost(b));
        a.0.cmp(&b.0).then(a.1.total_cmp(&b.1))
    });
    ranked
}

/// The best of `candidates`, as `order` ranks them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Best {
    /// Index into the candidates.
    pub index: usize,
    /// Its measured round trip, when it was timed.
    pub time: Option<Duration>,
    /// The round trip in milliseconds, or the distance estimate when it was not
    /// timed, or None when neither is known. The hint only picks among a
    /// provider's own servers, so it is not in here.
    pub cost_ms: Option<f64>,
}

/// The candidate `order` would try first, and its round trip, so that Automatic can
/// compare one provider's best server with another's.
pub(crate) fn best(candidates: &[Candidate], probe: bool) -> Option<Best> {
    let (index, time) = order(candidates, probe).first().copied()?;
    let candidate = &candidates[index];
    let cost_ms = match time {
        Some(time) => Some(time.as_secs_f64() * 1000.0),
        None => home().zip(candidate.place).map(|(here, there)| estimate_ms(here, there)),
    };
    Some(Best { index, time, cost_ms })
}

/// Up to `MAX_PROBES` candidates, at most a few per group, the most
/// promising of each group first (by estimate × hint, else by hint).
fn shortlist(candidates: &[Candidate], estimate: &[Option<f64>]) -> Vec<usize> {
    let mut indices: Vec<usize> = (0..candidates.len()).collect();
    let key = |index: usize| estimate[index].unwrap_or(1.0) * candidates[index].factor;
    indices.sort_by(|&a, &b| key(a).total_cmp(&key(b)));
    let groups = {
        let mut names: Vec<&str> = candidates.iter().map(|c| c.group.as_str()).collect();
        names.sort_unstable(); names.dedup(); names.len().max(1)
    };
    let per_group = (MAX_PROBES / groups).clamp(2, MAX_PROBES);
    let mut taken: Vec<(&str, usize)> = Vec::new();
    let mut out = Vec::new();
    for index in indices {
        if out.len() == MAX_PROBES { break; }
        let group = candidates[index].group.as_str();
        if out.iter().any(|&o: &usize| candidates[o].probe == candidates[index].probe) { continue; }
        match taken.iter_mut().find(|(name, _)| *name == group) {
            Some((_, count)) if *count >= per_group => continue,
            Some((_, count)) => *count += 1,
            None => taken.push((group, 1)),
        }
        out.push(index);
    }
    out
}

/// Times a TCP handshake to each target in parallel. Waits at most `budget`,
/// and stops early once the fastest answer so far, scaled by `spread` (the
/// largest hint ratio, so a slower but less loaded server can still win),
/// has passed.
pub(crate) fn measure(targets: &[SocketAddr], budget: Duration, spread: f64, known_best: Option<Duration>)
    -> Vec<Option<Duration>> {
    let mut results = vec![None; targets.len()];
    if targets.is_empty() { return results; }
    let (sender, receiver) = mpsc::channel();
    let start = Instant::now();
    for (index, &target) in targets.iter().enumerate() {
        let sender = sender.clone();
        // Detached, so a slow handshake does not hold up the choice; each
        // ends by itself within the budget.
        let spawned = std::thread::Builder::new().name("mustela-probe".into()).spawn(move || {
            let began = Instant::now();
            let answered = match connect(target, budget) {
                Ok(_) => true,
                Err(error) => error.kind() == std::io::ErrorKind::ConnectionRefused,
            };
            let _ = sender.send((index, answered.then(|| began.elapsed())));
        });
        if spawned.is_err() { break; }
    }
    drop(sender);
    let spread = spread.clamp(1.0, 4.0);
    let mut deadline = start + budget;
    if let Some(best) = known_best { deadline = deadline.min(start + best.mul_f64(spread) + Duration::from_millis(40)); }
    let mut pending = targets.len();
    while pending > 0 {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else { break };
        match receiver.recv_timeout(left) {
            Ok((index, time)) => {
                pending -= 1;
                results[index] = time;
                if let Some(time) = time {
                    deadline = deadline.min(start + time.mul_f64(spread) + Duration::from_millis(40));
                }
            }
            Err(_) => break,
        }
    }
    results
}

/// A TCP connection to `target`, from a socket that reaches it directly
/// (on Android, outside the app's own VPN: sys::probe_socket).
pub(crate) fn connect(target: SocketAddr, budget: Duration) -> std::io::Result<std::net::TcpStream> {
    let socket = socket2::Socket::new(socket2::Domain::for_address(target), socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    crate::sys::probe_socket(socket2::SockRef::from(&socket))?;
    socket.connect_timeout(&target.into(), budget)?;
    Ok(socket.into())
}

/// Forgets measured round trips, which belong to the network they were
/// measured on.
pub(crate) fn forget() {
    if let Ok(mut cache) = CACHE.lock() { cache.clear(); }
}

/// Round trip estimated from distance: light in fiber covers about 100 km of
/// a round trip per millisecond, and real routes run about half again as
/// long, plus the access network's own few milliseconds.
fn estimate_ms(here: (f64, f64), there: (f64, f64)) -> f64 {
    8.0 + distance_km(here, there) * 1.5 / 100.0
}

pub(crate) fn distance_km((lat1, lon1): (f64, f64), (lat2, lon2): (f64, f64)) -> f64 {
    let (p1, p2) = (lat1.to_radians(), lat2.to_radians());
    let dp = p2 - p1;
    let dl = (lon2 - lon1).to_radians();
    let a = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    6371.0 * 2.0 * a.sqrt().min(1.0).asin()
}

static CACHE: Mutex<Vec<(SocketAddr, Option<Duration>, Instant)>> = Mutex::new(Vec::new());

/// A cached result: Some(Some(rtt)) measured, Some(None) timed out.
fn cached(address: SocketAddr) -> Option<Option<Duration>> {
    let cache = CACHE.lock().ok()?;
    cache.iter().find(|(known, _, at)| *known == address && at.elapsed() < CACHE_FOR).map(|(_, time, _)| *time)
}

fn remember(address: SocketAddr, time: Option<Duration>) {
    let Ok(mut cache) = CACHE.lock() else { return };
    cache.retain(|(known, _, at)| *known != address && at.elapsed() < CACHE_FOR);
    cache.push((address, time, Instant::now()));
}

/// This computer's approximate position, from its time zone.
pub(crate) fn home() -> Option<(f64, f64)> {
    static HOME: OnceLock<Option<(f64, f64)>> = OnceLock::new();
    *HOME.get_or_init(|| {
        let zone = crate::sys::time_zone()?;
        zones().iter().find(|(_, name, _)| *name == zone).map(|(_, _, place)| *place)
    })
}

/// The approximate position of a country (ISO 3166 code, any case): its first
/// time zone's reference city.
pub(crate) fn country_place(code: &str) -> Option<(f64, f64)> {
    let code = code.to_ascii_uppercase();
    zones().iter().find(|(codes, _, _)| codes.split(',').any(|c| c == code)).map(|(_, _, place)| *place)
}

/// A tz database zone: its country codes, name and position.
type Zone = (String, String, (f64, f64));

/// The tz database's zone table.
fn zones() -> &'static [Zone] {
    static ZONES: OnceLock<Vec<Zone>> = OnceLock::new();
    ZONES.get_or_init(|| {
        let mut list = Vec::new();
        for file in ["/usr/share/zoneinfo/zone.tab", "/usr/share/zoneinfo/zone1970.tab"] {
            if let Ok(text) = std::fs::read_to_string(file) { list.extend(parse_zones(&text)); }
        }
        list
    })
}

fn parse_zones(text: &str) -> Vec<Zone> {
    text.lines().filter(|line| !line.starts_with('#')).filter_map(|line| {
        let mut fields = line.split('\t');
        let codes = fields.next()?.to_owned();
        let place = parse_iso6709(fields.next()?)?;
        let zone = fields.next()?.trim().to_owned();
        Some((codes, zone, place))
    }).collect()
}

/// "+404251-0740023" or "+5230+01322": ±DDMM[SS]±DDDMM[SS].
fn parse_iso6709(text: &str) -> Option<(f64, f64)> {
    let split = text[1..].find(['+', '-'])? + 1;
    let (lat, lon) = text.split_at(split);
    let value = |part: &str, degree_digits: usize| -> Option<f64> {
        let sign = match part.as_bytes().first()? { b'+' => 1.0, b'-' => -1.0, _ => return None };
        let digits = &part[1..];
        if !digits.bytes().all(|b| b.is_ascii_digit()) || digits.len() < degree_digits + 2 { return None; }
        let degrees: f64 = digits[..degree_digits].parse().ok()?;
        let minutes: f64 = digits[degree_digits..degree_digits + 2].parse().ok()?;
        let seconds: f64 = digits.get(degree_digits + 2..degree_digits + 4).map_or(Some(0.0), |s| s.parse().ok())?;
        Some(sign * (degrees + minutes / 60.0 + seconds / 3600.0))
    };
    Some((value(lat, 2)?, value(lon, 3)?))
}

/// Whether servers can be timed directly now: not while the kill switch
/// blocks direct traffic, nor through an entry layer that hides this
/// computer's address from the exit, nor while a VPN is up: its probes would
/// time the path from the VPN's exit (a Proton server in the Netherlands
/// measured 23 ms through WARP and 110 ms without it), and the result is cached.
pub(crate) fn can_probe(layered: bool) -> bool {
    !layered && !crate::kill_switch::probes_blocked() && !crate::sys::interface_exists(crate::TUNNEL)
}

/// A region id: "auto" or a lowercase two-letter country code.
pub(crate) fn valid_region(region: &str) -> bool {
    region == "auto" || (region.len() == 2 && region.bytes().all(|b| b.is_ascii_lowercase()))
}

/// The ISO code for a provider's country code ("uk" is "gb").
pub(crate) fn iso(code: &str) -> String {
    let code = code.to_ascii_lowercase();
    if code == "uk" { "gb".into() } else { code }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};

    #[test]
    fn parses_zone_coordinates() {
        let (lat, lon) = parse_iso6709("+404251-0740023").unwrap();
        assert!((lat - 40.714).abs() < 0.01 && (lon + 74.006).abs() < 0.01);
        let (lat, lon) = parse_iso6709("+5230+01322").unwrap();
        assert!((lat - 52.5).abs() < 0.01 && (lon - 13.367).abs() < 0.01);
        assert!(parse_iso6709("junk").is_none());
        let zones = parse_zones("# comment\nUS\t+404251-0740023\tAmerica/New_York\nCH,DE,LI\t+4723+00832\tEurope/Zurich\n");
        assert_eq!(zones.len(), 2);
        assert_eq!(zones[1].1, "Europe/Zurich");
    }

    #[test]
    fn distance_is_roughly_right() {
        let new_york = (40.71, -74.0);
        let london = (51.5, -0.12);
        assert!((distance_km(new_york, london) - 5570.0).abs() < 50.0);
        assert!(estimate_ms(new_york, london) > estimate_ms(new_york, (42.36, -71.06)));
    }

    #[test]
    fn times_open_and_refused_ports() {
        let open = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let open = open.local_addr().unwrap();
        // A port nothing listens on answers with a reset: still a round trip.
        let closed = { let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(); l.local_addr().unwrap() };
        let started = Instant::now();
        let times = measure(&[open, closed], Duration::from_millis(300), 4.0, None);
        assert!(times[0].is_some(), "{times:?}");
        // Windows retries a refused connect for about a second before it
        // reports the reset, so there only open ports measure in time.
        if cfg!(unix) { assert!(times[1].is_some(), "{times:?}"); }
        assert!(started.elapsed() < Duration::from_millis(400));
    }

    #[test]
    fn orders_measured_by_time_and_hint_then_the_rest() {
        let fast = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 6), 443));
        let silent = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 7), 443));
        let busy = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 8), 443));
        let slow = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 9), 443));
        remember(fast, Some(Duration::from_millis(30)));
        remember(slow, Some(Duration::from_millis(25)));
        remember(silent, None);
        let mut loaded = Candidate::new(busy, "b");
        loaded.factor = 1.5;
        let mut crowded = Candidate::new(slow, "d");
        crowded.factor = 1.4;
        let candidates = vec![loaded, Candidate::new(silent, "a"), Candidate::new(fast, "c"), crowded];
        let ranked: Vec<usize> = order(&candidates, false).into_iter().map(|(index, _)| index).collect();
        // 30 ms beats 25 ms on a crowded server; untimed ones follow by hint.
        assert_eq!(ranked, vec![2, 3, 1, 0]);
    }

    #[test]
    fn shortlist_spreads_over_groups() {
        let candidates: Vec<Candidate> = (0..40u8).map(|i| Candidate::new(
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, i), 443)), if i < 30 { "nl" } else { "jp" })).collect();
        let picked = shortlist(&candidates, &vec![None; candidates.len()]);
        assert!(picked.len() <= MAX_PROBES);
        assert!(picked.iter().any(|&i| candidates[i].group == "jp"));
        assert!(picked.iter().filter(|&&i| candidates[i].group == "nl").count() <= MAX_PROBES / 2);
    }
}
