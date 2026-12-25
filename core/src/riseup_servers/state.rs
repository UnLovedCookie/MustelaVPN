//! Riseup state that the desktop (riseup.rs) and the Android app
//! (android/native/src/riseup.rs) keep alike, in the user's data folder:
//! the OpenVPN credentials, the gateway directory, the gateways where
//! encrypted DNS worked, the gateway that last worked with the kill switch
//! on, and from those the order to try gateways in. Parsing is in
//! riseup_servers/directory.rs; each app adds only how it fetches and connects.
use crate::riseup_servers::directory::{current, gateways, now, order_by_dns, parse_verdicts, prefer_saved_gateway,
    tcp_port_rank, valid_region, Gateway};
use crate::user;
use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Most OpenVPN remotes in one profile; the desktop service refuses more.
pub(crate) const MAX_ENDPOINTS: usize = 96;

/// The user's Riseup folder, created private; the service's own (it runs with no home folder)
/// when Automatic's comparison runs there.
pub(crate) fn data_dir() -> Result<PathBuf, String> {
    let dir = user::data_dir().map_or_else(|_| crate::sys::path("/usr/local/mustela/state/riseup"), |dir| dir.join("riseup"));
    user::private_dir(&dir)?;
    Ok(dir)
}

pub(crate) fn read_credential(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    fs::File::open(path).and_then(|file| file.take(65_537).read_to_end(&mut bytes))
        .map_err(|error| error.to_string())?;
    if bytes.len() > 65_536 { return Err("Riseup credential file is too large.".into()); }
    Ok(bytes)
}

type Validate = fn(&[u8]) -> Result<(), String>;
const CREDENTIALS: [(&str, &str, Validate); 2] = [
    ("riseup-ca", "ca.pem", crate::riseup_servers::pem::validate_ca),
    ("riseup-cert", "client.pem", crate::riseup_servers::pem::validate_client),
];

/// Makes sure `dir` holds Riseup's CA and a client certificate, both checked.
/// Only a missing or unusable one is fetched while the caller waits. Day-old
/// ones are used once more and replaced in the background: the certificate
/// names no account, but Riseup would see the same one on every connect.
pub(crate) fn prepare_credentials(dir: &Path, fetch: fn(&str) -> Result<String, String>) -> Result<(), String> {
    // Whether a credential is usable but a day old, once there is one.
    let prepare = |credential: (&'static str, &'static str, Validate)| {
        let (_, file, validate) = credential;
        let path = dir.join(file);
        if read_credential(&path).and_then(|bytes| validate(&bytes)).is_err() { return save_credential(dir, credential, fetch).map(|()| None); }
        Ok::<_, String>((!crate::wireguard::key_current(&path)).then_some(credential))
    };
    // They come from two hosts, so neither waits for the other.
    let [ca, client] = CREDENTIALS;
    let (ca, client) = crate::control_http::both(|| prepare(ca), || prepare(client));
    let old: Vec<_> = [ca?, client?].into_iter().flatten().collect();
    if !old.is_empty() { renew_later(dir.to_owned(), old, fetch); }
    Ok(())
}

fn save_credential(dir: &Path, (resource, file, validate): (&str, &str, Validate), fetch: fn(&str) -> Result<String, String>) -> Result<(), String> {
    let text = fetch(resource)?;
    validate(text.as_bytes())?;
    user::write_private(&dir.join(file), text.as_bytes())
}

/// Replaces `old` credentials in the background, at most once an hour, so a
/// network that blocks Riseup's API is not asked again on every connect.
fn renew_later(dir: PathBuf, old: Vec<(&'static str, &'static str, Validate)>, fetch: fn(&str) -> Result<String, String>) {
    static TRIED: Mutex<Option<Instant>> = Mutex::new(None);
    let Ok(mut tried) = TRIED.lock() else { return };
    if tried.is_some_and(|at| at.elapsed() < Duration::from_secs(3600)) { return; }
    *tried = Some(Instant::now());
    std::thread::spawn(move || for credential in old {
        if let Err(error) = save_credential(&dir, credential, fetch) {
            crate::diagnostic("WARN", &format!("Could not renew {}, so the saved one stays: {error}", credential.0));
        }
    });
}

/// A directory download: the text, checked to list gateways, or why not.
pub(crate) type Fetch<'a> = &'a dyn Fn() -> Result<String, String>;

static DIRECTORY: Mutex<Option<(Instant, String)>> = Mutex::new(None);

/// Riseup's gateway directory. It changes rarely, so a copy up to a day old
/// is used at once (from memory, or saved from an earlier run) while a newer
/// one downloads in the background with `refresh`; downloading it took 1.3 to
/// 3.4 s on a laptop, most of a connect. Only with no usable copy does a
/// caller wait, on `fetch`, and a failed download falls back to the saved copy.
pub(crate) fn directory(fetch: Fetch<'_>, refresh: fn() -> Result<String, String>) -> Result<String, String> {
    const FRESH: Duration = Duration::from_secs(300);
    const USABLE: Duration = Duration::from_secs(24 * 60 * 60);
    let file = data_dir()?.join("gateways.json");
    let mut cache = DIRECTORY.lock().map_err(|_| "Riseup directory cache is unavailable.")?;
    if cache.is_none() {
        // A saved copy from an earlier run, aged by its file time.
        let age = fs::metadata(&file).and_then(|meta| meta.modified()).ok()
            .and_then(|time| time.elapsed().ok()).unwrap_or(Duration::MAX);
        if age < USABLE {
            if let Ok(text) = fs::read_to_string(&file).map_err(|e| e.to_string()).and_then(|text| lists_gateways(&text).map(|()| text)) {
                *cache = Some((Instant::now().checked_sub(age.max(FRESH)).unwrap_or_else(Instant::now), text));
            }
        }
    }
    if let Some((last, text)) = cache.as_ref() {
        if last.elapsed() < FRESH { return Ok(text.clone()); }
        if last.elapsed() < USABLE {
            let text = text.clone();
            drop(cache);
            refresh_later(refresh);
            return Ok(text);
        }
    }
    let text = match save_directory(fetch()) {
        Ok(text) => text,
        Err(error) => {
            crate::attempt::check()?;
            crate::diagnostic("WARN", &format!("Riseup gateway directory: {error}; using the saved copy."));
            fs::read_to_string(&file).map_err(|_| error)?
        }
    };
    *cache = Some((Instant::now(), text.clone()));
    Ok(text)
}

fn lists_gateways(text: &str) -> Result<(), String> {
    gateways(text, "auto", "udp").or_else(|_| gateways(text, "auto", "tcp")).map(drop)
}

/// Checks that a downloaded directory lists gateways, and saves it.
fn save_directory(download: Result<String, String>) -> Result<String, String> {
    let text = download?;
    lists_gateways(&text)?;
    user::write_private(&data_dir()?.join("gateways.json"), text.as_bytes())?;
    Ok(text)
}

/// Fetches a newer directory in the background, unless one is on its way.
fn refresh_later(refresh: fn() -> Result<String, String>) {
    static REFRESHING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if REFRESHING.swap(true, std::sync::atomic::Ordering::SeqCst) { return; }
    std::thread::spawn(move || {
        match save_directory(refresh()) {
            Ok(text) => if let Ok(mut cache) = DIRECTORY.lock() { *cache = Some((Instant::now(), text)); },
            Err(error) => crate::diagnostic("WARN", &format!("Riseup gateway directory refresh failed: {error}")),
        }
        REFRESHING.store(false, std::sync::atomic::Ordering::SeqCst);
    });
}

/// Orders gateways fastest first (see `crate::auto::fastest`): each is timed with a
/// TCP handshake to its first OpenVPN TCP port, else 443, or, without
/// `probe`, ordered by distance from this computer's time zone.
pub(crate) fn rank(list: Vec<Gateway>, tcp: &[Gateway], probe: bool) -> Vec<(Gateway, Option<f64>)> {
    crate::auto::fastest::order(&timing_choices(&list, tcp), probe).into_iter()
        .map(|(index, time)| (list[index].clone(), time.map(|time| time.as_secs_f64() * 1000.0))).collect()
}
pub(crate) fn timing_choices(list: &[Gateway], tcp: &[Gateway]) -> Vec<crate::auto::fastest::Candidate> {
    list.iter().map(|gateway| {
        let port = tcp.iter().find(|other| other.ip == gateway.ip)
            .and_then(|other| other.ports.iter().copied().min_by_key(|port| tcp_port_rank(*port))).unwrap_or(443);
        crate::auto::fastest::Candidate {
            place: crate::auto::fastest::country_place(&gateway.country),
            ..crate::auto::fastest::Candidate::new((gateway.ip, port).into(), gateway.region.clone())
        }
    }).collect()
}
/// Riseup's fastest gateway for `protocol` (udp or tcp) in `country` (a
/// lowercase ISO code, or "auto"), for Automatic: its cost (see
/// `crate::auto::fastest::best`), the region id to connect to, a description and the
/// gateway's first OpenVPN address, which Automatic times over UDP.
pub(crate) fn fastest(data: &str, country: &str, protocol: &str, probe: bool)
    -> Result<Option<(crate::auto::fastest::Best, String, String, SocketAddr)>, String> {
    if !matches!(protocol, "udp" | "tcp") { return Err("Unknown Riseup protocol.".into()); }
    let list: Vec<Gateway> = gateways(data, "auto", protocol)?.into_iter()
        .filter(|gateway| country == "auto" || gateway.country == country).collect();
    let tcp = if protocol == "tcp" { list.clone() } else { gateways(data, "auto", "tcp").unwrap_or_default() };
    let Some(best) = crate::auto::fastest::best(&timing_choices(&list, &tcp), probe) else { return Ok(None) };
    let gateway = &list[best.index];
    let endpoint = (gateway.ip, gateway.ports.first().copied().unwrap_or(1194)).into();
    Ok(Some((best, gateway.region.clone(), format!("{} {}", gateway.ip, gateway.label), endpoint)))
}
/// The countries Riseup has gateways in, as lowercase ISO codes.
pub(crate) fn countries(data: &str) -> Result<Vec<String>, String> {
    let mut codes: Vec<String> = gateways(data, "auto", "udp").or_else(|_| gateways(data, "auto", "tcp"))?
        .into_iter().map(|gateway| gateway.country).filter(|code| !code.is_empty()).collect();
    codes.sort_unstable(); codes.dedup();
    Ok(codes)
}
/// The regions in `text` for `protocol`, as the apps' JSON reply.
pub(crate) fn regions(text: &str, protocol: &str) -> Result<String, String> {
    if !matches!(protocol, "udp" | "tcp") { return Err("Unknown Riseup protocol.".into()); }
    let mut entries = gateways(text, "auto", protocol)?;
    entries.sort_by(|a, b| a.label.cmp(&b.label).then(a.region.cmp(&b.region)));
    entries.dedup_by(|a, b| a.region == b.region);
    let rows = entries.iter().map(|entry| crate::object(&[
        ("id", crate::quote(&entry.region)), ("name", crate::quote(&entry.label)), ("country", crate::quote(&entry.country)),
    ])).collect::<Vec<_>>().join(",");
    Ok(crate::object(&[("ok", "true".into()), ("regions", format!("[{rows}]"))]))
}

/// The saved directory's name for a gateway's location, such as "Paris", and its country's code.
pub(crate) fn location(gateway: Ipv4Addr) -> Option<(String, String)> {
    let text = fs::read_to_string(user::data_dir().ok()?.join("riseup").join("gateways.json")).ok()?;
    ["udp", "tcp"].iter().find_map(|protocol| gateways(&text, "auto", protocol).ok()?
        .into_iter().find(|entry| entry.ip == gateway)).map(|entry| (entry.label, entry.country))
}

fn gateway_hint(dir: &Path, region: &str, mode: &str) -> PathBuf {
    dir.join(format!("last-udp-{region}-{mode}"))
}

/// Remembers a UDP gateway that worked, tried first next time with the kill
/// switch on, when gateways cannot be timed.
pub(crate) fn remember_gateway(gateway: Ipv4Addr, region: &str, protocol: &str, mode: &str) {
    if protocol != "udp" || !valid_region(region) || (mode != "default" && !crate::dns::valid_mode(mode)) { return; }
    if let Err(error) = data_dir().and_then(|dir| user::write_private(&gateway_hint(&dir, region, mode), gateway.to_string().as_bytes())) {
        crate::diagnostic("WARN", &format!("Could not save the working Riseup gateway: {error}"));
    }
}

// Quad9 refuses lookups from many Riseup exits (in tests: every Paris and
// Amsterdam gateway, never Miami or Montreal). The apps remember the gateways
// where encrypted DNS worked and try them first. A refused gateway is never
// marked bad: refusals come and go, and a saved refusal kept gateways out
// long after they worked again. It only moves to the back while this connect
// retries on other gateways.
const VERDICTS: &str = "dns-verdicts";
static GOOD_CACHE: Mutex<Option<Vec<(Ipv4Addr, u64)>>> = Mutex::new(None);
static TRIED: Mutex<Vec<Ipv4Addr>> = Mutex::new(Vec::new());

fn with_good<T>(change: impl FnOnce(&mut Vec<(Ipv4Addr, u64)>) -> T) -> Option<T> {
    let path = user::data_dir().ok()?.join("riseup").join(VERDICTS);
    let mut cache = GOOD_CACHE.lock().ok()?;
    let list = cache.get_or_insert_with(|| parse_verdicts(&fs::read_to_string(&path).unwrap_or_default(), now()));
    // The apps run for days, so expire entries in memory as well.
    let at = now();
    list.retain(|(_, when)| current(*when, at));
    Some(change(list))
}

/// Records whether encrypted DNS worked through `gateway`: `worked` false
/// means the resolver refused it (rcode 5). A refusal is kept only until this
/// connect ends, so its retries move on to other gateways. Returns true after
/// a refusal, so another gateway is worth trying.
pub(crate) fn record_dns(gateway: Ipv4Addr, worked: bool) -> bool {
    if !worked {
        if let Ok(mut tried) = TRIED.lock() { if !tried.contains(&gateway) { tried.push(gateway); } }
    }
    with_good(|list| {
        let known = list.iter().any(|(known, _)| *known == gateway);
        list.retain(|(known, _)| *known != gateway);
        if worked { list.push((gateway, now())); }
        if worked || known {
            let text: String = list.iter().map(|(ip, when)| format!("{ip} good {when}\n")).collect();
            if let Err(error) = data_dir().and_then(|dir| user::write_private(&dir.join(VERDICTS), text.as_bytes())) {
                crate::diagnostic("WARN", &format!("Could not save Riseup DNS results: {error}"));
            }
        }
    });
    !worked
}

/// Ends a connect's retries: the gateways refused in it are tried normally again.
pub(crate) fn forget_tried() {
    if let Ok(mut tried) = TRIED.lock() { tried.clear(); }
}

/// The OpenVPN remotes for `ranked` gateways, in connect order: each
/// gateway's first port in rank order, then each one's second, and so on;
/// over TCP web ports first, as networks that block UDP usually also block
/// 1194/tcp silently. With the kill switch on (`guard`) the gateway that last
/// worked goes first; with encrypted DNS (`mode` other than "default") the
/// gateways where it worked go before the rest, and those it was refused on
/// in this connect go last.
pub(crate) fn endpoints(ranked: &mut [(Gateway, Option<f64>)], region: &str, protocol: &str, mode: &str, guard: bool) -> Vec<SocketAddr> {
    if protocol == "tcp" { for (gateway, _) in ranked.iter_mut() { gateway.ports.sort_by_key(|port| tcp_port_rank(*port)); } }
    let port_count = ranked.iter().map(|(gateway, _)| gateway.ports.len()).max().unwrap_or(0);
    let mut endpoints: Vec<SocketAddr> = (0..port_count).flat_map(|index| ranked.iter()
        .filter_map(move |(gateway, _)| gateway.ports.get(index).map(|port| SocketAddr::from((gateway.ip, *port))))).collect();
    if guard {
        let saved = data_dir().ok().and_then(|dir| fs::read_to_string(gateway_hint(&dir, region, mode)).ok())
            .and_then(|value| value.trim().parse().ok());
        prefer_saved_gateway(&mut endpoints, saved);
    }
    if mode != "default" {
        let tried = TRIED.lock().map(|tried| tried.clone()).unwrap_or_default();
        with_good(|good| order_by_dns(&mut endpoints, good, &tried));
    }
    endpoints.truncate(MAX_ENDPOINTS);
    endpoints
}
