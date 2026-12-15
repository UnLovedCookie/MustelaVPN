//! Riseup gateway discovery and OpenVPN credentials.
use crate::{checked, json::{self, Json}, user, Runner, State};
#[cfg(all(test, unix))] use crate::System;
use std::fs;
use std::net::Ipv4Addr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use std::hash::{Hash, Hasher};
use std::io::Read;

struct Memo<T> { key:String, since:Instant, value:T }
fn cached<T:Clone>(slot:&Mutex<Option<Memo<T>>>,key:&str,seconds:u64)->Option<T> {
    let lock=slot.lock().ok()?;
    let item=lock.as_ref()?;
    (item.key==key && item.since.elapsed()<Duration::from_secs(seconds)).then(||item.value.clone())
}
fn remember<T>(slot:&Mutex<Option<Memo<T>>>,key:String,value:T) {
    if let Ok(mut lock)=slot.lock() { *lock=Some(Memo {key,since:Instant::now(),value}); }
}
fn network_key()->String {
    let routes=fs::read_to_string("/proc/net/route").unwrap_or_default();
    let arp=fs::read_to_string("/proc/net/arp").unwrap_or_default();
    let mut key=String::new();
    for line in routes.lines().skip(1) {
        let mut fields=line.split_whitespace();
        let (Some(device), Some("00000000"), Some(gateway))=(fields.next(), fields.next(), fields.next()) else { continue; };
        let Ok(address)=u32::from_str_radix(gateway,16) else { continue; };
        let address=Ipv4Addr::from(address.to_le_bytes()).to_string();
        let peer=arp.lines().skip(1).find_map(|entry| {
            let columns:Vec<_>=entry.split_whitespace().collect();
            match columns.as_slice() {
                [ip, _, "0x2", mac, _, iface] if *ip==address && *iface==device => Some(*mac),
                _ => None,
            }
        }).unwrap_or("");
        let mac=fs::read_to_string(format!("/sys/class/net/{device}/address")).unwrap_or_default();
        key.push_str(&format!("{device}/{address}/{peer}/{}\n",mac.trim()));
    }
    key
}
pub const IFACE: &str = crate::TUNNEL;
pub fn valid_region(s: &str) -> bool {
    if let Some(id) = s.strip_prefix("loc-") {
        return (2..=96).contains(&id.len()) && id.len()%2==0 &&
            id.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    }
    (1..=16).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}
pub(crate) fn status<R: Runner>(r: &R) -> Result<(State, String), String> {
    if crate::openvpn::provider().as_deref() == Some("vpngate") { return Ok((State::Disconnected,"Ready".into())); }
    if let Some((uuid, _)) = crate::openvpn::active() {
        if crate::ipv6::confirmed(&uuid) && crate::tunnel_has_ipv4_route(r, IFACE) {
            return Ok((State::Connected,offload(r)));
        }
        return Ok((State::Connecting,"Waiting for the OpenVPN route.".into()));
    }
    Ok((State::Disconnected,"Ready".into()))
}
/// The directory's name for the connected gateway's location, such as "Paris".
pub(crate) fn location() -> Option<String> {
    static CACHE:Mutex<Option<(String,String)>>=Mutex::new(None);
    let (uuid,_)=crate::openvpn::active()?;
    if crate::openvpn::provider().as_deref()!=Some("riseup") { return None; }
    let mut cache=CACHE.lock().ok()?;
    if let Some((key,label))=cache.as_ref() { if *key==uuid { return Some(label.clone()); } }
    let ip=crate::openvpn::connected_gateway(&uuid)?;
    let text=fs::read_to_string(user::data_dir().ok()?.join("riseup").join("gateways.json")).ok()?;
    let label=["udp","tcp"].iter().find_map(|protocol| gateways(&text,"auto",protocol).ok()?
        .into_iter().find(|gateway| gateway.ip==ip)).map(|gateway| gateway.label)?;
    *cache=Some((uuid,label.clone()));
    Some(label)
}
#[cfg(windows)]
fn offload<R:Runner>(_:&R)->String { "OpenVPN · Wintun".into() }
#[cfg(unix)]
fn offload<R:Runner>(r:&R)->String {
    static CACHE:OnceLock<Mutex<Option<Memo<String>>>>=OnceLock::new();
    let cache=CACHE.get_or_init(||Mutex::new(None));
    let key=fs::read_to_string(format!("/sys/class/net/{IFACE}/ifindex")).unwrap_or_default();
    if let Some(text)=cached(cache,&key,300) {return text;}
    let text=match checked(r,"ip", &["-d","link","show",IFACE],5) {
        Ok(s) if s.contains("ovpn mode")=>"OpenVPN · Kernel offload",
        Ok(_)=>"OpenVPN · Userspace tunnel", Err(_)=>"OpenVPN",
    }.to_string();
    remember(cache,key,text.clone()); text
}
#[derive(Clone, Debug, PartialEq)]
struct Gateway { host: String, ip: Ipv4Addr, ports: Vec<u16>, region: String, label: String }

fn gateway_region(g: &Json, directory: &Json, host: &str) -> (String, String) {
    let hostname = host.split('.').next().unwrap_or(host);
    let suffix = hostname.rsplit_once('-').map_or(hostname, |(_, suffix)| suffix).to_ascii_lowercase();
    let valid = |value: &str| !value.is_empty() && value.len() <= 48 && !value.chars().any(char::is_control);
    if let Some(location) = g.get("location").and_then(Json::text).map(str::trim).filter(|name| valid(name)) {
        let id = location.as_bytes().iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let name = directory.get("locations").and_then(|locs| locs.get(location))
            .and_then(|entry| entry.get("name")).and_then(Json::text).map(str::trim)
            .filter(|name| valid(name));
        let label = if location.len() <= 4 { name.unwrap_or(location) } else { location };
        return (format!("loc-{id}"), label.to_owned());
    }
    let fallback = if valid_region(&suffix) && suffix != "auto" { suffix.as_str() } else { hostname };
    let id = fallback.as_bytes().iter().take(48).map(|byte| format!("{byte:02x}")).collect::<String>();
    (format!("loc-{id}"), fallback.to_ascii_uppercase())
}
pub(crate) fn public_ipv4(ip: Ipv4Addr) -> bool {
    let [a,b,c,_] = ip.octets();
    !(a == 0 || a == 10 || a == 127 || a >= 224 ||
      (a == 100 && (64..=127).contains(&b)) || (a == 169 && b == 254) ||
      (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) ||
      (a == 192 && b == 0) ||
      (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) ||
      (a == 203 && b == 0 && c == 113))
}
fn gateways(text: &str, region: &str, protocol: &str) -> Result<Vec<Gateway>, String> {
    if !valid_region(region) { return Err("Unknown Riseup region".into()); }
    let root = json::parse(text)?;
    let list = root.get("gateways").and_then(Json::array).ok_or("Missing Riseup gateways")?;
    let mut out = Vec::new();
    if list.len() > 64 { return Err("Unexpectedly large Riseup gateway list".into()); }
    for g in list {
        let host = g.get("host").and_then(Json::text).ok_or("Missing gateway host")?;
        if host.len() > 100 || !host.ends_with(".riseup.net") || !host.starts_with("vpn") ||
            !host.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-') {
            return Err("Unexpected Riseup gateway host".into());
        }
        let (id, label) = gateway_region(g, &root, host);
        if region != "auto" && region != id { continue; }
        let ip: Ipv4Addr = g.get("ip_address").and_then(Json::text).ok_or("Missing IPv4 gateway")?
            .parse().map_err(|_| "Invalid IPv4 gateway")?;
        if !public_ipv4(ip) { return Err("Riseup advertised a non-public gateway address".into()); }
        let transports = g.get("capabilities").and_then(|c| c.get("transport"))
            .and_then(Json::array).ok_or("Missing gateway transports")?;
        let mut ports = Vec::new();
        for t in transports {
            if t.get("type").and_then(Json::text) != Some("openvpn") { continue; }
            let protocols = t.get("protocols").and_then(Json::array).ok_or("Missing protocols")?;
            if !protocols.iter().any(|p| p.text() == Some(protocol)) { continue; }
            for p in t.get("ports").and_then(Json::array).ok_or("Missing UDP ports")? {
                let value = match p {
                    Json::String(s) => s.parse::<u16>().ok(),
                    Json::Number(n) if n.fract() == 0.0 && *n > 0.0 && *n <= 65535.0 => Some(*n as u16),
                    _ => None,
                }.filter(|p| *p > 0).ok_or("Invalid UDP port")?;
                if !ports.contains(&value) { ports.push(value); }
                if ports.len() > 16 { return Err("Too many gateway ports".into()); }
            }
        }
        // Prefer the usual OpenVPN port, followed by the other advertised ports.
        ports.sort_by_key(|p| if *p == 1194 { 0u32 } else { 1 + *p as u32 });
        if !ports.is_empty() && !out.iter().any(|g: &Gateway| g.ip == ip) {
            out.push(Gateway { host: host.into(), ip, ports, region:id , label });
        }
    }
    if out.is_empty() { return Err("No Riseup gateways advertise this protocol in the selected region.".into()); }
    Ok(out)
}
/// Windows ping prints "time=23ms" or "time<1ms" on its reply line, with
/// the word for time in the system language.
#[cfg(any(windows, test))]
fn windows_ping_ms(text: &str) -> Option<f64> {
    let line = text.lines().find(|line| line.contains("TTL="))?;
    line.split_whitespace().filter_map(|word| word.strip_suffix("ms"))
        .find_map(|word| word.rsplit(['=', '<']).next()?.parse::<f64>().ok())
        .filter(|value| value.is_finite() && *value >= 0.0)
}
#[cfg(any(unix, test))]
fn ping_ms(text: &str) -> Option<f64> {
    let line = text.lines().find(|s| s.starts_with("rtt ") || s.starts_with("round-trip "))?;
    let value: f64 = line.split('=').nth(1)?.trim().split('/').nth(1)?.parse().ok()?;
    if value.is_finite() && value >= 0.0 { Some(value) } else { None }
}
fn rank<R: Runner + Sync>(r: &R, list: Vec<Gateway>) -> Vec<(Gateway, Option<f64>)> {
    let source = crate::attempt::source();
    let mut results = std::thread::scope(|scope| {
        let jobs: Vec<_> = list.into_iter().map(|g| scope.spawn(move || {
            #[cfg(unix)]
            let measured = crate::attempt::scoped(source, || checked(r, "ping", &["-n", "-c", "1", "-W", "0.4", &g.ip.to_string()], 2)).ok().and_then(|text| ping_ms(&text));
            #[cfg(windows)]
            let measured = crate::attempt::scoped(source, || checked(r, "ping", &["-n", "1", "-w", "400", "-4", &g.ip.to_string()], 2)).ok().and_then(|text| windows_ping_ms(&text));
            (g, measured)
        })).collect();
        jobs.into_iter().filter_map(|job| job.join().ok()).collect::<Vec<_>>()
    });
    results.sort_by(|a, b| a.1.unwrap_or(f64::INFINITY).total_cmp(&b.1.unwrap_or(f64::INFINITY)));
    results
}
fn download<R: Runner>(r: &R, resource: &str) -> Result<String, String> {
    let url = crate::kill_switch::control_url(resource).ok_or("Unknown Riseup endpoint.")?;
    // The service fetches it while the kill switch blocks traffic, and over Tor
    // whenever the Tor setting is on.
    if crate::kill_switch::offline_armed() || (crate::kill_switch::available() && crate::kill_switch::tor_setup_enabled()) {
        return crate::kill_switch::fetch_https(resource).map_err(|e|format!("Riseup HTTPS {url}: {e}"));
    }
    let fetch=|| checked(r, "curl", &["--disable", "--ipv4", "--noproxy", "*", "--fail", "--silent", "--show-error",
        "--proto", "=https", "--tlsv1.2", "--connect-timeout", "5", "--max-time", "25",
        "--max-filesize", "65536", url], 28);
    match fetch() {
        Err(e) if e.contains("Resolving timed out") || e.contains("Could not resolve host")=>{
            crate::diagnostic("WARN",&format!("Riseup HTTPS {url}: DNS lookup failed; retrying once."));
            fetch()
        }
        result=>result
    }.map_err(|e|format!("Riseup HTTPS {url}: {e}"))
}
pub(crate) fn read_credential(path: &std::path::Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    fs::File::open(path).and_then(|file| file.take(65_537).read_to_end(&mut bytes))
        .map_err(|error| error.to_string())?;
    if bytes.len() > 65_536 { return Err("Riseup credential file is too large.".into()); }
    Ok(bytes)
}

pub(crate) fn credential_directory() -> std::path::PathBuf {
    crate::sys::path("/usr/local/mustela/state/riseup")
}

pub(crate) fn service_import(name: &str, pem: &str) -> Result<(),String> {
    if pem.len()>12_288 { return Err("Riseup credential file is too large.".into()); }
    let (file,validate): (&str,fn(&[u8])->Result<(),String>)=match name {
        "ca" => ("ca.pem",crate::riseup_pem::validate_ca),
        "client" => ("client.pem",crate::riseup_pem::validate_client),
        _ => return Err("Unknown Riseup credential.".into()),
    };
    let destination=credential_directory().join(file);
    if read_credential(&destination).and_then(|bytes| validate(&bytes)).is_ok() { return Ok(()); }
    validate(pem.as_bytes())?;
    user::write_private(&destination,pem.as_bytes())
}

pub(crate) fn migrate_legacy() {
    let Ok(data)=user::data_dir() else { return; };
    for (name,file) in [("ca","ca.pem"),("client","client.pem")] {
        let path=data.join("riseup").join(file);
        if !path.is_file() || path.is_symlink() { continue; }
        let result=read_credential(&path).and_then(|bytes| {
            let pem=std::str::from_utf8(&bytes).map_err(|error| error.to_string())?;
            crate::kill_switch::request(&format!("riseup-migrate {name} {pem}"))
        });
        if result.is_ok() {
            if let Err(error)=fs::remove_file(&path) {
                crate::diagnostic("WARN",&format!("Could not remove legacy Riseup credential: {error}"));
            }
        } else {
            crate::diagnostic("WARN","Kept an existing Riseup credential because the service could not migrate it.");
        }
    }
}

pub(crate) fn service_credentials() -> Result<(), String> {
    prepare_credentials(&credential_directory(), crate::kill_switch::control_get)
}

fn prepare_credentials(dir: &std::path::Path, fetch: impl Fn(&str) -> Result<String, String>) -> Result<(), String> {
    use crate::riseup_pem::{validate_ca, validate_client};
    let ca_path=dir.join("ca.pem");
    let client_path=dir.join("client.pem");
    let fresh_ca=fs::metadata(&ca_path).ok().and_then(|meta|meta.modified().ok())
        .and_then(|modified|modified.elapsed().ok()).is_some_and(|age| age<Duration::from_secs(86_400));
    if (!fresh_ca && !crate::kill_switch::armed()) ||
        read_credential(&ca_path).and_then(|bytes|validate_ca(&bytes)).is_err() {
        let ca=fetch("riseup-ca")?;
        validate_ca(ca.as_bytes())?;
        user::write_private(&ca_path,ca.as_bytes())?;
    }
    if read_credential(&client_path).and_then(|bytes|validate_client(&bytes)).is_ok() { return Ok(()); }
    let client=fetch("riseup-cert")?;
    validate_client(client.as_bytes())?;
    user::write_private(&client_path,client.as_bytes())
}

fn gateway_directory<R:Runner>(r:&R) -> Result<String,String> {
    static METADATA:Mutex<Option<(Instant,String)>>=Mutex::new(None);
    let mut cache = METADATA.lock().map_err(|_| "Riseup directory cache is unavailable.")?;
    if let Some((last, text)) = cache.as_ref() {
        if last.elapsed() < Duration::from_secs(300) { return Ok(text.clone()); }
    }
    let file=user::data_dir()?.join("riseup").join("gateways.json");
    let result=download(r,"riseup-gateways").and_then(|text| {
        gateways(&text,"auto","udp").or_else(|_|gateways(&text,"auto","tcp"))?;
        user::write_private(&file,text.as_bytes())?;
        Ok(text)
    });
    let text=match result {
        Ok(text) => text,
        Err(error) => {
            crate::attempt::check()?;
            fs::read_to_string(&file).map_err(|_|error)?
        }
    };
    *cache=Some((Instant::now(),text.clone()));
    Ok(text)
}

pub(crate) fn regions<R:Runner>(r:&R, protocol:&str) -> Result<String,String> {
    if !matches!(protocol,"udp"|"tcp") { return Err("Unknown Riseup protocol.".into()); }
    let data = gateway_directory(r)?;
    let mut entries = gateways(&data,"auto",protocol)?;
    entries.sort_by(|a,b| a.label.cmp(&b.label).then(a.region.cmp(&b.region)));
    entries.dedup_by(|a,b| a.region==b.region);
    let rows = entries.iter().map(|entry| crate::object(&[
        ("id",crate::quote(&entry.region)), ("name",crate::quote(&entry.label)),
    ])).collect::<Vec<_>>().join(",");
    Ok(crate::object(&[("ok","true".into()),("regions",format!("[{rows}]"))]))
}

fn prepare_gateways<R:Runner+Sync>(r:&R,region:&str,protocol:&str,layered:bool)->Result<Vec<(Gateway,Option<f64>)>,String> {
    static ORDER:OnceLock<Mutex<Option<Memo<Vec<(Gateway,Option<f64>)>>>>>=OnceLock::new();
    let network=network_key();
    let metadata=gateway_directory(r)?;
    let mut hash=std::collections::hash_map::DefaultHasher::new(); metadata.hash(&mut hash);
    let order_key=format!("{region}/{protocol}/{network}/{}",hash.finish());
    let order=ORDER.get_or_init(||Mutex::new(None));
    // Pinging gateways directly would show them the user's address, which a
    // layered connection hides, and would bypass Tor when the Tor setting is
    // on, so those skip ranking as the kill switch does and keep the
    // directory's order for the chosen region.
    let guarded=crate::kill_switch::armed() || layered || crate::kill_switch::tor_setup_enabled();
    let ranked=if let Some(list)=cached(order,&order_key,if guarded {900} else {120}) {list} else if guarded {
        gateways(&metadata,region,protocol)?.into_iter().map(|gateway| (gateway, None)).collect()
    } else {
        let list=rank(r,gateways(&metadata,region,protocol)?); remember(order,order_key,list.clone()); list
    };
    if ranked.is_empty() { return Err("No Riseup gateways available".into()); }
    Ok(ranked)
}

pub(crate) fn prime<R:Runner+Sync>(r:&R,region:&str,protocol:&str)->Result<(),String>{
    crate::kill_switch::request("riseup-prepare")?;
    prepare_gateways(r,region,protocol,false).map(drop)
}

fn gateway_hint(dir: &std::path::Path, region: &str, mode: &str) -> std::path::PathBuf {
    dir.join(format!("last-udp-{region}-{mode}"))
}

fn prefer_saved_gateway(endpoints: &mut [std::net::SocketAddr], saved: Option<Ipv4Addr>) {
    let Some(saved) = saved else { return; };
    if let Some(index) = endpoints.iter().position(|endpoint| {
        matches!(endpoint, std::net::SocketAddr::V4(address) if *address.ip() == saved)
    }) {
        endpoints[..=index].rotate_right(1);
    }
}

pub(crate) fn remember_gateway(uuid: &str, region: &str, protocol: &str, mode: &str) {
    if protocol != "udp" || !valid_region(region) || (mode != "default" && !crate::dns::valid_mode(mode)) {
        return;
    }
    let Some(endpoint) = crate::openvpn::connected_gateway(uuid) else { return; };
    if let Err(error) = user::data_dir().and_then(|dir| {
        user::write_private(&gateway_hint(&dir.join("riseup"), region, mode), endpoint.to_string().as_bytes())
    }) {
        crate::diagnostic("WARN", &format!("Could not save the working Riseup gateway: {error}"));
    }
}
// Quad9 refuses lookups from many Riseup exits (in tests: every Paris and
// Amsterdam gateway, never Miami or Montreal). The app remembers which
// gateways encrypted DNS worked or failed on, in the user data folder, and
// tries known-good gateways first and failed ones (and their cities) last.
// This matters most with the kill switch on, when gateways cannot be ranked.
const VERDICTS: &str = "dns-verdicts";
const BAD_FOR: u64 = 6 * 3600;
const GOOD_FOR: u64 = 30 * 86400;
static VERDICT_CACHE: Mutex<Option<Vec<(Ipv4Addr, bool, u64)>>> = Mutex::new(None);

fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) }

fn current(good: bool, when: u64, at: u64) -> bool {
    at.saturating_sub(when) < if good { GOOD_FOR } else { BAD_FOR }
}

fn parse_verdicts(text: &str, at: u64) -> Vec<(Ipv4Addr, bool, u64)> {
    text.lines().take(256).filter_map(|line| {
        let mut fields = line.split_whitespace();
        let ip = fields.next()?.parse().ok()?;
        let good = match fields.next()? { "good" => true, "bad" => false, _ => return None };
        let when = fields.next()?.parse::<u64>().ok()?;
        current(good, when, at).then_some((ip, good, when))
    }).collect()
}

fn with_verdicts<T>(change: impl FnOnce(&mut Vec<(Ipv4Addr, bool, u64)>) -> T) -> Option<T> {
    let path = user::data_dir().ok()?.join("riseup").join(VERDICTS);
    let mut cache = VERDICT_CACHE.lock().ok()?;
    let list = cache.get_or_insert_with(|| parse_verdicts(&fs::read_to_string(&path).unwrap_or_default(), now()));
    // The app runs for days in the tray, so expire verdicts here too, not only when
    // the file is first read.
    let at = now();
    list.retain(|(_, good, when)| current(*good, *when, at));
    Some(change(list))
}

/// Records whether encrypted DNS worked through this connection's gateway.
/// Returns true when a failure is recorded, so the caller tries another
/// gateway: also when this one had already failed, as every gateway may have.
pub(crate) fn record_dns(uuid: &str, worked: bool) -> bool {
    let Some(ip) = crate::openvpn::connected_gateway(uuid) else { return false; };
    with_verdicts(|list| {
        list.retain(|(known, _, _)| *known != ip);
        list.push((ip, worked, now()));
        let text: String = list.iter().map(|(ip, good, when)|
            format!("{ip} {} {when}\n", if *good { "good" } else { "bad" })).collect();
        if let Err(error) = user::data_dir().and_then(|dir| user::write_private(&dir.join("riseup").join(VERDICTS), text.as_bytes())) {
            crate::diagnostic("WARN", &format!("Could not save Riseup DNS results: {error}"));
        }
        !worked
    }).unwrap_or(false)
}

/// Orders endpoints: gateways where encrypted DNS worked, then unknown ones,
/// then others in a city where it failed, then gateways where it failed, the
/// longest ago first, so retries reach a different gateway even when every
/// gateway has failed.
fn order_by_dns(endpoints: &mut [std::net::SocketAddr], gateways: &[(Gateway, Option<f64>)], verdicts: &[(Ipv4Addr, bool, u64)]) {
    let verdict = |ip: &Ipv4Addr| verdicts.iter().find(|(known, _, _)| known == ip).map(|(_, good, _)| *good);
    let failed_at = |ip: &Ipv4Addr| verdicts.iter().find(|(known, good, _)| known == ip && !good).map_or(0, |(_, _, when)| *when);
    let cities: Vec<&str> = gateways.iter().filter(|(gateway, _)| verdict(&gateway.ip) == Some(false))
        .map(|(gateway, _)| gateway.label.as_str()).collect();
    let rank = |endpoint: &std::net::SocketAddr| {
        let std::net::SocketAddr::V4(address) = endpoint else { return (1, 0); };
        match verdict(address.ip()) {
            Some(true) => (0, 0),
            Some(false) => (3, failed_at(address.ip())),
            None if gateways.iter().any(|(gateway, _)|
                gateway.ip == *address.ip() && cities.contains(&gateway.label.as_str())) => (2, 0),
            None => (1, 0),
        }
    };
    endpoints.sort_by_key(rank);
}

pub(crate) fn connect<R: Runner + Sync>(r: &R, region: &str, protocol: &str, mode: Option<&str>, guard: bool,
    entry: Option<crate::layer::Entry>) -> Result<(String, String), String> {
    if !valid_region(region) { return Err("Unknown Riseup region".into()); }
    let _lock = user::lock()?;
    let dir = user::data_dir()?.join("riseup"); user::private_dir(&dir)?;
    let source = crate::attempt::source();
    let mut ranked=std::thread::scope(|scope| {
        let certificates=scope.spawn(||crate::attempt::scoped(source, || crate::kill_switch::request("riseup-prepare")));
        let list=prepare_gateways(r,region,protocol,entry.is_some());
        certificates.join().map_err(|_|"Credential preparation failed".to_string())??;
        list
    })?;
    crate::attempt::check()?;
    // Networks that block UDP usually also block 1194/tcp silently, so try web ports first.
    if protocol == "tcp" { for (gateway, _) in &mut ranked { gateway.ports.sort_by_key(|port| tcp_port_rank(*port)); } }
    let port_count = ranked.iter().map(|(gateway, _)| gateway.ports.len()).max().unwrap_or(0);
    let mut endpoints: Vec<_> = (0..port_count).flat_map(|index| ranked.iter()
        .filter_map(move |(gateway, _)| gateway.ports.get(index)
            .map(|port| std::net::SocketAddr::from((gateway.ip, *port))))).collect();
    if guard {
        let saved = fs::read_to_string(gateway_hint(&dir, region, mode.unwrap_or("default")))
            .ok().and_then(|value| value.parse().ok());
        prefer_saved_gateway(&mut endpoints, saved);
    }
    if mode.is_some() { with_verdicts(|verdicts| order_by_dns(&mut endpoints, &ranked, verdicts)); }
    crate::layer::open(entry, "riseup", &endpoints, guard)?;
    let remotes = endpoints.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
    let mode = mode.unwrap_or("default");
    let started = crate::layer::firewall(entry, "riseup", protocol, &endpoints, guard)
        .and_then(|()| crate::kill_switch::request(&format!("openvpn {mode} {protocol} {remotes}")));
    if let Err(error) = started {
        crate::layer::close();
        crate::kill_switch::after_disconnect()?;
        return Err(error);
    }
    let (uuid, _) = crate::openvpn::active().ok_or("OpenVPN stopped during activation.")?;
    let remote = crate::openvpn::connected_gateway(&uuid)
        .and_then(|endpoint| ranked.iter().find(|(gateway, _)| gateway.ip == endpoint)
            .map(|(gateway, _)| format!(" Connected to {} ({endpoint}).", gateway.host)))
        .unwrap_or_default();
    let remote = match entry {
        Some(entry) => format!("{remote} Riseup sees {}'s address, not yours.", entry.title()),
        None => remote,
    };
    Ok((format!("VPN activated.{remote}"), uuid))
}
fn tcp_port_rank(port: u16) -> u8 { match port { 443 => 0, 80 => 1, 53 => 2, _ => 3 } }
/// Stops the OpenVPN session, Riseup's or VPN Gate's, and any entry layer under it.
pub fn disconnect() -> Result<String, String> {
    if crate::openvpn::active().is_none() {
        if crate::layer::layered() {
            crate::kill_switch::request(if crate::masque::layered() { "masque-stop" } else { "wireguard-stop" })?;
            return Ok("Entry layer disconnected.".into());
        }
        return Err("No active OpenVPN connection.".into());
    }
    crate::kill_switch::request("openvpn-stop")?;
    Ok("OpenVPN disconnected.".into())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dns_verdicts_order_gateways() {
        let (bad, same_city, other, good) = (Ipv4Addr::new(198, 51, 100, 7), Ipv4Addr::new(198, 51, 100, 9),
            Ipv4Addr::new(198, 51, 100, 8), Ipv4Addr::new(198, 51, 100, 10));
        let verdicts = parse_verdicts(&format!("{bad} bad 25000\n{good} good 25000\njunk\n198.51.100.11 bad 1\n"), 30000);
        assert_eq!(verdicts.len(), 2);
        let gateway = |ip, label: &str| (Gateway { host: String::new(), ip, ports: vec![1194],
            region: String::new(), label: label.into() }, None);
        let gateways = [gateway(bad, "Paris"), gateway(same_city, "Paris"), gateway(other, "Amsterdam"), gateway(good, "Miami")];
        let mut endpoints: Vec<std::net::SocketAddr> = vec![
            (bad, 1194).into(), (same_city, 1194).into(), (other, 1194).into(), (good, 1194).into(), (bad, 53).into()];
        order_by_dns(&mut endpoints, &gateways, &verdicts);
        assert_eq!(endpoints, [(good, 1194).into(), (other, 1194).into(), (same_city, 1194).into(),
            (bad, 1194).into(), (bad, 53).into()]);
        // Every gateway failed: the one that failed longest ago comes first.
        let verdicts = parse_verdicts(&format!("{bad} bad 29000\n{other} bad 25000\n{good} bad 27000\n"), 30000);
        let mut endpoints: Vec<std::net::SocketAddr> = vec![(bad, 1194).into(), (other, 1194).into(), (good, 1194).into()];
        order_by_dns(&mut endpoints, &gateways[..1], &verdicts);
        assert_eq!(endpoints, [(other, 1194).into(), (good, 1194).into(), (bad, 1194).into()]);
        assert!(!current(false, 1, 1 + BAD_FOR) && current(true, 1, 1 + BAD_FOR));
    }
    fn metadata(ip: &str, proto: &str) -> String {
        format!(r#"{{"gateways":[{{"host":"vpn10-mtl.riseup.net","ip_address":"{ip}","capabilities":{{"transport":[{{"type":"openvpn","protocols":["{proto}"],"ports":["53","1194","80"]}}]}}}}]}}"#)
    }
    #[test] fn udp_gateways_are_typed_and_port_ordered() {
        let mut ports = vec![53, 1194, 80, 443];
        ports.sort_by_key(|port| tcp_port_rank(*port));
        assert_eq!(ports, [443, 80, 53, 1194]);
        let list = gateways(&metadata("199.58.83.11", "udp"), "auto", "udp").unwrap();
        assert_eq!(list[0].ports, vec![1194, 53, 80]);
        assert!(gateways(&metadata("199.58.83.11", "tcp"), "auto", "udp").is_err());
        assert!(gateways(&metadata("199.58.83.11", "udp"), "par", "udp").is_err());
    }
    #[test] fn new_provider_location_is_discovered_and_selectable() {
        let directory = metadata("199.58.83.11","udp")
            .replace("\"host\":", "\"location\":\"New City\",\"host\":");
        let entries=gateways(&directory,"auto","udp").unwrap();
        assert_eq!(entries[0].label,"New City");
        assert!(valid_region(&entries[0].region));
        assert_eq!(gateways(&directory,&entries[0].region,"udp").unwrap(), entries);
        assert!(gateways(&directory,&entries[0].region,"tcp").is_err());
    }
    #[test] fn refuses_private_addresses_and_config_injection() {
        for ip in ["127.0.0.1", "10.0.0.1", "192.168.1.1", "100.100.100.100", "1.1.1.1\nup evil"] {
            assert!(gateways(&metadata(ip, "udp"), "auto", "udp").is_err());
        }
        let bad = metadata("199.58.83.11", "udp").replace("vpn10-mtl.riseup.net", "vpn10-mtl.evil.example");
        assert!(gateways(&bad, "auto", "udp").is_err());
        assert!(!valid_region("--config"));
    }
    #[test] fn guarded_reconnect_prefers_a_saved_gateway_still_in_the_directory() {
        let mut endpoints = ["51.159.197.108:1194", "199.58.83.11:1194", "51.159.197.108:80"]
            .map(|address| address.parse().unwrap());
        let original = endpoints;
        prefer_saved_gateway(&mut endpoints, Some("199.58.83.9".parse().unwrap()));
        assert_eq!(endpoints, original);
        prefer_saved_gateway(&mut endpoints, Some("199.58.83.11".parse().unwrap()));
        assert_eq!(endpoints, [original[1], original[0], original[2]]);
    }
    #[test] fn cached_preparation_expires_and_is_scoped_to_context() {
        let cache=Mutex::new(None);
        remember(&cache,"network-a/mtl".into(),123);
        assert_eq!(cached(&cache,"network-a/mtl",120),Some(123));
        assert_eq!(cached(&cache,"network-b/mtl",120),None);
        assert_eq!(cached(&cache,"network-a/par",120),None);
        cache.lock().unwrap().as_mut().unwrap().since=Instant::now()-Duration::from_secs(121);
        assert_eq!(cached(&cache,"network-a/mtl",120),None);
    }
    #[test] fn parses_ping_average_without_inventing_measurements() {
        assert_eq!(ping_ms("rtt min/avg/max/mdev = 21.1/23.4/25.7/2.3 ms"), Some(23.4));
        assert_eq!(ping_ms("100% packet loss"), None);
        assert_eq!(windows_ping_ms("Reply from 198.51.100.7: bytes=32 time=23ms TTL=52"), Some(23.0));
        assert_eq!(windows_ping_ms("Antwort von 198.51.100.7: Bytes=32 Zeit<1ms TTL=52"), Some(1.0));
        assert_eq!(windows_ping_ms("Request timed out."), None);
    }
    // Uses the openssl command, which the Windows build does not need.
    #[cfg(unix)]
    #[test] fn client_credentials_can_use_a_different_ca_than_the_server() {
        // Real OpenSSL regression: two distinct roots and a client-only leaf.
        // No root permissions, provider calls or real credentials are involved.
        use std::os::unix::fs::DirBuilderExt;
        use std::time::{SystemTime, UNIX_EPOCH};
        struct Temporary(std::path::PathBuf);
        impl Drop for Temporary {
            fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
        }
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = Temporary(std::env::temp_dir().join(format!("mustela-certificate-test-{}-{nonce}", std::process::id())));
        fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
        let path = |name: &str| dir.0.join(name).to_str().unwrap().to_string();
        let run = |args: &[&str]| checked(&System, "openssl", args, 5).unwrap();
        for (name, subject) in [("server", "/CN=Test VPN server CA"), ("client", "/CN=Test client-only CA")] {
            run(&["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-noenc", "-days", "30", "-subj", subject,
                "-keyout", &path(&format!("{name}.key")), "-out", &path(&format!("{name}.pem")),
                "-addext", "basicConstraints=critical,CA:TRUE"]);
        }
        run(&["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-noenc", "-subj", "/CN=UNLIMITED", "-keyout", &path("leaf.key"), "-out", &path("leaf.csr")]);
        fs::write(path("leaf.ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n").unwrap();
        run(&["x509", "-req", "-in", &path("leaf.csr"), "-CA", &path("client.pem"),
            "-CAkey", &path("client.key"), "-set_serial", "1", "-days", "30",
            "-extfile", &path("leaf.ext"), "-out", &path("leaf.pem")]);
        let certificate = fs::read_to_string(path("leaf.pem")).unwrap();
        let private_key = fs::read_to_string(path("leaf.key")).unwrap();
        fs::write(path("combined.pem"), format!("{private_key}{certificate}")).unwrap();
        // Reproduce the old invalid cross-check.
        assert!(checked(&System, "openssl", &["verify", "-purpose", "sslclient", "-CAfile",
            &path("server.pem"), &path("combined.pem")], 5).is_err());
        // Demonstrate that this is a valid client certificate under its own CA.
        run(&["verify", "-purpose", "sslclient", "-CAfile", &path("client.pem"), &path("combined.pem")]);
        // Exercise the actual corrected validation function, not a copy of it.
        crate::riseup_pem::validate_client(&fs::read(path("combined.pem")).unwrap()).unwrap();
        // A reconnect checks the saved credentials without spawning a subprocess.
        let prepared=dir.0.join("prepared"); fs::create_dir(&prepared).unwrap();
        fs::copy(path("server.pem"),prepared.join("ca.pem")).unwrap();
        fs::copy(path("combined.pem"),prepared.join("client.pem")).unwrap();
        let offline = |_: &str| Err("Unexpected network request".to_owned());
        prepare_credentials(&prepared, offline).unwrap();
        fs::write(prepared.join("client.pem"), "changed").unwrap();
        assert!(prepare_credentials(&prepared, offline).is_err());
        let wrong_key = fs::read_to_string(path("server.key")).unwrap();
        fs::write(path("mismatch.pem"), format!("{wrong_key}{certificate}")).unwrap();
        assert!(crate::riseup_pem::validate_client(&fs::read(path("mismatch.pem")).unwrap()).is_err());
        run(&["x509", "-req", "-in", &path("leaf.csr"), "-CA", &path("client.pem"),
            "-CAkey", &path("client.key"), "-set_serial", "2", "-days", "1", "-out", &path("short.pem")]);
        fs::write(path("renew.pem"), format!("{private_key}{}", fs::read_to_string(path("short.pem")).unwrap())).unwrap();
        assert!(crate::riseup_pem::validate_client(&fs::read(path("renew.pem")).unwrap()).is_err());
    }
}
