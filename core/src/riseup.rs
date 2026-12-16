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
struct Gateway { host: String, ip: Ipv4Addr, ports: Vec<u16>, region: String, label: String, country: String }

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
        let country = g.get("location").and_then(Json::text)
            .and_then(|location| root.get("locations")?.get(location)?.get("country_code")?.text())
            .filter(|code| code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()))
            .unwrap_or_default().to_ascii_lowercase();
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
            out.push(Gateway { host: host.into(), ip, ports, region:id , label, country });
        }
    }
    if out.is_empty() { return Err("No Riseup gateways advertise this protocol in the selected region.".into()); }
    Ok(out)
}
/// Orders gateways fastest first (see `crate::fastest`): each is timed with a
/// TCP handshake to its first OpenVPN TCP port, else 443, or, without
/// `probe`, ordered by distance from this computer's time zone.
fn rank(list: Vec<Gateway>, tcp: &[Gateway], probe: bool) -> Vec<(Gateway, Option<f64>)> {
    crate::fastest::order(&timing_choices(&list, tcp), probe).into_iter()
        .map(|(index, time)| (list[index].clone(), time.map(|time| time.as_secs_f64() * 1000.0))).collect()
}
fn timing_choices(list: &[Gateway], tcp: &[Gateway]) -> Vec<crate::fastest::Candidate> {
    list.iter().map(|gateway| {
        let port = tcp.iter().find(|other| other.ip == gateway.ip)
            .and_then(|other| other.ports.iter().copied().min_by_key(|port| tcp_port_rank(*port))).unwrap_or(443);
        crate::fastest::Candidate {
            place: crate::fastest::country_place(&gateway.country),
            ..crate::fastest::Candidate::new((gateway.ip, port).into(), gateway.region.clone())
        }
    }).collect()
}
/// Riseup's fastest gateway for `protocol` (udp or tcp) in `country` (a
/// lowercase ISO code, or "auto"), for Automatic: its cost (see
/// `crate::fastest::best`), the region id to connect to and a description.
pub(crate) fn fastest<R:Runner>(r:&R, country:&str, protocol:&str, probe:bool) -> Result<Option<(crate::fastest::Best,String,String)>,String> {
    if !matches!(protocol,"udp"|"tcp") { return Err("Unknown Riseup protocol.".into()); }
    let data=gateway_directory(r)?;
    let list:Vec<Gateway>=gateways(&data,"auto",protocol)?.into_iter()
        .filter(|gateway| country=="auto" || gateway.country==country).collect();
    let tcp=if protocol=="tcp" { list.clone() } else { gateways(&data,"auto","tcp").unwrap_or_default() };
    let Some(best)=crate::fastest::best(&timing_choices(&list,&tcp),probe) else { return Ok(None) };
    let gateway=&list[best.index];
    Ok(Some((best, gateway.region.clone(), format!("{} {}", gateway.ip, gateway.label))))
}
/// The countries Riseup has gateways in, as lowercase ISO codes.
pub(crate) fn countries<R:Runner>(r:&R) -> Result<Vec<String>,String> {
    let data=gateway_directory(r)?;
    let mut codes:Vec<String>=gateways(&data,"auto","udp").or_else(|_| gateways(&data,"auto","tcp"))?
        .into_iter().map(|gateway| gateway.country).filter(|code| !code.is_empty()).collect();
    codes.sort_unstable(); codes.dedup();
    Ok(codes)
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

/// Riseup's gateway directory. It changes rarely, so a copy up to a day old
/// is used at once (from memory, or saved from an earlier run) while a newer
/// one downloads in the background; downloading it took 1.3 to 3.4 s on the
/// laptop, most of a connect. Only with no usable copy does a caller wait.
fn gateway_directory<R:Runner>(r:&R) -> Result<String,String> {
    const FRESH:Duration=Duration::from_secs(300);
    const USABLE:Duration=Duration::from_secs(24*60*60);
    let file=user::data_dir()?.join("riseup").join("gateways.json");
    let mut cache = DIRECTORY.lock().map_err(|_| "Riseup directory cache is unavailable.")?;
    if cache.is_none() {
        // A saved copy from an earlier run, aged by its file time.
        let age=fs::metadata(&file).and_then(|meta| meta.modified()).ok()
            .and_then(|time| time.elapsed().ok()).unwrap_or(Duration::MAX);
        if age<USABLE {
            if let Ok(text)=fs::read_to_string(&file).map_err(|e| e.to_string())
                .and_then(|text| gateways(&text,"auto","udp").or_else(|_|gateways(&text,"auto","tcp")).map(|_| text)) {
                *cache=Some((Instant::now().checked_sub(age.max(FRESH)).unwrap_or_else(Instant::now),text));
            }
        }
    }
    if let Some((last, text)) = cache.as_ref() {
        if last.elapsed() < FRESH { return Ok(text.clone()); }
        if last.elapsed() < USABLE {
            let text=text.clone();
            drop(cache);
            refresh_directory_later();
            return Ok(text);
        }
    }
    let result=fetch_directory(r,&file);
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
static DIRECTORY:Mutex<Option<(Instant,String)>>=Mutex::new(None);
/// Downloads the directory, checks it lists gateways, and saves it.
fn fetch_directory<R:Runner>(r:&R, file:&std::path::Path) -> Result<String,String> {
    let text=download(r,"riseup-gateways")?;
    gateways(&text,"auto","udp").or_else(|_|gateways(&text,"auto","tcp"))?;
    user::write_private(file,text.as_bytes())?;
    Ok(text)
}
/// Fetches a newer directory in the background, unless one is on its way.
fn refresh_directory_later() {
    static REFRESHING:std::sync::atomic::AtomicBool=std::sync::atomic::AtomicBool::new(false);
    if REFRESHING.swap(true,std::sync::atomic::Ordering::SeqCst) { return; }
    std::thread::spawn(|| {
        let saved=user::data_dir().map(|dir| dir.join("riseup").join("gateways.json"));
        match saved.and_then(|file| fetch_directory(&crate::System,&file)) {
            Ok(text) => if let Ok(mut cache)=DIRECTORY.lock() { *cache=Some((Instant::now(),text)); },
            Err(error) => crate::diagnostic("WARN",&format!("Riseup gateway directory refresh failed: {error}")),
        }
        REFRESHING.store(false,std::sync::atomic::Ordering::SeqCst);
    });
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
    // Timing gateways directly would show them the user's address, which a
    // layered connection hides, and the kill switch blocks it, so those order
    // by geography instead. With Tor on, timing is fine: the tunnel itself
    // connects to the gateway directly, and only Mustela's own fetches use Tor.
    let probe=crate::fastest::can_probe(layered);
    let ranked=if let Some(list)=cached(order,&order_key,120).filter(|_| probe) {list} else {
        let list=gateways(&metadata,region,protocol)?;
        let tcp=if protocol=="tcp" { list.clone() } else { gateways(&metadata,region,"tcp").unwrap_or_default() };
        let list=rank(list,&tcp,probe);
        if probe { remember(order,order_key,list.clone()); }
        list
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
// Amsterdam gateway, never Miami or Montreal). The app remembers the gateways
// where encrypted DNS worked, in the user data folder, and tries them first.
// A refused gateway is never marked bad: refusals come and go, and a saved
// refusal kept gateways out long after they worked again. It only moves to
// the back while this connect retries on other gateways.
const VERDICTS: &str = "dns-verdicts";
const GOOD_FOR: u64 = 86400;
static GOOD_CACHE: Mutex<Option<Vec<(Ipv4Addr, u64)>>> = Mutex::new(None);
static TRIED: Mutex<Vec<Ipv4Addr>> = Mutex::new(Vec::new());

fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) }

fn current(when: u64, at: u64) -> bool { at.saturating_sub(when) < GOOD_FOR }

/// Reads the saved gateways where DNS worked. "bad" lines, which older
/// versions wrote, are ignored.
fn parse_verdicts(text: &str, at: u64) -> Vec<(Ipv4Addr, u64)> {
    text.lines().take(256).filter_map(|line| {
        let mut fields = line.split_whitespace();
        let ip = fields.next()?.parse().ok()?;
        if fields.next()? != "good" { return None; }
        let when = fields.next()?.parse::<u64>().ok()?;
        current(when, at).then_some((ip, when))
    }).collect()
}

fn with_good<T>(change: impl FnOnce(&mut Vec<(Ipv4Addr, u64)>) -> T) -> Option<T> {
    let path = user::data_dir().ok()?.join("riseup").join(VERDICTS);
    let mut cache = GOOD_CACHE.lock().ok()?;
    let list = cache.get_or_insert_with(|| parse_verdicts(&fs::read_to_string(&path).unwrap_or_default(), now()));
    // The desktop runs for days, so expire entries in memory as well.
    let at = now();
    list.retain(|(_, when)| current(*when, at));
    Some(change(list))
}

/// Records whether encrypted DNS worked through this connection's gateway:
/// `worked` false means the resolver refused it (rcode 5). A refusal is kept
/// only until this connect ends, so its retries move on to other gateways.
/// Returns true after a refusal, so another gateway is worth trying.
pub(crate) fn record_dns(uuid: &str, worked: bool) -> bool {
    let Some(ip) = crate::openvpn::connected_gateway(uuid) else { return false; };
    if !worked {
        if let Ok(mut tried) = TRIED.lock() { if !tried.contains(&ip) { tried.push(ip); } }
    }
    with_good(|list| {
        let known = list.iter().any(|(known, _)| *known == ip);
        list.retain(|(known, _)| *known != ip);
        if worked { list.push((ip, now())); }
        if worked || known {
            let text: String = list.iter().map(|(ip, when)| format!("{ip} good {when}\n")).collect();
            if let Err(error) = user::data_dir().and_then(|dir| user::write_private(&dir.join("riseup").join(VERDICTS), text.as_bytes())) {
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

/// Orders endpoints: gateways where encrypted DNS worked, then the rest, then
/// those refused during this connect, in the order they were refused.
fn order_by_dns(endpoints: &mut [std::net::SocketAddr], good: &[(Ipv4Addr, u64)], tried: &[Ipv4Addr]) {
    endpoints.sort_by_key(|endpoint| {
        let std::net::SocketAddr::V4(address) = endpoint else { return (1, 0); };
        if let Some(index) = tried.iter().position(|ip| ip == address.ip()) { return (2, index); }
        if good.iter().any(|(ip, _)| ip == address.ip()) { (0, 0) } else { (1, 0) }
    });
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
    if mode.is_some() {
        let tried = TRIED.lock().map(|tried| tried.clone()).unwrap_or_default();
        with_good(|good| order_by_dns(&mut endpoints, good, &tried));
    }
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
    // A session lasts until its client stops, also while OpenVPN reconnects:
    // its adapter can be gone then, so active() alone would miss it.
    if crate::openvpn::active().is_none() && crate::openvpn::provider().is_none() {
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
        let (refused, other, good, later) = (Ipv4Addr::new(198, 51, 100, 7), Ipv4Addr::new(198, 51, 100, 8),
            Ipv4Addr::new(198, 51, 100, 10), Ipv4Addr::new(198, 51, 100, 11));
        // "bad" lines from older versions, and expired entries, are ignored.
        let verdicts = parse_verdicts(&format!("{refused} bad 25000\n{good} good 25000\njunk\n198.51.100.12 good 1\n"), 86400 + 2);
        assert_eq!(verdicts, [(good, 25000)]);
        let mut endpoints: Vec<std::net::SocketAddr> = vec![
            (refused, 1194).into(), (later, 1194).into(), (other, 1194).into(), (good, 1194).into(), (refused, 53).into()];
        order_by_dns(&mut endpoints, &verdicts, &[later, refused]);
        assert_eq!(endpoints, [(good, 1194).into(), (other, 1194).into(), (later, 1194).into(),
            (refused, 1194).into(), (refused, 53).into()]);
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
