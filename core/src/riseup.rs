//! Riseup gateway discovery and OpenVPN credentials.
use crate::{checked, user, Runner, State};
use crate::riseup_directory::{gateways, order_by_dns, parse_verdicts, prefer_saved_gateway, tcp_port_rank, Gateway};
pub use crate::riseup_directory::valid_region;
pub(crate) use crate::riseup_directory::public_ipv4;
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
pub(crate) fn status<R: Runner>(r: &R) -> Result<(State, String), String> {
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
    if crate::kill_switch::offline_armed() {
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

fn prepare_gateways<R:Runner+Sync>(r:&R,region:&str,protocol:&str)->Result<Vec<(Gateway,Option<f64>)>,String> {
    static ORDER:OnceLock<Mutex<Option<Memo<Vec<(Gateway,Option<f64>)>>>>>=OnceLock::new();
    let network=network_key();
    let metadata=gateway_directory(r)?;
    let mut hash=std::collections::hash_map::DefaultHasher::new(); metadata.hash(&mut hash);
    let order_key=format!("{region}/{protocol}/{network}/{}",hash.finish());
    let order=ORDER.get_or_init(||Mutex::new(None));
    let guarded=crate::kill_switch::armed();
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
    prepare_gateways(r,region,protocol).map(drop)
}

fn gateway_hint(dir: &std::path::Path, region: &str, mode: &str) -> std::path::PathBuf {
    dir.join(format!("last-udp-{region}-{mode}"))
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
static VERDICT_CACHE: Mutex<Option<Vec<(Ipv4Addr, bool, u64)>>> = Mutex::new(None);

fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) }


fn with_verdicts<T>(change: impl FnOnce(&mut Vec<(Ipv4Addr, bool, u64)>) -> T) -> Option<T> {
    let path = user::data_dir().ok()?.join("riseup").join(VERDICTS);
    let mut cache = VERDICT_CACHE.lock().ok()?;
    let list = cache.get_or_insert_with(|| parse_verdicts(&fs::read_to_string(&path).unwrap_or_default(), now()));
    Some(change(list))
}

/// Records whether encrypted DNS worked through this connection's gateway.
/// Returns true when a failure is newly recorded.
pub(crate) fn record_dns(uuid: &str, worked: bool) -> bool {
    let Some(ip) = crate::openvpn::connected_gateway(uuid) else { return false; };
    with_verdicts(|list| {
        let fresh = !list.iter().any(|(known, good, _)| *known == ip && *good == worked);
        list.retain(|(known, _, _)| *known != ip);
        list.push((ip, worked, now()));
        let text: String = list.iter().map(|(ip, good, when)|
            format!("{ip} {} {when}\n", if *good { "good" } else { "bad" })).collect();
        if let Err(error) = user::data_dir().and_then(|dir| user::write_private(&dir.join("riseup").join(VERDICTS), text.as_bytes())) {
            crate::diagnostic("WARN", &format!("Could not save Riseup DNS results: {error}"));
        }
        fresh && !worked
    }).unwrap_or(false)
}

pub fn connect<R: Runner + Sync>(r: &R, region: &str, protocol: &str, mode: Option<&str>, guard: bool) -> Result<(String, String), String> {
    if !valid_region(region) { return Err("Unknown Riseup region".into()); }
    let _lock = user::lock()?;
    let dir = user::data_dir()?.join("riseup"); user::private_dir(&dir)?;
    let source = crate::attempt::source();
    let mut ranked=std::thread::scope(|scope| {
        let certificates=scope.spawn(||crate::attempt::scoped(source, || crate::kill_switch::request("riseup-prepare")));
        let list=prepare_gateways(r,region,protocol);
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
    crate::kill_switch::prepare(IFACE, protocol, &endpoints, guard)?;
    let remotes = endpoints.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
    let mode = mode.unwrap_or("default");
    if let Err(error) = crate::kill_switch::request(&format!("openvpn {mode} {protocol} {remotes}")) {
        crate::kill_switch::after_disconnect()?;
        return Err(error);
    }
    let (uuid, _) = crate::openvpn::active().ok_or("OpenVPN stopped during activation.")?;
    let remote = crate::openvpn::connected_gateway(&uuid)
        .and_then(|endpoint| ranked.iter().find(|(gateway, _)| gateway.ip == endpoint)
            .map(|(gateway, _)| format!(" Connected to {} ({endpoint}).", gateway.host)))
        .unwrap_or_default();
    Ok((format!("VPN activated.{remote}"), uuid))
}
pub fn disconnect() -> Result<String, String> {
    if crate::openvpn::active().is_none() { return Err("No active Riseup connection.".into()); }
    crate::kill_switch::request("openvpn-stop")?;
    Ok("Riseup OpenVPN disconnected.".into())
}
#[cfg(test)]
mod tests {
    use super::*;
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
