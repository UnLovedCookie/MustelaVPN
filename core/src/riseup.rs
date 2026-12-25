//! Riseup gateway discovery and OpenVPN credentials.
use crate::{checked, user, Runner, State};
use crate::riseup_servers::directory::*;
pub use crate::riseup_servers::directory::valid_region;
pub(crate) use crate::riseup_servers::directory::public_ipv4;
use std::fs;
use std::net::Ipv4Addr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use std::hash::{Hash, Hasher};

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
    if crate::openvpn::provider().as_deref() == Some("vpngate") { return Ok((State::Disconnected,"Ready".into())); }
    if let Some((uuid, _)) = crate::openvpn::active() {
        if crate::ipv6::confirmed(&uuid) && crate::tunnel_has_ipv4_route(IFACE) {
            return Ok((State::Connected,offload(r)));
        }
        return Ok((State::Connecting,"Waiting for the OpenVPN route.".into()));
    }
    Ok((State::Disconnected,"Ready".into()))
}
/// The directory's name for the connected gateway's location, such as "Paris".
pub(crate) fn location() -> Option<(String,String)> {
    static CACHE:Mutex<Option<(String,(String,String))>>=Mutex::new(None);
    let (uuid,_)=crate::openvpn::active()?;
    if crate::openvpn::provider().as_deref()!=Some("riseup") { return None; }
    let mut cache=CACHE.lock().ok()?;
    if let Some((key,place))=cache.as_ref() { if *key==uuid { return Some(place.clone()); } }
    let place=crate::riseup_servers::state::location(crate::openvpn::connected_gateway(&uuid)?)?;
    *cache=Some((uuid,place.clone()));
    Some(place)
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
use crate::riseup_servers::state::rank;
/// Riseup's fastest gateway for `protocol` (udp or tcp) in `country` (a
/// lowercase ISO code, or "auto"), for Automatic: its cost (see
/// `crate::auto::fastest::best`), the region id to connect to and a description.
/// Also returns the gateway's first OpenVPN address for `protocol`, which
/// Automatic times over UDP (see `crate::auto::udp_probe`).
pub(crate) fn fastest(country:&str, protocol:&str, probe:bool)
    -> Result<Option<(crate::auto::fastest::Best,String,String,std::net::SocketAddr)>,String> {
    crate::riseup_servers::state::fastest(&gateway_directory(&crate::System)?, country, protocol, probe)
}
/// The countries Riseup has gateways in, as lowercase ISO codes.
pub(crate) fn countries() -> Result<Vec<String>,String> { crate::riseup_servers::state::countries(&gateway_directory(&crate::System)?) }
fn download<R: Runner>(r: &R, resource: &str) -> Result<String, String> {
    let url = crate::control_http::control_url(resource).ok_or("Unknown Riseup endpoint.")?;
    // The service fetches it while the kill switch blocks traffic, and over Tor
    // whenever the Tor setting is on.
    if crate::kill_switch::offline_armed() || (crate::control::available() && crate::kill_switch::tor_setup_enabled()) {
        return crate::control::fetch_https(resource).map_err(|e|format!("Riseup HTTPS {url}: {e}"));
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
pub(crate) fn credential_directory() -> std::path::PathBuf {
    crate::sys::path("/usr/local/mustela/state/riseup")
}

/// Fetches or renews the certificates when needed, in the service. Returns their directory.
pub(crate) fn prepare_credentials() -> Result<std::path::PathBuf, String> {
    let dir = credential_directory();
    crate::riseup_servers::state::prepare_credentials(&dir, crate::control_http::control_get)?;
    Ok(dir)
}

/// Riseup's gateway directory (riseup_servers/state.rs), downloaded with `r`.
fn gateway_directory<R:Runner>(r:&R) -> Result<String,String> {
    crate::riseup_servers::state::directory(&|| download(r,"riseup-gateways"), || download(&crate::System,"riseup-gateways"))
}

pub(crate) fn regions<R:Runner>(r:&R, protocol:&str) -> Result<String,String> {
    if !matches!(protocol,"udp"|"tcp") { return Err("Unknown Riseup protocol.".into()); }
    crate::riseup_servers::state::regions(&gateway_directory(r)?, protocol)
}

/// Gateways in connect order, each with its measured round trip.
type Ranked=Vec<(Gateway,Option<f64>)>;

fn prepare_gateways<R:Runner+Sync>(r:&R,region:&str,protocol:&str,layered:bool)->Result<Ranked,String> {
    static ORDER:OnceLock<Mutex<Option<Memo<Ranked>>>>=OnceLock::new();
    let network=network_key();
    let metadata=gateway_directory(r)?;
    let mut hash=std::collections::hash_map::DefaultHasher::new(); metadata.hash(&mut hash);
    let order_key=format!("{region}/{protocol}/{network}/{}",hash.finish());
    let order=ORDER.get_or_init(||Mutex::new(None));
    // Timing gateways directly would show them the user's address, which a
    // layered connection hides, and the kill switch blocks it, so those order
    // by geography instead. With Tor on, timing is fine: the tunnel itself
    // connects to the gateway directly, and only Mustela's own fetches use Tor.
    let probe=crate::auto::fastest::can_probe(layered);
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

pub(crate) fn remember_gateway(uuid: &str, region: &str, protocol: &str, mode: &str) {
    let Some(endpoint) = crate::openvpn::connected_gateway(uuid) else { return; };
    crate::riseup_servers::state::remember_gateway(endpoint, region, protocol, mode);
}

/// Records whether encrypted DNS worked through this connection's gateway
/// (riseup_servers/state.rs). Returns true after a refusal, so another gateway is
/// worth trying.
pub(crate) fn record_dns(uuid: &str, worked: bool) -> bool {
    let Some(ip) = crate::openvpn::connected_gateway(uuid) else { return false; };
    crate::riseup_servers::state::record_dns(ip, worked)
}

pub(crate) use crate::riseup_servers::state::forget_tried;

pub(crate) fn connect<R: Runner + Sync>(r: &R, region: &str, protocol: &str, mode: Option<&str>, guard: bool,
    entry: Option<crate::layer::Entry>) -> Result<(String, String), String> {
    if !valid_region(region) { return Err("Unknown Riseup region".into()); }
    let _lock = user::lock()?;
    let source = crate::attempt::source();
    let mut ranked=std::thread::scope(|scope| {
        let certificates=scope.spawn(||crate::attempt::scoped(source, || crate::control::request("riseup-prepare")));
        let list=prepare_gateways(r,region,protocol,entry.is_some());
        certificates.join().map_err(|_|"Credential preparation failed".to_string())??;
        list
    })?;
    crate::attempt::check()?;
    let endpoints = crate::riseup_servers::state::endpoints(&mut ranked, region, protocol, mode.unwrap_or("default"), guard);
    crate::layer::open(entry, "riseup", &endpoints, guard)?;
    let remotes = endpoints.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
    let mode = mode.unwrap_or("default");
    let started = crate::layer::firewall(entry, "riseup", protocol, &endpoints, guard)
        .and_then(|()| crate::control::request(&format!("openvpn {mode} {protocol} {remotes}")));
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
/// Stops the OpenVPN session, Riseup's or VPN Gate's, and any entry layer under it.
pub fn disconnect() -> Result<String, String> {
    // A session lasts until its client stops, also while OpenVPN reconnects:
    // its adapter can be gone then, so active() alone would miss it.
    if crate::openvpn::active().is_none() && crate::openvpn::provider().is_none() {
        if crate::layer::layered() {
            crate::control::request(if crate::masque::layered() { "masque-stop" } else { "wireguard-stop" })?;
            return Ok("Entry layer disconnected.".into());
        }
        return Err("No active OpenVPN connection.".into());
    }
    crate::control::request("openvpn-stop")?;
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
        assert_eq!(ports, [443, 53, 80, 1194]);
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
        let openssl = |args: &[&str]| std::process::Command::new("openssl").args(args).output().unwrap().status.success();
        let run = |args: &[&str]| assert!(openssl(args), "openssl {args:?} failed");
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
        assert!(!openssl(&["verify", "-purpose", "sslclient", "-CAfile", &path("server.pem"), &path("combined.pem")]));
        // Demonstrate that this is a valid client certificate under its own CA.
        run(&["verify", "-purpose", "sslclient", "-CAfile", &path("client.pem"), &path("combined.pem")]);
        // Exercise the actual corrected validation function, not a copy of it.
        crate::riseup_servers::pem::validate_client(&fs::read(path("combined.pem")).unwrap()).unwrap();
        // A reconnect checks the saved credentials without spawning a subprocess.
        let prepared=dir.0.join("prepared"); fs::create_dir(&prepared).unwrap();
        fs::copy(path("server.pem"),prepared.join("ca.pem")).unwrap();
        fs::copy(path("combined.pem"),prepared.join("client.pem")).unwrap();
        let offline = |_: &str| Err("Unexpected network request".to_owned());
        crate::riseup_servers::state::prepare_credentials(&prepared, offline).unwrap();
        // A day-old certificate is used at once, however slow or blocked its renewal is.
        let slow = |_: &str| { std::thread::sleep(std::time::Duration::from_secs(3)); Err("Blocked".to_owned()) };
        fs::File::options().write(true).open(prepared.join("client.pem")).unwrap()
            .set_modified(SystemTime::now() - std::time::Duration::from_secs(90_000)).unwrap();
        let started = std::time::Instant::now();
        crate::riseup_servers::state::prepare_credentials(&prepared, slow).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        fs::write(prepared.join("client.pem"), "changed").unwrap();
        assert!(crate::riseup_servers::state::prepare_credentials(&prepared, offline).is_err());
        let wrong_key = fs::read_to_string(path("server.key")).unwrap();
        fs::write(path("mismatch.pem"), format!("{wrong_key}{certificate}")).unwrap();
        assert!(crate::riseup_servers::pem::validate_client(&fs::read(path("mismatch.pem")).unwrap()).is_err());
        run(&["x509", "-req", "-in", &path("leaf.csr"), "-CA", &path("client.pem"),
            "-CAkey", &path("client.key"), "-set_serial", "2", "-days", "1", "-out", &path("short.pem")]);
        fs::write(path("renew.pem"), format!("{private_key}{}", fs::read_to_string(path("short.pem")).unwrap())).unwrap();
        assert!(crate::riseup_servers::pem::validate_client(&fs::read(path("renew.pem")).unwrap()).is_err());
    }
}
