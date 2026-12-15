//! Cloudflare CONNECT-IP sessions run inside the existing routing service.
#[cfg(unix)]
use crate::checked;
use crate::{dns, kill_switch, System};
use std::{fs, net::SocketAddr};

pub const DEVICE: &str = crate::TUNNEL;
pub(crate) const STATUS: &str = "/run/mustela-masque";
/// Present while MASQUE is the entry layer of another VPN, on its own adapter.
const LAYER: &str = "/run/mustela-masque-layer";
/// Asks the service for the MASQUE server's address, enrolling WARP first if needed.
pub(crate) const ENDPOINT_REQUEST: &str = "masque-endpoint";
/// The entry layer's routing table and rule priority. The priority comes
/// before the WireGuard tunnel's, so a WireGuard exit's own packets to its
/// server take the layer too.
#[cfg(unix)] const LAYER_TABLE: &str = "42426";
#[cfg(unix)] const LAYER_PRIORITY: &str = "11026";

#[cfg(all(unix, not(test)))]
mod native {
    use std::ffi::{c_char, c_void, CStr};
    extern "C" {
        fn mustela_masque_endpoint() -> *mut c_char;
        fn mustela_masque_start(fd: std::ffi::c_int, layer: std::ffi::c_int) -> *mut c_char;
        fn mustela_masque_stop();
        fn free(p: *mut c_void);
    }
    unsafe fn take(p: *mut c_char) -> Option<String> {
        if p.is_null() { return None; }
        let value = CStr::from_ptr(p).to_string_lossy().into_owned();
        free(p.cast());
        Some(value)
    }
    pub fn endpoint() -> Result<String,String> {
        unsafe { take(mustela_masque_endpoint()) }.ok_or_else(|| "Could not enroll WARP".to_owned())
    }
    pub fn start(layer: bool) -> Result<(),String> {
        unsafe { take(mustela_masque_start(crate::attempt::source(), layer.into())) }.map_or(Ok(()), Err)
    }
    pub fn stop() { unsafe { mustela_masque_stop() } }
}
/// Windows loads the same Go transport from mustela-transport.dll.
#[cfg(all(windows, not(test)))]
mod native {
    use crate::sys::transport;
    pub fn endpoint() -> Result<String,String> { transport::masque_endpoint() }
    pub fn start(layer: bool) -> Result<(),String> { transport::masque_start(crate::attempt::source(), layer) }
    pub fn stop() { transport::masque_stop() }
}
#[cfg(test)]
mod native {
    const UNAVAILABLE: &str = "No live MASQUE transport in unit tests";
    pub fn endpoint() -> Result<String,String> { Err(UNAVAILABLE.into()) }
    pub fn start(_: bool) -> Result<(),String> { Err(UNAVAILABLE.into()) }
    pub fn stop() {}
}
pub fn active() -> Option<(String,String)> {
    if !crate::sys::interface_exists(DEVICE) { return None; }
    let data=fs::read_to_string(crate::sys::path(STATUS)).ok()?;
    let (uuid,mode)=data.trim().split_once(' ')?;
    (crate::valid_uuid(uuid) && (mode=="default" || dns::valid_mode(mode))).then(||(uuid.into(),mode.into()))
}

/// True while MASQUE carries only another VPN's connection.
pub fn layered() -> bool {
    crate::sys::interface_exists(crate::LAYER_TUNNEL) && crate::sys::path(LAYER).is_file()
}

/// Routes added for the tunnel. Linux routes for a full tunnel belong to the
/// device; an entry layer adds policy rules, which are removed on stop.
#[cfg(windows)]
type Routes = crate::sys::net::Routes;
#[cfg(unix)]
type Routes = crate::gota::Routes;
static ROUTES: std::sync::Mutex<Option<Routes>> = std::sync::Mutex::new(None);

pub fn stop() -> Result<(),String> {
    let layered = fs::remove_file(crate::sys::path(LAYER)).is_ok();
    #[cfg(windows)]
    if !layered {
        if let Err(error) = crate::sys::dns::clear() { eprintln!("Mustela VPN DNS cleanup: {error}"); }
    }
    let _ = layered;
    drop(ROUTES.lock().map_err(|_| "MASQUE route state unavailable")?.take());
    native::stop();
    match fs::remove_file(crate::sys::path(STATUS)) {
        Err(e) if e.kind()!=std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(())
    }
}

/// Clears what a service that stopped during a MASQUE entry layer left behind.
pub fn recover() {
    #[cfg(unix)]
    crate::gota::remove_rules("-4", LAYER_PRIORITY);
    let _ = fs::remove_file(crate::sys::path(LAYER));
}

pub fn endpoint()->Result<SocketAddr,String>{
    crate::warp::prepare_masque()?;
    let peer = native::endpoint()?;
    if let Some(error)=peer.strip_prefix("error: "){return Err(error.into());}
    peer.parse().map_err(|_|"Invalid endpoint returned by Cloudflare".into())
}

pub fn start(mode:&str,guard:bool) -> Result<(),String> {
    if mode!="default" && !dns::valid_mode(mode) {return Err("Invalid DNS mode.".into());}
    if !guard && kill_switch::armed() {return Err("Firewall protection is active.".into());}
    if crate::gota::active().is_some() || crate::openvpn::active().is_some() {
        return Err("Disconnect the existing tunnel first.".into());
    }
    crate::ensure_nm_clear(&System)?;
    if !crate::tunnel_released(DEVICE){return Err("MASQUE interface already exists.".into());}
    let addr=endpoint()?;
    if guard { kill_switch::service_arm(DEVICE,addr)?; }
    crate::attempt::check()?;
    native::start(false)?;
    let result=(|| {
        crate::attempt::check()?;
        #[cfg(windows)]
        return windows::setup(mode,addr);
        #[cfg(unix)]
        {
        checked(&System, "ip", &["link", "set", "dev", DEVICE, "alias", "Mustela VPN MASQUE"], 4)?;
        if !crate::tunnel_has_ipv4_route(&System,DEVICE) {return Err("Missing MASQUE IPv4 route.".into());}
        let v6=checked(&System,"ip",&["-6","route","get","2620:fe::fe"],4)?;
        if !v6.split_whitespace().zip(v6.split_whitespace().skip(1)).any(|p|p==("dev",DEVICE)){
            return Err("Missing MASQUE IPv6 route.".into());
        }
        if mode=="default" {
            checked(&System,"resolvectl",&["dns",DEVICE,"1.1.1.1","2606:4700:4700::1111"],5)?;
            checked(&System,"resolvectl",&["domain",DEVICE,"~."],5)?;
        }
        let trace=checked(&System,"curl",&["--disable","--noproxy","*","--silent","--fail","--interface",&format!("if!{DEVICE}"),"--resolve","www.cloudflare.com:443:104.16.123.96","--max-time","6","https://www.cloudflare.com/cdn-cgi/trace"],8)?;
        if !trace.lines().any(|l|matches!(l,"warp=on"|"warp=plus")) { return Err("WARP egress verification failed.".into()); }
        write_status(mode)
        }
    })();
    if result.is_err(){stop()?;}
    result
}


/// `masque-layer <address,...>`: a MASQUE entry layer that carries only the
/// connection to the next VPN's servers at those addresses.
pub fn start_layer(list:&str) -> Result<(),String> {
    let addresses=crate::gota::layer_addresses(list)?;
    if crate::gota::active().is_some() || crate::openvpn::active().is_some() || active().is_some() || layered() {
        return Err("Disconnect the existing tunnel first.".into());
    }
    crate::ensure_nm_clear(&System)?;
    if !crate::tunnel_released(crate::LAYER_TUNNEL){return Err("The entry layer's adapter already exists.".into());}
    let addr=endpoint()?;
    if addresses.contains(&match addr.ip() { std::net::IpAddr::V4(ip) => ip, std::net::IpAddr::V6(_) => std::net::Ipv4Addr::UNSPECIFIED }) {
        return Err("The entry layer cannot reach its own server through itself.".into());
    }
    crate::attempt::check()?;
    native::start(true)?;
    let result=(|| {
        crate::attempt::check()?;
        #[cfg(windows)]
        let mut routes=Routes::default();
        #[cfg(windows)]
        {
            let (ipv4,ipv6)=crate::warp::masque_addresses()?;
            let networks=[ipnetwork::IpNetwork::new(ipv4.into(),32).map_err(|e|e.to_string())?,
                ipnetwork::IpNetwork::new(ipv6.into(),128).map_err(|e|e.to_string())?];
            crate::sys::net::configure(crate::LAYER_TUNNEL,1280,&networks)?;
            // An armed kill switch can now admit the adapter.
            kill_switch::refresh_tunnel()?;
            routes.tunnel_only(crate::LAYER_TUNNEL,&addresses)?;
        }
        #[cfg(unix)]
        let mut routes=Routes::with(LAYER_TABLE,LAYER_PRIORITY);
        #[cfg(unix)]
        {
            checked(&System, "ip", &["link", "set", "dev", crate::LAYER_TUNNEL, "alias", "Mustela VPN MASQUE entry layer"], 4)?;
            routes.add_layer(crate::LAYER_TUNNEL,&addresses)?;
        }
        *ROUTES.lock().map_err(|_|"MASQUE route state unavailable")?=Some(routes);
        crate::attempt::check()?;
        let probe=||crate::wireguard::probe(&System,crate::wireguard::Provider::Warp,crate::LAYER_TUNNEL);
        probe().or_else(|error| if crate::is_timeout(&error) { probe() } else { Err(error) })
            .map_err(|error| format!("WARP egress verification failed through the MASQUE entry layer: {error}"))?;
        // The layer has no status file of its own: the exit VPN reports the connection.
        fs::write(crate::sys::path(LAYER),crate::LAYER_TUNNEL).map_err(|e|e.to_string())
    })();
    if result.is_err(){stop()?;}
    else { eprintln!("Mustela VPN MASQUE entry layer verified on {}",crate::LAYER_TUNNEL); }
    result
}

fn write_status(mode:&str)->Result<(),String>{
    let uuid=crate::sys::random_uuid()?;
    fs::write(crate::sys::path(STATUS),format!("{} {mode}",uuid.trim())).map_err(|e|e.to_string())
}

/// The adapter exists once the transport has connected. The service then
/// gives it the WARP addresses, the full-tunnel routes and the resolvers,
/// as it does for WireGuard.
#[cfg(windows)]
mod windows {
    use super::{DEVICE, ROUTES};
    use std::net::{IpAddr, SocketAddr};

    pub(super) fn setup(mode:&str,endpoint:SocketAddr)->Result<(),String>{
        let (ipv4,ipv6)=crate::warp::masque_addresses()?;
        let addresses=[ipnetwork::IpNetwork::new(ipv4.into(),32).map_err(|e|e.to_string())?,
            ipnetwork::IpNetwork::new(ipv6.into(),128).map_err(|e|e.to_string())?];
        crate::sys::net::configure(DEVICE,1280,&addresses)?;
        // An armed kill switch can now admit the adapter.
        crate::kill_switch::refresh_tunnel()?;
        let mut routes=crate::sys::net::Routes::default();
        routes.tunnel_all(DEVICE,&[endpoint.ip()])?;
        *ROUTES.lock().map_err(|_|"MASQUE route state unavailable")?=Some(routes);
        if mode=="default" {
            let servers:[IpAddr;2]=["1.1.1.1".parse().unwrap(),"2606:4700:4700::1111".parse().unwrap()];
            crate::sys::dns::route_all(&servers)?;
        }
        crate::attempt::check()?;
        crate::wireguard::verify_on(&crate::System,crate::wireguard::Provider::Warp,DEVICE).inspect_err(|error|{
            eprintln!("Mustela VPN MASQUE: egress probe failed: {error}");
            eprintln!("Mustela VPN MASQUE {}",crate::sys::net::diagnose(DEVICE,"104.16.123.96".parse().unwrap()));
        }).map_err(|_|"WARP egress verification failed.".to_string())?;
        super::write_status(mode)
    }
}

