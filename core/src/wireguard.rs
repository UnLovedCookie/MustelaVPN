//! Prepare provider profiles and connect them through GotaTun.
use crate::{checked, user, Runner, State};
pub(crate) use crate::wireguard_profile::{endpoints, validate, Provider};
use crate::wireguard_profile::confirms_egress;
use std::fs;
use std::io::Read;

impl Provider {
    pub(crate) fn interface(self) -> &'static str { crate::TUNNEL }

    fn service_profile(self) -> std::path::PathBuf {
        service_directory(self).join("profile.conf")
    }
}

pub(crate) const PROFILES: &str = "/run/mustela-profiles";

fn service_directory(provider: Provider) -> std::path::PathBuf {
    crate::sys::path(match provider {
        Provider::Warp => "/usr/local/mustela/state/warp-wireguard",
        Provider::Proton => "/usr/local/mustela/state/proton-wireguard",
        Provider::Windscribe => "/usr/local/mustela/state/windscribe-wireguard",
    })
}

pub(crate) fn refresh_profile_status() -> Result<(), String> {
    let status=[Provider::Warp,Provider::Proton,Provider::Windscribe].into_iter()
        .filter(|provider| provider.service_profile().is_file())
        .map(Provider::id).collect::<Vec<_>>().join("\n");
    fs::write(crate::sys::path(PROFILES), status).map_err(|error| error.to_string())
}

/// Only the service's own enrollment saves a profile: no request carries one, because another app
/// running as the user could then send the VPN's traffic to its own server.
fn save_profile(provider: Provider, config: &str) -> Result<(), String> {
    let config=validate(config)?;
    user::write_private(&provider.service_profile(),config.as_bytes())?;
    refresh_profile_status()
}

fn read_profile(path: &std::path::Path) -> Result<String,String> {
    let file=fs::File::open(path).map_err(|error| error.to_string())?;
    if !file.metadata().map_err(|error| error.to_string())?.is_file() {
        return Err("The saved WireGuard profile is not a regular file.".into());
    }
    let mut config=String::new();
    file.take(16385).read_to_string(&mut config).map_err(|_| "Cannot read WireGuard configuration")?;
    validate(&config)
}

fn profile_ready(provider: Provider) -> bool {
    crate::control::available() && fs::read_to_string(crate::sys::path(PROFILES))
        .is_ok_and(|status| status.lines().any(|id| id==provider.id()))
}

/// Enroll after the user accepts the provider's terms in the GUI.
pub(crate) fn enroll_warp<R: Runner>(r: &R) -> Result<String, String> {
    let _lock=user::lock()?;
    if profile_ready(Provider::Warp) { return Ok("Saved WARP profile is ready.".into()); }
    crate::ensure_other_vpn_idle()?;
    crate::ensure_nm_clear(r)?;
    crate::control::request("warp-enroll")?;
    Ok("Cloudflare WARP profile generated and saved in the system service.".into())
}

pub(crate) fn service_enroll_warp() -> Result<(), String> {
    crate::ensure_other_vpn_idle()?;
    if crate::sys::interface_exists(crate::TUNNEL) {
        return Err("Disconnect the current VPN before registering Cloudflare WARP.".into());
    }
    let dir=service_directory(Provider::Warp);
    if !Provider::Warp.service_profile().is_file() {
        save_warp(&dir)?;
    }
    refresh_profile_status()
}

/// Only the service writes these private files, once per new key. Reading
/// endpoints or renewing a Windscribe configuration never touches the key.
pub(crate) fn key_current(path: &std::path::Path) -> bool {
    fs::metadata(path).and_then(|m| m.modified()).ok()
        .and_then(|created| created.elapsed().ok()).is_some_and(within_day)
}

fn within_day(age: std::time::Duration) -> bool {
    age < std::time::Duration::from_secs(86_400)
}

fn save_warp(dir: &std::path::Path) -> Result<(), String> {
    let config = crate::warp::next_key(&Provider::Warp.service_profile(), || crate::warp::enroll(dir))?;
    crate::attempt::check()?;
    user::write_private(&Provider::Warp.service_profile(), config.as_bytes())?;
    let _ = fs::remove_file(dir.join("wireguard-registration.json"));
    Ok(())
}

/// Registers the next WARP keys, for WireGuard and MASQUE, once the VPN is off.
pub(crate) fn register_warp_ahead() {
    fn busy() -> bool {
        crate::sys::interface_exists(crate::TUNNEL) || crate::sys::interface_exists(crate::LAYER_TUNNEL)
            || (crate::kill_switch::armed() && !crate::kill_switch::offline_armed())
    }
    let profile = Provider::Warp.service_profile();
    let used = profile.is_file();
    if used {
        crate::warp::register_ahead(profile, false, busy, || crate::warp::enroll(&service_directory(Provider::Warp)));
    }
    // Whoever uses WARP gets a MASQUE key too: without one Automatic cannot test its speed.
    crate::warp::register_ahead(crate::sys::path(crate::connect_ip::IDENTITY), used, busy, crate::warp::enroll_masque);
}

pub(crate) fn recover_warp() -> Result<bool, String> {
    let profile = fs::read_to_string(Provider::Warp.service_profile()).map_err(|e| e.to_string())?;
    if !crate::warp::revoked(&profile) { return Ok(false); }
    crate::attempt::check()?;
    save_warp(&service_directory(Provider::Warp))?;
    Ok(true)
}

/// Enroll a Proton guest profile for `region` (a 2-letter country code, or
/// empty / "auto" for any) after the user accepts the provider's terms.
/// `transport` is "wireguard" (UDP) or "stealth" (WireGuard over TLS).
pub(crate) fn enroll_proton<R: Runner>(r: &R, region: &str, transport: &str) -> Result<String, String> {
    let region = if region.is_empty() { "auto" } else { region };
    if region != "auto" && !(region.len() == 2 && region.bytes().all(|b| b.is_ascii_lowercase())) {
        return Err("Choose a Proton region.".into());
    }
    // "<wireguard|stealth> [another]": "another" when the last server failed.
    let (transport, another) = match transport.split_once(' ') {
        Some((transport, "another")) => (transport, true),
        Some(_) => return Err("Choose a Proton protocol.".into()),
        None => (transport, false),
    };
    let transport = if transport.is_empty() { "wireguard" } else { transport };
    if !matches!(transport, "wireguard" | "stealth") { return Err("Choose a Proton protocol.".into()); }
    let _lock=user::lock()?;
    crate::ensure_other_vpn_idle()?;
    crate::ensure_nm_clear(r)?;
    crate::control::request(&format!("proton-enroll {region} {transport}{}", if another { " another" } else { "" }))?;
    Ok("Connected to Proton as a guest.".into())
}

/// Service side of `enroll_proton`: `request` is "<region> [wireguard|stealth] [another]".
pub(crate) fn service_enroll_proton(request: &str) -> Result<(), String> {
    let mut fields = request.split_ascii_whitespace();
    let region = fields.next().unwrap_or("auto");
    let stealth = match fields.next().unwrap_or("wireguard") {
        "wireguard" => false,
        "stealth" => true,
        _ => return Err("Invalid Proton protocol.".into()),
    };
    let another = match fields.next() {
        None => false,
        Some("another") => true,
        Some(_) => return Err("Invalid Proton request.".into()),
    };
    if fields.next().is_some() { return Err("Invalid Proton request.".into()); }
    crate::ensure_other_vpn_idle()?;
    if crate::sys::interface_exists(crate::TUNNEL) || crate::sys::interface_exists(crate::LAYER_TUNNEL) {
        return Err("Disconnect the current VPN before connecting to Proton.".into());
    }
    // A guest profile is short-lived, so each enrollment fetches a fresh one.
    let (config, country) = crate::proton::enroll(region,stealth,another)?;
    save_profile(Provider::Proton,&config)?;
    save_country(Provider::Proton, &country)?;
    set_stealth(Provider::Proton, stealth)?;
    refresh_profile_status()
}

/// Connect-time setup for Windscribe: a fresh WireGuard profile for the
/// saved hashed account in `region` ("auto" or a country code). `ask` is
/// `windscribe::Ask`'s words.
pub(crate) fn enroll_windscribe<R: Runner>(r: &R, region: &str, ask: &str) -> Result<String, String> {
    let region = if region.is_empty() { "auto" } else { region };
    if !crate::auto::fastest::valid_region(region) { return Err("Choose a Windscribe region.".into()); }
    crate::windscribe::Ask::parse(ask)?;
    let _lock=user::lock()?;
    crate::ensure_other_vpn_idle()?;
    crate::ensure_nm_clear(r)?;
    crate::control::read_service_data(format!("{WINDSCRIBE_ENROLL}{region} {ask}").trim_end())
}

/// The service request behind `enroll_windscribe`: "windscribe-enroll <region> <ask>".
pub(crate) const WINDSCRIBE_ENROLL: &str = "windscribe-enroll ";

/// Service side of `enroll_windscribe`.
pub(crate) fn service_enroll_windscribe(request: &str) -> Result<String, String> {
    let (region, ask) = request.split_once(' ').unwrap_or((request, ""));
    let ask = crate::windscribe::Ask::parse(ask)?;
    crate::ensure_other_vpn_idle()?;
    if crate::sys::interface_exists(crate::TUNNEL) || crate::sys::interface_exists(crate::LAYER_TUNNEL) {
        return Err("Disconnect the current VPN before connecting to Windscribe.".into());
    }
    match crate::windscribe::routed(|| crate::windscribe::enroll(region, ask))? {
        crate::windscribe::Enrollment::Profile(config, country) => {
            save_profile(Provider::Windscribe, &config)?;
            save_country(Provider::Windscribe, &country)?;
            Ok("ok".into())
        }
        // No tunnel can start until the desktop processes this response
        // and requests a profile under the new identity.
        crate::windscribe::Enrollment::Rotation(reply) => Ok(format!("data\n{reply}")),
    }
}

/// The service request behind `renew_windscribe`.
pub(crate) const WINDSCRIBE_RENEW: &str = "windscribe-renew";

/// Replaces a used-up Windscribe account and moves the running tunnel to the new one, without
/// disconnecting. Replies with the captcha instead when Windscribe asks for one first.
pub(crate) fn renew_windscribe() -> Result<String, String> {
    let reply = crate::control::read_service_data(WINDSCRIBE_RENEW)?;
    if crate::windscribe::signed_in_again(&reply).is_ok() { crate::control::request("wireguard-renew windscribe")?; }
    Ok(reply)
}

/// Makes the account and saves its profile. The tunnel itself changes with `gota::renew`.
pub(crate) fn service_renew_windscribe() -> Result<String, String> {
    if !crate::gota::active().is_some_and(|(provider, _, _)| provider == Provider::Windscribe) { return Err("Windscribe is not connected.".into()); }
    match crate::windscribe::renew()? {
        crate::windscribe::Enrollment::Profile(config, country) => {
            save_profile(Provider::Windscribe, &config)?;
            save_country(Provider::Windscribe, &country)?;
            Ok("data\n{}".into())
        }
        crate::windscribe::Enrollment::Rotation(reply) => Ok(format!("data\n{reply}")),
    }
}

/// Keeps, beside the profile, the country of the server it connects to.
fn save_country(provider: Provider, country: &str) -> Result<(), String> {
    user::write_private(&service_directory(provider).join("country"), country.as_bytes())
}

/// Marks, beside the profile, that `provider` connects through Proton Stealth.
fn stealth_marker(provider: Provider) -> std::path::PathBuf { service_directory(provider).join("transport") }

fn set_stealth(provider: Provider, stealth: bool) -> Result<(), String> {
    let marker = stealth_marker(provider);
    if stealth { user::write_private(&marker, b"stealth\n") }
    else { match fs::remove_file(&marker) { Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()), _ => Ok(()) } }
}

/// Whether `provider`'s saved profile connects through Proton Stealth
/// (WireGuard over TLS on TCP) instead of UDP. Service side.
pub(crate) fn stealth(provider: Provider) -> bool {
    provider == Provider::Proton && fs::read_to_string(stealth_marker(provider)).is_ok_and(|text| text.trim() == "stealth")
}

/// Addresses a Proton entry layer routes besides the exit servers: the local
/// agent that lifts a new guest's jail, and the connectivity check's servers.
pub(crate) const PROTON_LAYER_ROUTES: [std::net::Ipv4Addr; 6] = [
    std::net::Ipv4Addr::new(10, 2, 0, 1),
    std::net::Ipv4Addr::new(8, 8, 8, 8), std::net::Ipv4Addr::new(8, 8, 4, 4),
    std::net::Ipv4Addr::new(9, 9, 9, 9), std::net::Ipv4Addr::new(149, 112, 112, 112),
    std::net::Ipv4Addr::new(1, 0, 0, 1),
];

pub(crate) fn status(provider: Provider) -> (State, String) {
    if crate::gota::active().is_some_and(|(current, _, _)| provider == current) {
        // As an entry layer it carries another VPN, which reports the connection.
        if crate::gota::layered() { return (State::Disconnected, "In use as the entry layer of a layered VPN.".into()); }
        return if crate::tunnel_has_ipv4_route(provider.interface()) {
            (State::Connected, "WireGuard · GotaTun".into())
        } else {
            (State::Connecting, "Waiting for the WireGuard route.".into())
        };
    }
    if profile_ready(provider) {
        let ready = match provider {
            Provider::Warp => "WARP profile ready",
            Provider::Proton => "Ready to connect as a Proton guest",
            Provider::Windscribe => "Ready to connect with your Windscribe account",
        };
        (State::Disconnected, ready.into())
    } else {
        let message = match provider {
            Provider::Warp => "WARP enrollment will start on Connect.",
            Provider::Proton => "Guest connection will start on Connect.",
            Provider::Windscribe => "Windscribe connects with your hashed account on Connect.",
        };
        (State::NeedsSetup, message.into())
    }
}

pub(crate) fn verify<R: Runner>(r: &R, provider: Provider) -> Result<(), String> {
    verify_on(r, provider, provider.interface())
}

pub(crate) fn verify_on<R: Runner>(r: &R, provider: Provider, device: &str) -> Result<(), String> {
    if !crate::tunnel_has_ipv4_route(device) {
        return Err("The system IPv4 route did not switch to the WireGuard tunnel.".into());
    }
    if !ipv6_routes_via(r, device)? {
        return Err("Missing IPv6 route through the WireGuard tunnel. Check the profile and IPv6 settings.".into());
    }
    probe(r, provider, device)
}

/// A reachable HTTPS endpoint for the egress probe: a host, the addresses to
/// pin for it (so the probe does not depend on DNS), and the URL to fetch.
struct Checkpoint { host: &'static str, addresses: &'static str, url: &'static str }

/// Non-Cloudflare endpoints for the Proton egress check. Some Proton free
/// servers cut TLS to cloudflare.com while every other site loads, so the
/// Cloudflare trace is unreliable there; the probe passes if ANY of these
/// answers. Stable anycast addresses are pinned to avoid a DNS dependency.
const PROTON_CHECKPOINTS: [Checkpoint; 3] = [
    Checkpoint { host: "dns.google", addresses: "dns.google:443:8.8.8.8,8.8.4.4", url: "https://dns.google/" },
    Checkpoint { host: "dns.quad9.net", addresses: "dns.quad9.net:443:9.9.9.9,149.112.112.112", url: "https://dns.quad9.net/" },
    Checkpoint { host: "one.one.one.one", addresses: "one.one.one.one:443:1.0.0.1", url: "https://one.one.one.one/" },
];

/// Confirms the provider answers through `device`, whatever the default route.
pub(crate) fn probe<R: Runner>(r: &R, provider: Provider, device: &str) -> Result<(), String> {
    match provider {
        Provider::Warp => probe_cloudflare(r, provider, device),
        Provider::Proton => {
            // Proton jails a new guest peer until the client authenticates to
            // the per-server local agent; without this, the egress check below
            // fails on a tunnel that is otherwise up.
            let start = std::time::Instant::now();
            crate::proton::agent_signin(device, crate::proton::AGENT_CONNECT)?;
            crate::timing("Proton local-agent sign-in", start);
            // Proton's guest certificate expires within a day; keep it and the
            // sign-in renewed for the life of the tunnel.
            crate::proton::start_refresh(device);
            // Proton is verified by reaching any non-Cloudflare site through the tunnel.
            probe_reachable(device, "Proton")?;
            record_server(provider, device);
            Ok(())
        }
        Provider::Windscribe => {
            probe_reachable(device, "Windscribe")?;
            record_server(provider, device);
            Ok(())
        }
    }
}

/// WARP's probe reads Cloudflare's trace, which also reports the WARP egress
/// state and the colo used for the status line.
fn probe_cloudflare<R: Runner>(r: &R, provider: Provider, device: &str) -> Result<(), String> {
    let interface = curl_interface(device)?;
    // Windows curl (Schannel) may fetch a revocation list during the handshake,
    // which can outlast the probe's time limit for the service account. The
    // probe only checks egress; it sends nothing that needs revocation checks.
    let revocation: &[&str] = if cfg!(windows) { &["--ssl-no-revoke"] } else { &[] };
    let mut args = vec!["--disable", "--noproxy", "*", "--fail", "--silent", "--show-error"];
    args.extend_from_slice(revocation);
    args.extend_from_slice(&["--interface", &interface, "--resolve", "www.cloudflare.com:443:104.16.123.96,104.16.124.96",
        "--connect-timeout", "3", "--max-time", "4", "https://www.cloudflare.com/cdn-cgi/trace"]);
    let _ = fs::remove_file(crate::sys::path(EXIT));
    let trace = checked(r, "curl", &args, 5)?;
    if confirms_egress(provider, &trace) { let (country, center) = crate::wireguard_profile::trace_location(&trace); save_exit(device, country, center); Ok(()) }
    else { Err("Could not verify egress through the WireGuard tunnel.".into()) }
}

/// Egress check that passes when any of several non-Cloudflare sites answers
/// through `device` (the tunnel called `name` in the error). The sites are
/// tried at once and the first answer wins: a Proton server sometimes cuts one
/// site's TLS while the others load, and trying them in turn spent up to 4 s
/// on each failure. VPN Gate uses it too.
pub(crate) fn probe_reachable(device: &str, name: &str) -> Result<(), String> {
    let interface = curl_interface(device)?;
    // Proton's exit colo is not read from these sites, so clear any stale value.
    let _ = fs::remove_file(crate::sys::path(EXIT));
    let (results, answers) = std::sync::mpsc::channel();
    for point in &PROTON_CHECKPOINTS {
        let (results, interface) = (results.clone(), interface.clone());
        std::thread::spawn(move || {
            let sink = if cfg!(windows) { "NUL" } else { "/dev/null" };
            let mut args = vec!["--disable", "--noproxy", "*", "--fail", "--silent", "--show-error", "--output", sink];
            if cfg!(windows) { args.push("--ssl-no-revoke"); }
            args.extend_from_slice(&["--interface", &interface, "--resolve", point.addresses,
                "--connect-timeout", "3", "--max-time", "4", point.url]);
            let start = std::time::Instant::now();
            let result = checked(&crate::System, "curl", &args, 5);
            crate::timing(&format!("egress check via {}", point.host), start);
            let _ = results.send(result.map_err(|error| format!("{} ({error})", point.host)));
        });
    }
    drop(results);
    let mut last = String::new();
    for result in answers {
        match result { Ok(_) => return Ok(()), Err(error) => last = error }
    }
    Err(format!("Could not verify egress through the {name} tunnel. Last check: {last}"))
}

#[cfg(unix)]
fn ipv6_routes_via<R: Runner>(r: &R, device: &str) -> Result<bool, String> {
    let v6=checked(r,"ip",&["-6","route","get","2620:fe::fe"],5)?;
    Ok(v6.split_whitespace().zip(v6.split_whitespace().skip(1)).any(|pair|pair==("dev",device)))
}
#[cfg(windows)]
fn ipv6_routes_via<R: Runner>(_: &R, device: &str) -> Result<bool, String> {
    Ok(crate::sys::net::routes_via(device, "2620:fe::fe".parse().expect("fixed probe address")))
}
/// curl's --interface value that pins the probe to the tunnel.
#[cfg(unix)]
fn curl_interface(device: &str) -> Result<String, String> { Ok(format!("if!{device}")) }
/// Windows curl binds to a source address rather than an interface name.
#[cfg(windows)]
fn curl_interface(device: &str) -> Result<String, String> {
    crate::sys::net::interface_ipv4(device).map(|ip| ip.to_string()).ok_or_else(|| "The WireGuard tunnel has no IPv4 address.".into())
}
/// Where traffic leaves the tunnel: the country of the exit address and the Cloudflare data center
/// that answered the egress probe, or the country of the Proton or Windscribe server.
const EXIT: &str = "/run/mustela-exit";
fn record_server(provider: Provider, device: &str) {
    let country = fs::read_to_string(service_directory(provider).join("country")).unwrap_or_default();
    save_exit(device, country, String::new());
}
fn save_exit(device: &str, country: String, center: String) {
    let saved = |value: String| if value.is_empty() { "-".to_owned() } else { value };
    let _ = fs::write(crate::sys::path(EXIT), format!("{device} {} {}", saved(country), saved(center)));
}
/// The country code and data center recorded for `device`'s current tunnel.
pub(crate) fn exit_location(device: &str) -> Option<(String, String)> {
    let text = fs::read_to_string(crate::sys::path(EXIT)).ok()?;
    let mut fields = text.split_whitespace();
    if fields.next()? != device { return None; }
    let keep = |value: &str| if value == "-" { String::new() } else { value.to_owned() };
    Some((keep(fields.next()?), keep(fields.next()?)))
}
pub(crate) fn pinned_profile(provider: Provider, reuse_endpoint: bool) -> Result<(String,std::net::SocketAddr), String> {
    use std::net::SocketAddr;
    // Resolve the new endpoint before installing any firewall or layer rules.
    // GotaTun's second read must use the exact same registration.
    if provider == Provider::Warp && !reuse_endpoint
        && !crate::sys::interface_exists(crate::TUNNEL) && !crate::sys::interface_exists(crate::LAYER_TUNNEL) {
        let profile = fs::read_to_string(provider.service_profile()).map_err(|e| e.to_string())?;
        // Up to 1.18.1 any app of the user could save a profile here, so one the service did not register is not kept.
        let ours = crate::warp::managed(&profile);
        if !ours || !key_current(&provider.service_profile()) {
            crate::attempt::check()?;
            crate::warp::keep_old(ours, || save_warp(&service_directory(provider)))?;
        }
    }
    let config=read_profile(&provider.service_profile())?;
    let directory=service_directory(provider);
    user::private_dir(&directory)?;
    let cache = directory.join("endpoint");
    let mut pinned = String::new();
    let mut endpoint = None;
    for line in config.lines() {
        if let Some(("Endpoint", value)) = line.split_once('=').map(|(k,v)| (k.trim(), v.trim())) {
            let cached = fs::read_to_string(&cache).ok().and_then(|text| {
                let (original, address) = text.split_once('\n')?;
                (original == value).then(|| address.trim().parse::<SocketAddr>().ok()).flatten()
            });
            let address = if let Ok(address) = value.parse::<SocketAddr>() { address }
                else if reuse_endpoint { cached.ok_or("No cached address for this VPN endpoint.")? }
                else { crate::wireguard_profile::resolve(value).or_else(|error| cached.ok_or(error))? };
            user::write_private(&cache, format!("{value}\n{address}").as_bytes())?;
            pinned.push_str(&format!("Endpoint = {address}\n"));
            endpoint = Some(address);
        } else { pinned.push_str(line); pinned.push('\n'); }
    }
    let endpoint = endpoint.ok_or("Missing WireGuard endpoint")?;
    Ok((pinned,endpoint))
}

/// The addresses and ports the service may try for `provider`'s server.
pub(crate) fn service_endpoints(provider: Provider) -> Result<Vec<std::net::SocketAddr>,String> {
    service_peer(provider).map(|(endpoints, _)| endpoints)
}
/// The server addresses, and whether the profile uses Proton Stealth (TCP).
fn service_peer(provider: Provider) -> Result<(Vec<std::net::SocketAddr>, bool),String> {
    let reply=crate::control::read_service_data(&format!("wireguard-endpoint {}",provider.id()))?;
    let mut lines=reply.lines();
    let endpoint=lines.next().unwrap_or("").trim().parse().map_err(|_| "Invalid WireGuard endpoint returned by the service.")?;
    let stealth=lines.next().is_some_and(|line| line.trim()=="stealth");
    Ok((endpoints(provider,endpoint),stealth))
}
fn prepare_endpoint(provider: Provider, guard: bool) -> Result<(),String> {
    let (endpoints, stealth) = service_peer(provider)?;
    crate::kill_switch::prepare(provider.interface(),if stealth {"stealth"} else {"wireguard"},&endpoints,guard)
}
/// Connects `provider`, directly or inside an entry layer such as Warp MASQUE.
pub(crate) fn connect<R: Runner>(r: &R, provider: Provider, mode: Option<&str>, guard: bool,
    entry: Option<crate::layer::Entry>) -> Result<(String, String), String> {
    let _lock = user::lock()?;
    crate::ensure_nm_clear(r)?;
    if !crate::control::available() {
        return Err("WireGuard requires the Mustela VPN system service. Reinstall Mustela VPN.".into());
    }
    match entry {
        None => prepare_endpoint(provider,guard)?,
        Some(entry) => crate::layer::open(Some(entry), provider.id(), &service_endpoints(provider)?, guard)?,
    }
    let mode = mode.unwrap_or("default");
    if let Err(error) = crate::control::request(&format!("wireguard {} {mode}", provider.id())) {
        crate::layer::close();
        crate::kill_switch::after_disconnect()?;
        return Err(error);
    }
    let (_, uuid, _) = crate::gota::active().ok_or("WireGuard stopped during activation.")?;
    let through = entry.map(|entry| format!(" {} sees {}'s address, not yours.", provider_name(provider), entry.title())).unwrap_or_default();
    Ok((format!("GotaTun WireGuard tunnel egress verified.{through}"), uuid))
}

fn provider_name(provider: Provider) -> &'static str {
    match provider { Provider::Warp => "Cloudflare WARP", Provider::Proton => "Proton VPN", Provider::Windscribe => "Windscribe" }
}

pub(crate) fn disconnect(provider: Provider) -> Result<String, String> {
    if !crate::gota::active().is_some_and(|(current, _, _)| provider == current) {
        return Err("No active WireGuard connection for this provider.".into());
    }
    crate::control::request("wireguard-stop")?;
    Ok("WireGuard disconnected.".into())
}

#[cfg(test)]
mod tests {
    use super::{confirms_egress, endpoints, validate, within_day, Provider};

    #[test]
    fn key_rotation_is_due_at_exactly_one_day() {
        assert!(within_day(std::time::Duration::from_secs(86_399)));
        assert!(!within_day(std::time::Duration::from_secs(86_400)));
    }

    #[test]
    fn only_warp_tries_alternate_udp_ports_on_the_same_peer_ip() {
        let peer = "162.159.192.1:2408".parse::<std::net::SocketAddr>().unwrap();
        assert_eq!(endpoints(Provider::Proton, peer), [peer]);
        let warp = endpoints(Provider::Warp, peer);
        assert!(warp.iter().all(|candidate| candidate.ip() == peer.ip()));
        assert_eq!(warp.iter().map(|candidate| candidate.port()).collect::<Vec<_>>(), [2408, 500, 1701, 4500]);
    }

    #[test]
    fn proton_verification_does_not_require_cloudflare_warp() {
        let trace = "ip=192.0.2.1\nwarp=off\n";
        assert!(confirms_egress(Provider::Proton, trace));
        assert!(!confirms_egress(Provider::Warp, trace));
        assert!(!confirms_egress(Provider::Proton, "ip=invalid\n"));
    }
    #[test]
    fn profiles_reject_hooks_and_split_ipv4() {
        let base="[Interface]\nPrivateKey = dummy\nAddress = 192.0.2.4/32, 2001:db8::4/128\n[Peer]\nPublicKey = dummy\nEndpoint = example.com:2408\nAllowedIPs = 0.0.0.0/0, ::/0\n";
        assert!(validate(base).is_ok());
        assert!(validate(&base.replace("0.0.0.0/0","192.0.2.0/24")).is_err());
        assert!(validate(&base.replace("[Peer]","PostUp = unwanted\n[Peer]")).is_err());
    }
}
