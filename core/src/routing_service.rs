//! Privileged control plane. It accepts only active Mustela VPN profile metadata.
#[cfg(unix)]
use crate::checked;
use crate::{dns, ipv6, kill_switch, System};
use std::{fs, sync::atomic::{AtomicBool, Ordering}, thread, time::{Duration, Instant}};

pub const STATUS: &str = "/run/mustela-dns-status";
#[cfg(unix)]
const OVERRIDE: &str = "/run/systemd/resolved.conf.d/zzzz-mustela-service.conf";
#[cfg(unix)]
const CONFIG: &str = "# Mustela VPN DNS service\n[Resolve]\nDNS=\nDNS=127.0.0.2:5053\nDomains=\nDomains=~.\nDNSOverTLS=no\nCache=yes\nCacheFromLocalhost=yes\n";
pub const VERSION: &str = "/run/mustela-dns-version";
/// The last DNS setup failure: connection id, mode, message.
pub const DNS_ERROR: &str = "/run/mustela-dns-error";
static RESOLVER_UPDATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// Set when a request may have started or stopped a tunnel, so the service
/// loop applies DNS at once instead of on its next poll.
static CHANGED: (std::sync::Mutex<bool>, std::sync::Condvar) = (std::sync::Mutex::new(false), std::sync::Condvar::new());
pub(crate) fn notify_change() {
    let (changed, wake) = &CHANGED;
    if let Ok(mut changed) = changed.lock() { *changed = true; wake.notify_all(); }
}
fn wait_for_change(limit: Duration) {
    let (changed, wake) = &CHANGED;
    let Ok(guard) = changed.lock() else { thread::sleep(limit); return; };
    if let Ok((mut guard, _)) = wake.wait_timeout_while(guard, limit, |changed| !*changed) { *guard = false; }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Selection { uuid: String, device: &'static str, mode: String }

fn selected(r: &System) -> Option<Selection> {
    // An entry layer carries only the next VPN, whose session owns DNS.
    let wireguard = crate::gota::active().filter(|_| !crate::gota::layered()).map(|(provider, uuid, mode)| {
        Selection { uuid, mode, device: provider.interface() }
    });
    wireguard.or_else(|| crate::masque::active().map(|(uuid, mode)| {
        Selection { uuid, mode, device: crate::masque::DEVICE }
    })).or_else(|| crate::openvpn::active().map(|(uuid, mode)| {
        Selection { uuid, mode, device: crate::riseup::IFACE }
    })).filter(|choice| choice.mode != "default" && crate::tunnel_has_ipv4_route(r, choice.device))
}
#[cfg(unix)]
fn reload(r:&System) -> Result<(),String> {
    static HUP: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let hup=*HUP.get_or_init(|| checked(r,"systemctl",&["--version"],5).ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<u32>().ok())
        .is_some_and(|version| version >= 256));
    if hup {
        checked(r,"systemctl",&["kill","--signal=HUP","--kill-whom=main","systemd-resolved"],10)?;
    } else {
        checked(r,"systemctl",&["restart","systemd-resolved"],20)?;
    }
    Ok(())
}
#[cfg(unix)]
pub fn cleanup() -> Result<(),String> {
    let _update = RESOLVER_UPDATE.lock().map_err(|_| "DNS update lock failed")?;
    let _ = fs::remove_file(crate::sys::path(STATUS));
    let removed = match fs::read_to_string(OVERRIDE) {
        Ok(config) if config == CONFIG => {
            fs::remove_file(OVERRIDE).map_err(|error| error.to_string())?;
            true
        }
        Ok(_) => return Err("The Mustela VPN runtime DNS override differs from the service configuration.".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.to_string()),
    };
    // Wait for the asynchronous HUP to reach resolved before shutting down
    // the local listener or starting a provider registration.
    let restored = || -> Result<bool, String> {
        let servers = checked(&System, "resolvectl", &["dns"], 4)?;
        let domains = checked(&System, "resolvectl", &["domain"], 4)?;
        Ok(global_restored(&servers, &domains))
    };
    if !removed {
        // The file may be gone after a crash but still applied in resolved.
        if restored().unwrap_or(true) { return Ok(()); }
    }
    if reload(&System).is_ok() {
        // resolved applies a HUP within tens of milliseconds, so check often.
        for _ in 0..36 {
            match restored() {
                Ok(true) => return Ok(()),
                Ok(false) => {},
                Err(_) => break,
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
    checked(&System, "systemctl", &["restart", "systemd-resolved"], 20)?;
    if restored()? { Ok(()) }
    else { Err("systemd-resolved still points to the Mustela VPN listener after cleanup.".into()) }
}
/// Whether resolved's global scope no longer carries the override: neither
/// the forwarder as a server nor a catch-all domain left with no server.
/// A HUP can drop the override's DNS= but keep its Domains=~., which sends
/// every lookup to the fallback servers alone and hides captive portals.
#[cfg(any(unix, test))]
fn global_restored(servers: &str, domains: &str) -> bool {
    let global = |output: &str| output.lines()
        .find_map(|line| line.strip_prefix("Global:"))
        .map(|value| value.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
        .unwrap_or_default();
    let servers = global(servers);
    if servers.iter().any(|server| server == dns::ADDRESS) { return false; }
    !(servers.is_empty() && global(domains).iter().any(|domain| domain == "~."))
}
#[cfg(any(unix, test))]
fn catch_all_links(domains: &str, owned_device: &str) -> Result<bool, String> {
    let mut owned = false;
    for line in domains.lines().filter(|line| line.starts_with("Link ")) {
        let Some((link, domains)) = line.split_once(": ") else { continue; };
        if !domains.split_whitespace().any(|domain| domain == "~.") { continue; }
        let interface = link.rsplit_once(" (").and_then(|(_, name)| name.strip_suffix(')'));
        if interface != Some(owned_device) {
            return Err(format!("{link} owns a competing catch-all DNS domain (~.)."));
        }
        owned = true;
    }
    Ok(owned)
}

fn publish_status(choice: &Selection, upstream: dns::UpstreamStatus) -> Result<(), String> {
    let mut status = format!("{}\n{}\n", choice.uuid, choice.mode);
    if let Some(winner) = upstream.resolver {
        status.push_str(winner);
        status.push('\n');
    }
    status.push_str(&format!("protocol={}\n", upstream.protocol));

    // A desktop poll must see either the old status or the complete new one.
    let path = crate::sys::path(STATUS);
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, status).and_then(|()| fs::rename(temporary, path))
        .map_err(|error| error.to_string())
}

#[cfg(unix)]
fn activate(r:&System, choice:&Selection, resolver:&dns::Forwarder) -> Result<dns::UpstreamStatus, String> {
    catch_all_links(&checked(r, "resolvectl", &["domain"], 5)?, choice.device)?;
    let result=(|| {
        let upstream = resolver.select(choice.device, &choice.mode)?;
        let _update = RESOLVER_UPDATE.lock().map_err(|_| "DNS update lock failed")?;
        if selected(r).as_ref() != Some(choice) {
            return Err("The VPN changed during DNS setup.".into());
        }
        // The dedicated tunnel link is ours. Clear its automatic DNS scope
        // before publishing the loopback forwarder as the sole catch-all.
        if catch_all_links(&checked(r, "resolvectl", &["domain"], 5)?, choice.device)? {
            checked(r, "resolvectl", &["revert", choice.device], 5)?;
            if catch_all_links(&checked(r, "resolvectl", &["domain"], 5)?, choice.device)? {
                return Err("The tunnel's automatic DNS routing domain could not be cleared.".into());
            }
        }
        fs::create_dir_all("/run/systemd/resolved.conf.d").map_err(|e|e.to_string())?;
        if let Ok(existing)=fs::read_to_string(OVERRIDE) {
            if existing!=CONFIG {return Err("The runtime DNS override already exists with different contents.".into());}
        }
        fs::write(OVERRIDE,CONFIG).map_err(|e|e.to_string())?;
        reload(r)?;
        for _ in 0..50 {
            let current=checked(r,"resolvectl",&["dns"],5)?;
            if current.lines().any(|line|line.strip_prefix("Global:").is_some_and(|v|v.trim()==dns::ADDRESS)) {
                publish_status(choice, upstream)?;
                return Ok(upstream);
            }
            thread::sleep(Duration::from_millis(20));
        }
        Err("systemd-resolved did not apply the service DNS listener.".into())
    })();
    if result.is_err() {
        let _=cleanup();
        resolver.clear();
    }
    result
}

/// The forwarder's address as the Windows DNS client sees it.
#[cfg(windows)]
fn forwarder_ip() -> std::net::IpAddr { dns::ADDRESS.parse::<std::net::SocketAddr>().expect("fixed forwarder address").ip() }

#[cfg(windows)]
pub fn cleanup() -> Result<(),String> {
    let _update = RESOLVER_UPDATE.lock().map_err(|_| "DNS update lock failed")?;
    let _ = fs::remove_file(crate::sys::path(STATUS));
    // The tunnel's own servers belong to the tunnel and are removed when it
    // stops; only the forwarder is ours here.
    let forwarder = forwarder_ip().to_string();
    if crate::sys::dns::routed_servers()?.iter().any(|server| *server == forwarder) {
        crate::sys::dns::clear()?;
    }
    Ok(())
}

#[cfg(windows)]
fn activate(r:&System, choice:&Selection, resolver:&dns::Forwarder) -> Result<dns::UpstreamStatus, String> {
    let result=(|| {
        let upstream = resolver.select(choice.device, &choice.mode)?;
        let _update = RESOLVER_UPDATE.lock().map_err(|_| "DNS update lock failed")?;
        if selected(r).as_ref() != Some(choice) {
            return Err("The VPN changed during DNS setup.".into());
        }
        crate::sys::dns::route_all(&[forwarder_ip()])?;
        publish_status(choice, upstream)?;
        Ok(upstream)
    })();
    if result.is_err() {
        let _=cleanup();
        resolver.clear();
    }
    result
}

fn stop_tunnels() -> Result<(), String> {
    let wireguard = crate::gota::stop();
    let openvpn = crate::openvpn::stop();
    let masque = crate::masque::stop();
    wireguard.and(openvpn).and(masque)
}

/// Wintun removes an adapter when the process that created it exits.
#[cfg(windows)]
pub(crate) fn remove_orphan_link(_: &str) -> Result<(), String> { Ok(()) }

#[cfg(unix)]
pub(crate) fn remove_orphan_link(name: &str) -> Result<(), String> {
    if !crate::sys::interface_exists(name) { return Ok(()); }
    let info = checked(&System, "ip", &["-details", "-json", "link", "show", "dev", name], 4)?;
    let link = crate::json::parse(&info)?;
    let kind = link.array().and_then(|links| links.first())
        .and_then(|link| link.get("linkinfo")).and_then(|detail| detail.get("info_kind"))
        .and_then(crate::json::Json::text);
    let args: &[&str] = match kind {
        Some("tun") => &["tuntap", "delete", "dev", name, "mode", "tun"],
        Some("ovpn" | "ovpn-dco") => &["link", "delete", "dev", name],
        _ => return Err(format!("Interface {name} has an unrecognized link type.")),
    };
    checked(&System, "ip", args, 4).map(|_| ())
}

pub fn recover_network() -> Result<(), String> {
    crate::gota::recover();
    crate::masque::recover();
    #[cfg(windows)]
    if let Err(error) = crate::sys::dns::remove_old_rule() { eprintln!("Mustela VPN DNS policy cleanup: {error}"); }
    let links = remove_orphan_link(crate::TUNNEL).and(remove_orphan_link(crate::LAYER_TUNNEL));
    let tunnels = stop_tunnels();
    let dns = cleanup();
    let firewall = kill_switch::restore();
    links.and(tunnels).and(dns).and(firewall)
}

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_:i32) {STOP.store(true,Ordering::Relaxed);}
/// Asks the service loop to finish, as SIGTERM does on Linux.
#[cfg_attr(unix, allow(dead_code))]
pub fn request_stop() { STOP.store(true,Ordering::Relaxed); notify_change(); }

pub fn serve() -> Result<(),String> {
    crate::sys::install_stop_handler(stop)?;
    #[cfg(windows)]
    crate::sys::secure_state_dirs()?;
    let r=System;
    // Windows: a leftover from a crash must not keep the service from starting.
    #[cfg(windows)]
    {
        if let Err(error) = recover_network() { eprintln!("Mustela VPN network recovery at startup: {error}"); }
        // A service that exited with its tunnel up, as during an upgrade,
        // can leave its adapter behind for a long time, and the first
        // connect would find the name taken. No tunnel runs yet, so any
        // Wintun adapter with the tunnel's name is stale.
        // Wintun renames a stale adapter aside when a tunnel needs its name.
        let names = [crate::TUNNEL, crate::LAYER_TUNNEL].into_iter().flat_map(|tunnel|
            std::iter::once(tunnel.to_owned()).chain((1..=3).map(move |n| format!("{tunnel} {n}"))));
        for name in names {
            match crate::sys::remove_stale_tunnel(&name) {
                Ok(true) => eprintln!("Mustela VPN: removed stale adapter {name} at startup"),
                Ok(false) => {}
                Err(error) => eprintln!("Mustela VPN stale adapter cleanup at startup ({name}): {error}"),
            }
        }
    }
    #[cfg(unix)]
    recover_network()?;
    let mut resolver: Option<dns::Forwarder> = None;
    crate::wireguard::refresh_profile_status()?;
    let firewall=crate::control::start(&STOP)?;
    fs::write(crate::sys::path(VERSION),env!("CARGO_PKG_VERSION")).map_err(|e|e.to_string())?;
    let result=(|| {
        let mut active: Option<Selection>=None;
        let mut published = None;
        let mut reselected: Option<Instant> = None;
        let mut previous_error=String::new();
        let mut reported_queries=0;
        let mut last_report=Instant::now();
        while !STOP.load(Ordering::Relaxed) {
            crate::openvpn::reap()?;
            let requested=selected(&r);
            if active!=requested {
                if let Err(error) = cleanup() {
                    if cfg!(unix) { return Err(error); }
                    // Windows: stopping here would leave the app without its
                    // service, so keep running and try again.
                    if error!=previous_error {eprintln!("Mustela VPN DNS cleanup failed: {error}"); previous_error=error;}
                    thread::sleep(Duration::from_millis(400));
                    continue;
                }
                if let Some(resolver) = &resolver { resolver.clear(); }
                active=None;
                published = None;
                reselected = None;
                if let Some(choice)=requested {
                    let setup = (|| {
                        if resolver.is_none() { resolver=Some(dns::Forwarder::start()?); }
                        activate(&r,&choice,resolver.as_ref().unwrap())
                    })();
                    match setup {
                        Ok(upstream) => {
                            published = Some(upstream);
                            eprintln!("Mustela VPN DNS applied on {} ({})",choice.device,choice.mode);
                            let _ = fs::remove_file(crate::sys::path(DNS_ERROR));
                            previous_error.clear();
                            active=Some(choice);
                        }
                        // The tunnel changed while DNS was set up, as when a
                        // connect follows a disconnect at once: set up for the
                        // new one on the next pass instead of reporting an
                        // error and pausing 2 s.
                        Err(_) if selected(&r) != Some(choice.clone()) => continue,
                        Err(error) => {
                            fs::write(crate::sys::path(DNS_ERROR),format!("{}\n{}\n{}",choice.uuid,choice.mode,error)).map_err(|e|e.to_string())?;
                            // The next pass cleans up again before retrying.
                            if let Err(error) = cleanup() { if cfg!(unix) { return Err(error); } }
                            if error!=previous_error {eprintln!("Mustela VPN DNS setup failed: {error}"); previous_error=error;}
                            thread::sleep(Duration::from_secs(2));
                        }
                    }
                }
            }
            // Automatic DNS compares resolvers again when its pick stops
            // answering or keeps refusing, instead of failing lookups until a
            // reconnect. Not once the tunnel is gone: the next pass tears
            // DNS down for the disconnect.
            if let (Some(choice), Some(forwarder)) = (active.as_ref(), resolver.as_ref()) {
                if forwarder.stalled() && crate::sys::interface_exists(choice.device)
                    && reselected.is_none_or(|time| time.elapsed() >= dns::RESELECT_INTERVAL) {
                    reselected = Some(Instant::now());
                    let winner = |status: dns::UpstreamStatus| format!("{} over {}", status.resolver.unwrap_or("the same resolver"), status.protocol);
                    match forwarder.reselect(choice.device, &choice.mode) {
                        Ok((Some(refusing), upstream)) => eprintln!("Mustela VPN DNS: {refusing} kept refusing queries, now using {}", winner(upstream)),
                        Ok((None, upstream)) => eprintln!("Mustela VPN DNS: resolver stopped answering, now using {}", winner(upstream)),
                        Err(error) => eprintln!("Mustela VPN DNS: resolver stopped answering and no other answered: {error}"),
                    }
                }
            }
            if let (Some(choice), Some(upstream)) = (active.as_ref(), resolver.as_ref().and_then(dns::Forwarder::status)) {
                if published != Some(upstream) && publish_status(choice, upstream).is_ok() {
                    published = Some(upstream);
                }
            }
            if last_report.elapsed() >= Duration::from_secs(30) {
                crate::tor_setup::release_idle();
                if let Some(resolver) = &resolver { resolver.report_stats(&mut reported_queries); }
                last_report=Instant::now();
            }
            wait_for_change(Duration::from_millis(400));
        }
        Ok::<(),String>(())
    })();
    let stopping=STOP.swap(true,Ordering::Relaxed);
    if let Some(handle)=firewall { crate::control::stop(handle); }
    let restored = cleanup();
    if let Some(resolver) = &resolver { resolver.clear(); }
    let _ = fs::remove_file(crate::sys::path(VERSION));
    let _ = fs::remove_file(crate::sys::path(crate::wireguard::PROFILES));
    let tunnels = stop_tunnels();
    let unblocked = if stopping { ipv6::sync(&r, &[]) } else { ipv6::clear_confirmation() };
    result.and(restored).and(tunnels).and(unblocked)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identifies_our_catch_all_without_accepting_other_default_routes() {
        assert_eq!(catch_all_links("Global: ~.\nLink 10 (mustela0): ~.", "mustela0"), Ok(true));
        assert_eq!(catch_all_links("Global: ~.\nLink 2 (wlan0): lan", "mustela0"), Ok(false));
        assert!(catch_all_links("Link 10 (mustela0): ~.\nLink 2 (wlan0): ~.", "mustela0").is_err());
    }
    #[test]
    fn cleanup_waits_for_the_catch_all_domain_to_go() {
        let forwarder = format!("Global: {}\nLink 2 (wlan0): 10.0.0.1", dns::ADDRESS);
        assert!(!global_restored(&forwarder, "Global: ~.\nLink 2 (wlan0):"));
        // The state a HUP left behind: no server, but still the catch-all.
        assert!(!global_restored("Global:\nLink 2 (wlan0): 10.0.0.1", "Global: ~.\nLink 2 (wlan0):"));
        assert!(global_restored("Global:\nLink 2 (wlan0): 10.0.0.1", "Global:\nLink 2 (wlan0):"));
        // A catch-all the user set up with their own server is not ours.
        assert!(global_restored("Global: 9.9.9.9\nLink 2 (wlan0): 10.0.0.1", "Global: ~.\nLink 2 (wlan0):"));
    }
    #[cfg(unix)]
    #[test]
    fn encrypted_dns_keeps_the_systemd_resolved_cache() {
        // systemd-resolved skips caching answers from a loopback server unless told otherwise,
        // so the override must keep both settings for lookups to use the system DNS cache.
        let lines: Vec<_> = CONFIG.lines().collect();
        assert!(lines.contains(&"Cache=yes"));
        assert!(lines.contains(&"CacheFromLocalhost=yes"));
        assert!(lines.contains(&format!("DNS={}", dns::ADDRESS).as_str()));
    }
}
