//! Privileged control plane. It accepts only active Mustela VPN profile metadata.
#[cfg(unix)]
use crate::checked;
use crate::{dns, ipv6, kill_switch, System};
use std::{fs, sync::atomic::{AtomicBool, Ordering}, thread, time::{Duration, Instant}};

pub const STATUS: &str = "/run/mustela-dns-status";
/// The global override that earlier versions wrote. It is only removed now,
/// when a crash or an upgrade left it behind.
#[cfg(unix)]
const LEGACY_OVERRIDE: &str = "/run/systemd/resolved.conf.d/zzzz-mustela-service.conf";
#[cfg(unix)]
const LEGACY_CONFIG: &str = "# Mustela VPN DNS service\n[Resolve]\nDNS=\nDNS=127.0.0.2:5053\nDomains=\nDomains=~.\nDNSOverTLS=no\nCache=yes\nCacheFromLocalhost=yes\n";
/// systemd-resolved skips caching answers from a loopback server unless told
/// otherwise, and only resolved.conf can tell it. This is the one global
/// setting Mustela VPN changes: it has no effect while no link uses a
/// loopback server, so a copy left behind cannot break DNS.
#[cfg(unix)]
const CACHE_OVERRIDE: &str = "/run/systemd/resolved.conf.d/zzzz-mustela-cache.conf";
#[cfg(unix)]
const CACHE_CONFIG: &str = "# Mustela VPN DNS cache\n[Resolve]\nCacheFromLocalhost=yes\n";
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
pub(crate) struct Selection { pub(crate) uuid: String, device: &'static str, mode: String, link: u32 }

/// The tunnel that carries the computer's traffic.
pub(crate) fn tunnel() -> Option<Selection> {
    // An entry layer carries only the next VPN, whose session owns DNS.
    let wireguard = crate::gota::active().filter(|_| !crate::gota::layered()).map(|(provider, uuid, mode)| {
        Selection { uuid, mode, device: provider.interface(), link: 0 }
    });
    wireguard.or_else(|| crate::masque::active().map(|(uuid, mode)| {
        Selection { uuid, mode, device: crate::masque::DEVICE, link: 0 }
    })).or_else(|| crate::openvpn::active().map(|(uuid, mode)| {
        Selection { uuid, mode, device: crate::riseup::IFACE, link: crate::openvpn::link() }
    })).filter(|choice| crate::tunnel_has_ipv4_route(choice.device))
}

/// The tunnel, when it uses encrypted DNS.
fn selected() -> Option<Selection> { tunnel().filter(|choice| choice.mode != "default") }
/// Whether lookups go through the tunnel. The VPN's own DNS is set before the tunnel counts as up,
/// encrypted DNS by the service loop after that.
fn dns_ready(tunnel: &Selection, encrypted: Option<&Selection>) -> bool { tunnel.mode == "default" || encrypted == Some(tunnel) }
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
    cleanup_resolved(false)
}

#[cfg(unix)]
fn cleanup_resolved(recovering: bool) -> Result<(), String> {
    let _update = RESOLVER_UPDATE.lock().map_err(|_| "DNS update lock failed")?;
    let status = crate::sys::path(STATUS);
    if !recovering { let _ = fs::remove_file(&status); }
    // The tunnel's DNS settings live on its link, so resolved drops them when
    // the link goes away. Revert any link that is still up and points at the
    // forwarder, so lookups return to the network's own DNS at once.
    let servers = match checked(&System, "resolvectl", &["dns"], 4) {
        Ok(servers) => servers,
        // Recovery can run without a system bus. If there is evidence of a
        // Mustela DNS configuration, leave it in place for a retry and
        // report the resolver error. The cache-only drop-in is harmless.
        Err(_) if recovering && [status.as_path(), std::path::Path::new(LEGACY_OVERRIDE)].iter().all(|path| {
            fs::symlink_metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        }) => return Ok(()),
        Err(error) => return Err(error),
    };
    if recovering { let _ = fs::remove_file(&status); }
    for link in forwarder_links(&servers) {
        if let Err(error) = checked(&System, "resolvectl", &["revert", link], 4) {
            if crate::sys::interface_exists(link) { return Err(error); }
        }
    }
    let servers = checked(&System, "resolvectl", &["dns"], 4)?;
    if !forwarder_links(&servers).is_empty() {
        return Err("A network link still points to the Mustela VPN DNS listener after cleanup.".into());
    }
    legacy_cleanup()
}
/// Removes the global override of earlier versions and anything it left in
/// resolved. A HUP drops its DNS= line but can keep its Domains=~., which
/// sends every lookup to the fallback servers alone and hides captive portals.
#[cfg(unix)]
fn legacy_cleanup() -> Result<(),String> {
    static REPAIRED: AtomicBool = AtomicBool::new(false);
    let removed = match fs::read_to_string(LEGACY_OVERRIDE) {
        Ok(config) if config == LEGACY_CONFIG => {
            fs::remove_file(LEGACY_OVERRIDE).map_err(|error| error.to_string())?;
            true
        }
        Ok(_) => return Err("The Mustela VPN runtime DNS override differs from the service configuration.".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.to_string()),
    };
    let global = || -> Result<(String, String), String> {
        Ok((checked(&System, "resolvectl", &["dns"], 4)?, checked(&System, "resolvectl", &["domain"], 4)?))
    };
    let restored = || global().map(|(servers, domains)| global_restored(&servers, &domains));
    // A catch-all with no server may also be the user's own configuration:
    // repair it once per run, not on every tunnel change.
    if !removed && (restored().unwrap_or(true) || REPAIRED.swap(true, Ordering::Relaxed)) { return Ok(()); }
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
    let (servers, _) = global()?;
    if global_servers(&servers).contains(&dns::ADDRESS) {
        Err("systemd-resolved still points to the Mustela VPN listener after cleanup.".into())
    } else { Ok(()) }
}
/// Writes the cache setting, reloading resolved only when it changed.
#[cfg(unix)]
fn install_cache_override(r: &System) -> Result<(), String> {
    if fs::read_to_string(CACHE_OVERRIDE).is_ok_and(|config| config == CACHE_CONFIG) { return Ok(()); }
    fs::create_dir_all("/run/systemd/resolved.conf.d").map_err(|e| e.to_string())?;
    crate::atomic::write(std::path::Path::new(CACHE_OVERRIDE), CACHE_CONFIG).map_err(|e| e.to_string())?;
    reload(r)
}
/// Removed when the service stops. resolved keeps the setting until its next
/// reload, which is harmless.
#[cfg(unix)]
fn remove_cache_override() {
    let _ = fs::remove_file(CACHE_OVERRIDE);
}
#[cfg(any(unix, test))]
fn global_servers(servers: &str) -> Vec<&str> {
    servers.lines().find_map(|line| line.strip_prefix("Global:"))
        .map(|value| value.split_whitespace().collect()).unwrap_or_default()
}
/// The values resolvectl lists for one link, from lines like
/// `Link 24 (mustela0): 127.0.0.2:5053`.
#[cfg(any(unix, test))]
pub(crate) fn link_values<'a>(output: &'a str, device: &str) -> Vec<&'a str> {
    output.lines().filter_map(|line| {
        let (link, values) = line.split_once(':')?;
        let name = link.strip_prefix("Link ")?.rsplit_once(" (")?.1.strip_suffix(')')?;
        (name == device).then(|| values.split_whitespace().collect::<Vec<_>>())
    }).flatten().collect()
}
/// Links whose DNS servers include the forwarder.
#[cfg(any(unix, test))]
pub(crate) fn forwarder_links(servers: &str) -> Vec<&str> {
    servers.lines().filter_map(|line| {
        let (link, values) = line.split_once(':')?;
        let name = link.strip_prefix("Link ")?.rsplit_once(" (")?.1.strip_suffix(')')?;
        values.split_whitespace().any(|server| server == dns::ADDRESS).then_some(name)
    }).collect()
}
/// Whether resolved's global scope no longer carries the override: neither
/// the forwarder as a server nor a catch-all domain left with no server.
/// A HUP can drop the override's DNS= but keep its Domains=~., which sends
/// every lookup to the fallback servers alone and hides captive portals.
#[cfg(any(unix, test))]
fn global_restored(servers: &str, domains: &str) -> bool {
    let servers = global_servers(servers);
    if servers.contains(&dns::ADDRESS) { return false; }
    !(servers.is_empty() && global_servers(domains).contains(&"~."))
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
    crate::atomic::write(&path, status).map_err(|error| error.to_string())
}

#[cfg(unix)]
fn activate(r:&System, choice:&Selection, resolver:&dns::Forwarder) -> Result<dns::UpstreamStatus, String> {
    let start = Instant::now();
    catch_all_links(&checked(r, "resolvectl", &["domain"], 5)?, choice.device)?;
    let result=(|| {
        let upstream = resolver.select(choice.device, &choice.mode)?;
        crate::timing("DNS resolver choice", start);
        let _update = RESOLVER_UPDATE.lock().map_err(|_| "DNS update lock failed")?;
        if selected().as_ref() != Some(choice) {
            return Err("The VPN changed during DNS setup.".into());
        }
        // The dedicated tunnel link is ours. Clear its automatic DNS scope
        // before publishing the loopback forwarder as the sole catch-all.
        let ours = link_values(&checked(r, "resolvectl", &["dns"], 5)?, choice.device) == [dns::ADDRESS];
        if catch_all_links(&checked(r, "resolvectl", &["domain"], 5)?, choice.device)? && !ours {
            checked(r, "resolvectl", &["revert", choice.device], 5)?;
            if catch_all_links(&checked(r, "resolvectl", &["domain"], 5)?, choice.device)? {
                return Err("The tunnel's automatic DNS routing domain could not be cleared.".into());
            }
        }
        install_cache_override(r)?;
        // Everything else lives on the tunnel's link: resolved drops it when
        // the link goes away, even if this service has crashed.
        let device = choice.device;
        // Each command takes milliseconds of starting up and they do not depend on each other.
        std::thread::scope(|scope| [
            ["dns", device, dns::ADDRESS],
            ["domain", device, "~."],
            ["default-route", device, "yes"],
            ["llmnr", device, "no"],
            ["mdns", device, "no"],
            // The forwarder is on the loopback; it encrypts upstream itself.
            ["dnsovertls", device, "no"],
        ].map(|args| scope.spawn(move || checked(r, "resolvectl", &args, 5)))
            .into_iter().try_for_each(|set| set.join().map_err(|_| "resolvectl failed")?.map(drop)))?;
        for _ in 0..50 {
            let servers=checked(r,"resolvectl",&["dns"],5)?;
            let domains=checked(r,"resolvectl",&["domain"],5)?;
            if link_values(&servers, device) == [dns::ADDRESS] && link_values(&domains, device).contains(&"~.") {
                publish_status(choice, upstream)?;
                crate::timing("DNS setup with the resolver choice", start);
                return Ok(upstream);
            }
            thread::sleep(Duration::from_millis(20));
        }
        Err("systemd-resolved did not apply the service DNS listener to the tunnel.".into())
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
fn activate(_:&System, choice:&Selection, resolver:&dns::Forwarder) -> Result<dns::UpstreamStatus, String> {
    let result=(|| {
        let upstream = resolver.select(choice.device, &choice.mode)?;
        let _update = RESOLVER_UPDATE.lock().map_err(|_| "DNS update lock failed")?;
        if selected().as_ref() != Some(choice) {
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

/// Lets apps use the short names of Tailscale's devices: the resolver adds `domain` to them and asks the forwarder.
#[cfg(unix)]
fn set_search_domain(device: &str, domain: Option<&str>) -> Result<(), String> {
    let mut args = vec!["domain", device, "~."];
    args.extend(domain);
    checked(&System, "resolvectl", &args, 5).map(drop)
}
#[cfg(windows)]
use crate::sys::net::set_search_domain;

fn stop_tunnels() -> Result<(), String> {
    let _tailscale = crate::tailnet_link::hold();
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
    #[cfg(unix)]
    crate::route_guard::recover();
    #[cfg(windows)]
    if let Err(error) = crate::sys::dns::remove_old_rule() { eprintln!("Mustela VPN DNS policy cleanup: {error}"); }
    let links = remove_orphan_link(crate::TUNNEL).and(remove_orphan_link(crate::LAYER_TUNNEL)).and(crate::tailnet_link::recover());
    let tunnels = stop_tunnels();
    #[cfg(unix)]
    let dns = cleanup_resolved(true);
    #[cfg(windows)]
    let dns = cleanup();
    let firewall = kill_switch::restore();
    links.and(tunnels).and(dns).and(firewall)
}

/// How often the service loop wakes with no tunnel up.
const IDLE_WAKE: Duration = Duration::from_secs(30);
static STOP: AtomicBool = AtomicBool::new(false);
/// Asks the service loop to finish: on SIGTERM, or when Windows stops the service.
pub fn request_stop() { STOP.store(true,Ordering::Relaxed); notify_change(); }

pub fn serve() -> Result<(),String> {
    crate::sys::install_stop_handler(request_stop)?;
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
        let names = [crate::TUNNEL, crate::LAYER_TUNNEL, crate::TAILNET_TUNNEL].into_iter().flat_map(|tunnel|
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
    let mut resolver: Option<std::sync::Arc<dns::Forwarder>> = None;
    crate::wireguard::refresh_profile_status()?;
    #[cfg(unix)]
    {
        crate::nft::load_modules(&r);
        crate::firewall_watch::start();
    }
    crate::tailnet_link::load();
    let firewall=crate::control::start(&STOP)?;
    fs::write(crate::sys::path(VERSION),env!("CARGO_PKG_VERSION")).map_err(|e|e.to_string())?;
    let result=(|| {
        let mut active: Option<Selection>=None;
        let mut published = None;
        let mut search_domain: Option<String> = None;
        let mut reselected: Option<Instant> = None;
        let mut previous_error=String::new();
        let mut reported_queries=0;
        let mut last_report=Instant::now();
        while !STOP.load(Ordering::Relaxed) {
            crate::openvpn::reap()?;
            let requested=selected();
            if active!=requested {
                // Without DNS its lookups would reach the network's own server.
                crate::tailnet_link::withdraw();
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
                search_domain = None;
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
                        Err(_) if selected() != Some(choice.clone()) => continue,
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
            // The tunnel moved to another account, and so address: what was open from the old one is dead.
            if crate::gota::take_renewed() {
                crate::tailnet_link::withdraw();
                if let (Some(choice), Some(forwarder)) = (active.as_ref(), resolver.as_ref()) {
                    match forwarder.reselect(choice.device, &choice.mode) {
                        Ok(_) => eprintln!("Mustela VPN DNS: connected again from the new account"),
                        Err(error) => eprintln!("Mustela VPN DNS: no resolver answered from the new account: {error}"),
                    }
                }
            }
            crate::tailnet_link::sync(tunnel().filter(|choice| dns_ready(choice, active.as_ref())));
            // Automatic DNS compares resolvers again when its pick stops
            // answering or keeps refusing, instead of failing lookups until a
            // reconnect. Not once the tunnel is gone: the next pass tears
            // DNS down for the disconnect.
            if let (Some(choice), Some(forwarder)) = (active.as_ref(), resolver.as_ref()) {
                if forwarder.stalled() && crate::sys::interface_exists(choice.device)
                    && reselected.is_none_or(|time| time.elapsed() >= dns::RESELECT_INTERVAL) {
                    reselected = Some(Instant::now());
                    crate::wireguard_watch::doubt();
                    let winner = |status: dns::UpstreamStatus| format!("{} over {}", status.resolver.unwrap_or("the same resolver"), status.protocol);
                    match forwarder.reselect(choice.device, &choice.mode) {
                        Ok((Some(refusing), upstream)) => eprintln!("Mustela VPN DNS: {refusing} kept refusing queries, now using {}", winner(upstream)),
                        Ok((None, upstream)) => eprintln!("Mustela VPN DNS: resolver stopped answering, now using {}", winner(upstream)),
                        Err(error) => eprintln!("Mustela VPN DNS: resolver stopped answering and no other answered: {error}"),
                    }
                }
            }
            if let (Some(choice), Some(upstream)) = (active.as_ref(), resolver.as_deref().and_then(dns::Forwarder::status)) {
                if published != Some(upstream) && publish_status(choice, upstream).is_ok() {
                    published = Some(upstream);
                }
            }
            let domain = crate::tailnet::domain();
            if let Some(choice) = active.as_ref().filter(|_| domain != search_domain) {
                if let Err(error) = set_search_domain(choice.device, domain.as_deref()) { eprintln!("Mustela VPN DNS: could not set Tailscale's domain: {error}"); }
                search_domain = domain;
            }
            if last_report.elapsed() >= Duration::from_secs(30) {
                crate::control_http::tor::release_idle();
                if let Some(resolver) = &resolver { resolver.report_stats(&mut reported_queries); }
                last_report=Instant::now();
            }
            // Requests, a refusing resolver and SIGTERM wake the loop. The timer only notices a tunnel
            // that ended by itself, so without one it rarely runs.
            let tunnel = crate::sys::interface_exists(crate::TUNNEL);
            wait_for_change(if tunnel { Duration::from_secs(1) } else { IDLE_WAKE });
        }
        Ok::<(),String>(())
    })();
    let stopping=STOP.swap(true,Ordering::Relaxed);
    if let Some(handle)=firewall { crate::control::stop(handle); }
    let restored = cleanup();
    #[cfg(unix)]
    remove_cache_override();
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
    fn tailscale_waits_for_the_tunnels_dns() {
        let tunnel = |mode: &str| Selection { uuid: "a".into(), mode: mode.into(), device: crate::TUNNEL, link: 0 };
        assert!(dns_ready(&tunnel("default"), None));
        assert!(!dns_ready(&tunnel("auto-auto"), None));
        assert!(!dns_ready(&tunnel("quad9-auto"), Some(&tunnel("auto-auto"))));
        assert!(dns_ready(&tunnel("auto-auto"), Some(&tunnel("auto-auto"))));
    }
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
    fn encrypted_dns_keeps_the_systemd_resolved_cache_and_nothing_else_global() {
        // systemd-resolved skips caching answers from a loopback server unless told otherwise.
        // Servers and routing stay on the tunnel's link, so the global file sets only this.
        let settings: Vec<_> = CACHE_CONFIG.lines().filter(|line| line.contains('=')).collect();
        assert_eq!(settings, ["CacheFromLocalhost=yes"]);
    }
    #[test]
    fn finds_the_forwarder_on_the_tunnel_link() {
        let servers = format!("Global:\nLink 24 (mustela0): {}\nLink 2 (wlan0): 10.101.5.1", dns::ADDRESS);
        assert_eq!(link_values(&servers, "mustela0"), [dns::ADDRESS]);
        assert_eq!(link_values(&servers, "wlan0"), ["10.101.5.1"]);
        assert!(link_values(&servers, "mustela1").is_empty());
        assert_eq!(forwarder_links(&servers), ["mustela0"]);
        assert!(forwarder_links("Global:\nLink 24 (mustela0):\nLink 2 (wlan0): 10.101.5.1").is_empty());
        assert_eq!(link_values("Global: ~.\nLink 24 (mustela0): ~.\nLink 2 (wlan0):", "mustela0"), ["~."]);
    }
}
