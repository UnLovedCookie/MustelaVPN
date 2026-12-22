//! A control plane. Established system backends handle encryption and packets.
mod atomic;
mod attempt;
mod control_http;
mod dns_transport;
mod tor_setup;
mod json;
mod dns;
mod dnscrypt;
/// The desktop user's private data folder, where the app keeps its log and downloads.
pub fn data_directory() -> Option<std::path::PathBuf> { user::data_dir().ok() }
pub use dns::{dns_configurations, valid_mode as valid_dns_mode};
mod session;
mod dns_setup;
mod routing_service;
mod ipv6;
mod connect_options;
mod md5;
pub mod fallback;
pub mod providers;
mod control;
mod service_api;
use service_api::with_ok;
mod kill_switch;
mod masque;
// Used by masque.rs outside tests.
#[cfg_attr(test, allow(dead_code))]
mod masque_open;
#[cfg(unix)]
mod mtu;
#[cfg(unix)]
mod route_guard;
#[cfg(unix)]
mod firewall_watch;
mod connect_ip;
mod connect_ip_h2;
mod openvpn;
mod openvpn_profile;
pub mod openvpn3_client;
mod user;
mod wireguard;
mod wireguard_profile;
mod update;
mod warp;
mod proton;
mod windscribe;
mod stealth;
mod chrome_tls;
mod gota;
mod layer;
mod setup_route;
mod fastest;
mod auto;
mod udp_probe;
mod handshake_probe;
mod tunnel_speed;
mod masque_speed;
mod riseup_speed;
mod vpngate;
mod vpngate_connect;
mod riseup_pem;
mod riseup_directory;
mod riseup_state;
mod sys;
pub mod riseup;
use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
pub const TUNNEL: &str = "mustela0";
/// The Wintun adapter's name, shown in Windows network settings.
#[cfg(windows)]
pub const TUNNEL: &str = "MustelaVPN";
/// The entry layer's adapter when one VPN runs inside another.
#[cfg(unix)]
pub const LAYER_TUNNEL: &str = "mustela1";
#[cfg(windows)]
pub const LAYER_TUNNEL: &str = "MustelaVPN-Entry";
const SHORT: u64 = 5;
const DNS_PRIVATE: &str = "Mustela VPN disconnected so your DNS lookups stay private. Try again, or choose another region.";
/// The release version, shared by the desktop app and the service.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn wait_for_release(name: &str, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    while sys::interface_exists(name) {
        if Instant::now() >= deadline { return false; }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

/// True when a new tunnel may take the adapter name `name`. Callers check
/// first that none of this service's tunnels is running.
///
/// Windows deletes an adapter asynchronously, so one from a tunnel that just
/// stopped can linger for a moment, and one left by a service that exited
/// with its tunnel up, or whose removal Windows holds back, can stay for
/// minutes. After two seconds such an adapter is removed. If it still holds
/// the name, the new tunnel goes ahead anyway: on Windows each tunnel creates
/// its own adapter, and Wintun renames a stale one with the same name aside.
pub(crate) fn tunnel_released(name: &str) -> bool {
    if wait_for_release(name, Duration::from_secs(2)) { return true; }
    if openvpn::holds_adapter() {
        eprintln!("Mustela VPN: adapter {name} still belongs to the OpenVPN session");
        return false;
    }
    match sys::remove_stale_tunnel(name) {
        Ok(true) => eprintln!("Mustela VPN: removed stale adapter {name} left by an earlier tunnel"),
        Ok(false) => {}
        Err(error) => eprintln!("Mustela VPN: could not remove stale adapter {name}: {error}"),
    }
    // An adapter Windows is still deleting has no device left to remove; it
    // usually disappears within a few seconds.
    if wait_for_release(name, Duration::from_secs(8)) { return true; }
    if cfg!(windows) {
        eprintln!("Mustela VPN: stale adapter {name} remains; the new tunnel will take its name");
        return true;
    }
    false
}
const OUTPUT_LIMIT: usize = 65536;

#[derive(Clone, Debug)]
pub struct Reply { pub success: bool, pub out: String, pub err: String }

pub trait Runner {
    fn run(&self, program: &str, args: &[&str], timeout: u64) -> Result<Reply, String>;
}
pub struct System;

fn drain<R: Read>(mut stream: R) -> String {
    let mut output = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let keep = n.min(OUTPUT_LIMIT.saturating_sub(output.len()));
                output.extend_from_slice(&chunk[..keep]);
            }
        }
    }
    String::from_utf8_lossy(&output).into_owned()
}

impl Runner for System {
    fn run(&self, program: &str, args: &[&str], timeout: u64) -> Result<Reply, String> {
        if !["openvpn", "nmcli", "nft", "ip", "curl", "systemctl", "openssl", "ping", "resolvectl", "id", "date", "powershell", "systemd-run"].contains(&program) {
            return Err("Unsupported system program".into());
        }
        let cancellable = matches!(program, "curl" | "ping");
        if cancellable { attempt::check()?; }
        let path = program_path(program).ok_or_else(|| format!("{program} is not installed"))?;
        let started=Instant::now();
        let journal=
            (program=="nmcli" && args.iter().any(|v| matches!(*v,"up"|"down"|"modify"|"add"|"delete"))) ||
            (program=="systemctl" && args.iter().any(|v| matches!(*v,"restart"|"stop"|"daemon-reload")));
        let mut command = Command::new(path);
        // Keep console windows from flashing up from the desktop app.
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
        let mut child = command.args(args)
            .env_remove("LD_LIBRARY_PATH")
            .env("LC_ALL", "C").env("NO_COLOR", "1")
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().map_err(|e| format!("Could not start {program}: {e}"))?;
        let stdout = child.stdout.take().ok_or("Could not capture stdout")?;
        let stderr = child.stderr.take().ok_or("Could not capture stderr")?;
        let out_reader = thread::spawn(move || drain(stdout));
        let err_reader = thread::spawn(move || drain(stderr));
        let deadline = Instant::now() + Duration::from_secs(timeout);
        let mut pause=Duration::from_millis(2);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() < deadline && !(cancellable && attempt::cancelled()) => {
                    thread::sleep(pause); pause=(pause*2).min(Duration::from_millis(20));
                },
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        let out = out_reader.join().unwrap_or_default();
        let err = err_reader.join().unwrap_or_default();
        if journal {
            let status_text=status.as_ref().map(ToString::to_string).unwrap_or_else(||"timed out".into());
            diagnostic(if status.as_ref().is_some_and(|s| s.success()) {"INFO"} else {"WARN"},
                &format!("{program}: {status_text} after {} ms", started.elapsed().as_millis()));
        }
        match status {
            Some(status) => Ok(Reply { success: status.success(), out, err }),
            None if cancellable && attempt::cancelled() => Err(attempt::CANCELLED.into()),
            None => Err(format!("{program} timed out. Its service may still be completing the request; refresh status.")),
        }
    }
}

/// Ignore writable PATH entries for network-control commands.
#[cfg(unix)]
fn program_path(program: &str) -> Option<String> {
    ["/usr/bin", "/usr/sbin", "/bin", "/sbin"].iter()
        .map(|base| format!("{base}/{program}"))
        .find(|p| std::path::Path::new(p).is_file())
}
/// Windows ships curl and PowerShell in System32. Linux-only tools are
/// reported as not installed, which the callers already handle.
#[cfg(windows)]
fn program_path(program: &str) -> Option<String> {
    let system = std::env::var_os("SystemRoot").map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows")).join("System32");
    let path = match program {
        "curl" => system.join("curl.exe"),
        "powershell" => system.join(r"WindowsPowerShell\v1.0\powershell.exe"),
        "ping" => system.join("PING.EXE"),
        _ => return None,
    };
    path.is_file().then(|| path.to_string_lossy().into_owned())
}

/// Logs how long a connect step took, to the service journal, so a slow
/// connect shows which step the time went to.
pub(crate) fn timing(step: &str, since: Instant) {
    eprintln!("Mustela VPN timing: {step} took {} ms", since.elapsed().as_millis());
}

static LOGGER: std::sync::OnceLock<fn(&str, &str)> = std::sync::OnceLock::new();

/// Sends the core's diagnostics to `logger` (the desktop's app.log) instead of standard error.
/// Whether this computer has a network route (a default gateway; always true on
/// Windows, which cannot tell). The desktop app uses it to connect when an internet connection comes up (Auto connect).
pub fn online() -> bool { cfg!(windows) || sys::network_id().is_some() }

pub fn set_logger(logger: fn(&str, &str)) { let _ = LOGGER.set(logger); }

pub(crate) fn diagnostic(level: &str, message: &str) {
    match LOGGER.get() {
        Some(logger) => logger(level, message),
        None => eprintln!("[{level}] {message}"),
    }
}

fn quote(value: &str) -> String {
    let mut result = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            c if c < ' ' => result.push_str(&format!("\\u{:04x}", c as u32)),
            c => result.push(c),
        }
    }
    result.push('"');
    result
}
fn object(fields: &[(&str, String)]) -> String {
    format!("{{{}}}", fields.iter().map(|(k, v)| format!("{}:{v}", quote(k)))
        .collect::<Vec<_>>().join(","))
}
/// A service JSON object reply with `"ok":true` added in front.
fn failure(message: &str) -> String {
    object(&[("ok", "false".into()), ("message", quote(message))])
}
fn success(message: &str) -> String {
    object(&[("ok", "true".into()), ("message", quote(message))])
}
fn checked<R: Runner>(runner: &R, program: &str, args: &[&str], timeout: u64) -> Result<String, String> {
    let reply = runner.run(program, args, timeout)?;
    if reply.success { Ok(reply.out.trim().into()) }
    else {
        let message = if reply.err.trim().is_empty() { &reply.out } else { &reply.err };
        let message: String = message.trim().chars().take(1600).collect();
        Err(if message.is_empty() { format!("{program} failed") } else { message })
    }
}

// nmcli terse records escape colons/backslashes, including in profile names.
fn fields(line: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut part = String::new();
    let mut escaped = false;
    for c in line.chars() {
        if escaped { part.push(c); escaped = false; }
        else if c == '\\' { escaped = true; }
        else if c == ':' { result.push(std::mem::take(&mut part)); }
        else { part.push(c); }
    }
    if escaped { part.push('\\'); }
    result.push(part);
    result
}

#[derive(Clone, Debug)]
struct Profile { name: String }
fn valid_uuid(value: &str) -> bool {
    value.len() == 36 && value.bytes().enumerate().all(|(i, b)| {
        if [8, 13, 18, 23].contains(&i) { b == b'-' } else { b.is_ascii_hexdigit() }
    })
}
fn profiles<R: Runner>(runner: &R) -> Result<Vec<Profile>, String> {
    let args = ["--terse", "--escape", "yes", "--fields", "UUID,NAME,TYPE", "connection", "show", "--active"];
    let text = match checked(runner, "nmcli", &args, SHORT) {
        Ok(text) => text,
        Err(error) if error == "nmcli is not installed" || error.contains("NetworkManager is not running") =>
            return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    Ok(text.lines().filter_map(|line| {
        let v = fields(line);
        if v.len() == 3 && ["vpn", "wireguard"].contains(&v[2].as_str()) && valid_uuid(&v[0]) {
            Some(Profile { name: v[1].clone() })
        } else { None }
    }).collect())
}

#[derive(Debug, PartialEq, Eq)]
enum State { Connected, Connecting, Disconnected, NeedsSetup }
impl State {
    fn name(&self) -> &'static str {
        match self {
            Self::Connected => "connected", Self::Connecting => "connecting",
            Self::Disconnected => "disconnected",
            Self::NeedsSetup => "needs_setup",
        }
    }
}
fn status<R: Runner>(runner: &R, provider: &str) -> Result<String, String> {
    let (state, detail) = match provider {
        "warp" if masque::active().is_some() => (State::Connected,"MASQUE · verified WARP egress".into()),
        "riseup" => riseup::status(runner)?,
        "vpngate" => vpngate_connect::status(),
        id => wireguard::status(runner, wireguard::Provider::from_id(id).ok_or("Unknown provider")?),
    };
    let mut fields = vec![("ok", "true".into()), ("state", quote(state.name())), ("message", quote(&detail))];
    if state == State::Connected {
        let openvpn = matches!(provider, "riseup" | "vpngate");
        let marker = if openvpn { openvpn::STATUS }
            else if provider == "warp" && masque::active().is_some() { masque::STATUS }
            else { gota::STATUS };
        if let Ok(elapsed) = std::fs::metadata(sys::path(marker)).and_then(|meta| meta.modified())
            .map(|since| since.elapsed().unwrap_or_default()) {
            fields.push(("connected_seconds", elapsed.as_secs().to_string()));
        }
        if openvpn {
            let place = if provider == "riseup" { riseup::location() } else { vpngate_connect::location() };
            if let Some(city) = place { fields.push(("city", quote(&city))); }
            if let Some(entry) = layer::active_entry() { fields.push(("via", quote(entry.id()))); }
        } else {
            let device = if masque::active().is_some() { masque::DEVICE }
                else { wireguard::Provider::from_id(provider).map_or(TUNNEL, |p| p.interface()) };
            if let Some((country, colo)) = wireguard::exit_location(device) {
                fields.push(("country", quote(&country)));
                fields.push(("colo", quote(&colo)));
            }
            if let Some(entry) = layer::active_entry() { fields.push(("via", quote(entry.id()))); }
        }
    }
    Ok(object(&fields))
}
#[cfg(windows)]
fn tunnel_has_ipv4_route<R: Runner>(_: &R, interface: &str) -> bool {
    sys::net::routes_via(interface, std::net::Ipv4Addr::new(1, 1, 1, 1).into())
}
#[cfg(unix)]
fn tunnel_has_ipv4_route<R: Runner>(runner: &R, interface: &str) -> bool {
    checked(runner,"ip",&["-4","route","get","1.1.1.1"],5)
        .map(|route| route.split_whitespace().zip(route.split_whitespace().skip(1))
            .any(|(key,value)| key=="dev" && value==interface))
        .unwrap_or(false)
}
fn ensure_nm_clear<R: Runner>(runner: &R) -> Result<(), String> {
    let active = profiles(runner)?;
    if !active.is_empty() {
        return Err(format!("Disconnect the other VPN first: {}",
            active.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ")));
    }
    Ok(())
}
fn ensure_other_vpn_idle()->Result<(),String> {
    if sys::interface_exists("CloudflareWARP") {
        return Err("Disconnect the existing Cloudflare WARP tunnel first.".into());
    }
    Ok(())
}

fn is_timeout(error: &str) -> bool {
    let message=error.to_ascii_lowercase();
    message.contains("timed out") || message.contains("timeout") || message.contains("curl: (28)")
}

fn change<R: Runner + Sync>(runner: &R, connect: bool, provider: &str, value: &str) -> Result<String, String> {
    if connect {
        if gota::active().is_some() { return Err("Disconnect WireGuard before connecting another tunnel.".into()); }
        if openvpn::active().is_some() { return Err("Disconnect OpenVPN before connecting another tunnel.".into()); }
        let (entry, settings) = layer::split(value)?;
        if entry.is_some_and(|entry| !layer::exit_supported(provider, entry)) {
            return Err(if provider == "warp" { "Cloudflare WARP cannot run inside Warp MASQUE.".into() }
                else { "This provider cannot run inside that entry layer.".into() });
        }
        let openvpn = matches!(provider, "riseup" | "vpngate");
        let parsed = connect_options::parse(settings)?;
        let custom = parsed.custom_dns();
        let connect_options::Options { region, protocol, mode, guard } = parsed;
        if provider == "warp" && entry.is_some() && protocol != "masque" {
            return Err("Cloudflare WARP runs inside Proton Stealth over MASQUE only.".into());
        }
        let service_ready = (openvpn || custom) && dns_setup::ready(runner);
        if openvpn && !service_ready {
            return Err("Install or update the Mustela VPN service to block IPv6 during OpenVPN connections.".into());
        }
        if openvpn { ipv6::nft_available(runner)?; }
        if custom && !service_ready {
            return Err("Encrypted DNS requires the Mustela VPN service. Run install.sh.".into());
        }
        if guard && !crate::control::available() { return Err("Set up the Mustela VPN kill switch before connecting.".into()); }
        if !guard && kill_switch::armed() { return Err("Turn off the firewall block before making an unprotected connection.".into()); }

        if masque::active().is_some(){return Err("Disconnect the active MASQUE session first.".into());}
        let (message, uuid) = match provider {
            "warp" if region=="endpoint" && protocol=="masque" => {
                ensure_other_vpn_idle()?;
                if !crate::control::available(){return Err("MASQUE requires the Mustela VPN system service. Run install.sh.".into());}
                // Through Proton Stealth, the layer first carries the WARP
                // server's address; MASQUE then connects through it.
                if entry.is_some() {
                    let endpoint=crate::control::read_service_data(masque::ENDPOINT_REQUEST)?;
                    let endpoint: std::net::SocketAddr=endpoint.trim().parse().map_err(|_| "Invalid MASQUE endpoint returned by the service.")?;
                    layer::open(entry, provider, &[endpoint], guard)?;
                }
                if let Err(error) = crate::control::request(&format!("masque {mode} {}",if guard {"guard"} else {"open"})) {
                    layer::close();
                    kill_switch::after_disconnect()?;
                    return Err(error);
                }
                let (uuid,_)=masque::active().ok_or("MASQUE disconnected during activation.")?;
                let message=match entry {
                    Some(entry) => format!("MASQUE tunnel egress verified. Cloudflare sees {}'s address, not yours.", entry.title()),
                    None => "MASQUE tunnel egress verified.".into(),
                };
                (message,uuid)
            }
            "riseup" => {
                if !riseup::valid_region(region) || !matches!(protocol, "udp" | "tcp") {
                    return Err("Choose a supported Riseup region and protocol.".into());
                }
                ensure_nm_clear(runner)?;
                ensure_other_vpn_idle()?;
                riseup::connect(runner, region, protocol, custom.then_some(mode), guard, entry)?
            }
            "vpngate" => {
                if !vpngate::valid_region(region) || !matches!(protocol, "auto" | "udp" | "tcp") {
                    return Err("Choose a VPN Gate region and protocol.".into());
                }
                ensure_nm_clear(runner)?;
                ensure_other_vpn_idle()?;
                vpngate_connect::connect(runner, region, protocol, custom.then_some(mode), guard, entry)?
            }
            // Proton Stealth is Proton's WireGuard profile over TLS: the guest
            // enrollment chose the transport, so it connects the same way.
            id if region == "endpoint" && (protocol == "wireguard" || (protocol == "stealth" && id == "proton")) => {
                let provider = wireguard::Provider::from_id(id).ok_or("Unknown WireGuard provider")?;
                ensure_other_vpn_idle()?;
                wireguard::connect(runner, provider, custom.then_some(mode), guard, entry)?
            }
            _ => return Err("Unsupported VPN provider or protocol.".into()),
        };
        if custom {
            match session::wait_for_service(&uuid, mode) {
                Ok(()) => {
                    if provider == "riseup" {
                        riseup::remember_gateway(&uuid, region, protocol, mode);
                        riseup::record_dns(&uuid, true);
                    }
                    Ok(success(&format!("{message} Mustela VPN DNS service applied {mode}.")))
                }
                // Staying connected would send lookups to the network's own
                // resolver, outside the tunnel. Disconnect and say why.
                Err(error) => {
                    static RETRYING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
                    // Only a refusal (rcode 5) says the resolver blocks this
                    // gateway; a timeout says nothing, and through an entry
                    // layer the failure may be the layer's, so neither is kept.
                    let refused = error.contains("rcode 5");
                    let other_gateway = match provider {
                        "riseup" => refused && entry.is_none() && riseup::record_dns(&uuid, false),
                        "vpngate" => vpngate::record_dns_failure(&uuid),
                        _ => false,
                    };
                    // Stop the client completely before anything else: one left
                    // reconnecting keeps the default route on a dead adapter.
                    if let Err(stop) = change(runner, false, provider, value) {
                        crate::diagnostic("WARN", &format!("Could not disconnect after the DNS failure: {stop}"));
                        return Err(format!("{error} Mustela VPN could not disconnect: {stop}"));
                    }
                    // Try up to three more Riseup gateways or VPN Gate servers,
                    // each avoiding the ones where encrypted DNS already failed.
                    if other_gateway && !RETRYING.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        let mut retry = Err(error.clone());
                        let other = if provider == "riseup" { "Riseup gateway" } else { "VPN Gate server" };
                        for _ in 0..3 {
                            // Log only the cause: the attempt's own "disconnected,
                            // try again" ending reads as if the connect gave up.
                            crate::diagnostic("WARN", &format!("{} Retrying on another {other}.",
                                retry.as_ref().err().map_or("", |e| e.trim_end_matches(DNS_PRIVATE).trim_end())));
                            retry = change(runner, true, provider, value);
                            if retry.is_ok() { break; }
                            if !retry.as_ref().err().is_some_and(|e| e.ends_with(DNS_PRIVATE)) { break; }
                        }
                        RETRYING.store(false, std::sync::atomic::Ordering::SeqCst);
                        if provider == "riseup" { riseup::forget_tried(); }
                        if retry.is_ok() { return retry; }
                        if provider == "riseup" && retry.as_ref().err().is_some_and(|e| e.contains("rcode 5")) {
                            return Err(format!("{error} Your encrypted DNS provider refused lookups from every Riseup \
                                gateway Mustela VPN tried, so it disconnected to keep your DNS lookups private. \
                                Choose another DNS provider, or another region."));
                        }
                    }
                    Err(format!("{error} {DNS_PRIVATE}"))
                }
            }
        } else {
            if provider == "riseup" { riseup::remember_gateway(&uuid, region, protocol, mode); }
            Ok(success(&message))
        }
    } else {
        let wireguard = wireguard::Provider::from_id(provider);
        if !matches!(provider, "riseup" | "vpngate") && wireguard.is_none() { return Err("Unknown provider".into()); }
        let message = if provider=="warp" && masque::active().is_some() {
            crate::control::request("masque-stop")?; "MASQUE disconnected.".into()
        } else if let Some(provider) = wireguard {
            wireguard::disconnect(provider)?
        } else {
            riseup::disconnect()?
        };
        Ok(success(&message))
    }
}

fn snapshot<R: Runner + Sync>(r: &R) -> String {
    // Read each independent backend concurrently; mutations remain serialized by the UI.
    std::thread::scope(|scope| {
        let riseup=scope.spawn(||status(r,"riseup").unwrap_or_else(|e|failure(&e)));
        let vpngate=scope.spawn(||status(r,"vpngate").unwrap_or_else(|e|failure(&e)));
        let warp=scope.spawn(||status(r,"warp").unwrap_or_else(|e|failure(&e)));
        let proton=scope.spawn(||status(r,"proton").unwrap_or_else(|e|failure(&e)));
        let windscribe=scope.spawn(||status(r,"windscribe").unwrap_or_else(|e|failure(&e)));
        let dns=scope.spawn(||session::status(r));
        object(&[("ok","true".into()),
            ("riseup",riseup.join().unwrap_or_else(|_|failure("Riseup status unavailable"))),
            ("vpngate",vpngate.join().unwrap_or_else(|_|failure("VPN Gate status unavailable"))),
            ("warp",warp.join().unwrap_or_else(|_|failure("WARP status unavailable"))),
            ("proton",proton.join().unwrap_or_else(|_|failure("Proton VPN status unavailable"))),
            ("windscribe",windscribe.join().unwrap_or_else(|_|failure("Windscribe status unavailable"))),
            ("firewall_armed",kill_switch::armed().to_string()), ("offline_lock",kill_switch::locked().to_string()),
            ("tor_setup",kill_switch::tor_setup_enabled().to_string()),
            ("dns",dns.join().unwrap_or_else(|_|failure("DNS status unavailable")))])
    })
}
/// Turns the kill switch on. Connected, it keeps the tunnel's rules and makes
/// them stay after a disconnect. Disconnected, it blocks traffic at once: it no
/// longer prepares a provider first, which made the switch take seconds (8.3 s
/// on the laptop, mostly Riseup setup fetched over Tor). Nothing needs that
/// preparation, because a later connect fetches what it lacks through the
/// kill switch's scoped setup exceptions.
fn enable_lock<R:Runner>(r:&R)->Result<String,String>{
    let device = TUNNEL;
    if tunnel_has_ipv4_route(r,device) {
        // Inside an entry layer, the recorded rule admits the layer's server instead.
        if masque::active().is_some() && !layer::layered() {crate::control::request(&format!("live-masque {device}"))?;}
        else {
            let rule=std::fs::read_to_string(user::data_dir()?.join(format!("{device}.firewall")))
                .map_err(|_|"Reconnect once with this version to record the tunnel endpoints.")?;
            crate::control::request(&format!("live {rule}"))?;
        }
    } else {
        if kill_switch::locked() && kill_switch::armed() {
            return Ok(success("Kill switch is already enabled."));
        }
        ensure_nm_clear(r)?;
        kill_switch::set_lock(true)?;
    }
    Ok(success("Kill switch enabled."))
}
fn check_updates<R: Runner>(r: &R) -> String {
    let resource = "release-mustela";
    let url = control_http::control_url(resource).expect("known update resource");
    let response = if crate::control::available() {
        crate::control::fetch_https(resource)
    } else {
        checked(r, "curl", &["--disable", "--fail", "--silent", "--show-error", "--proto", "=https",
            "--user-agent", "Mustela VPN", "--max-time", "8", "--max-filesize", "65536", url], 9)
    };
    let text = match response {
        Ok(text) => text,
        Err(error) => return failure(&format!("Could not check for updates: {error}")),
    };
    let release = (|| {
        let result = json::parse(&text).ok()?;
        result.get("tag_name")?.text().filter(|tag| tag.len() <= 30).map(quote)
    })().unwrap_or_else(|| quote(""));
    object(&[("ok", "true".into()), ("mustela", release)])
}

pub fn request<R: Runner + Sync>(runner: &R, action: &str, arg1: &str, arg2: &str) -> String {
    let result = match action {
        "lock_on" => enable_lock(runner),
        "tor_setup_on" => crate::control::request("tor-setup-on").map(|_| success("Tor setup enabled.")),
        "tor_setup_off" => crate::control::request("tor-setup-off").map(|_| success("Tor setup disabled.")),
        "lock_off" => kill_switch::set_lock(false).map(|_|success("Firewall updated.")),
        "snapshot" => return snapshot(runner),
        "providers" => return providers::table(),
        "check_updates" => return check_updates(runner),
        "download_update" => return match update::download(arg1, arg2) {
            Ok(path) => object(&[("ok", "true".into()), ("path", quote(&path.to_string_lossy()))]),
            Err(error) => failure(&error),
        },
        "service_update" => update::update_service_to_desktop().map(|message| success(&message)),
        "riseup_regions" => riseup::regions(runner, arg1),
        "vpngate_regions" => vpngate::regions(),
        "auto_regions" => auto::regions(),
        // The service runs the comparison with the offline kill switch open to it; Riseup's
        // system-tunnel speed test is skipped there, as with any armed kill switch.
        // If the service cannot run it, the comparison falls back to untimed estimates here.
        "auto_pick" => attempt::scoped(attempt::DESKTOP, || {
            let here = || auto::pick(arg1, arg2, &riseup_speed::download);
            if !kill_switch::offline_armed() { return here(); }
            crate::control::read_service_data(&format!("{}{arg1} {arg2}", auto::SERVICE_PICK))
                .or_else(|error| if attempt::cancelled() { Err(error) } else { here() })
        }),
        "reset_cancel" => { attempt::reset(); Ok(success("")) }
        "cancel_connect" => { attempt::cancel(); Ok(success("")) }
        "warp_enroll" => attempt::scoped(attempt::DESKTOP, || wireguard::enroll_warp(runner).map(|s|success(&s))),
        "proton_enroll" => attempt::scoped(attempt::DESKTOP, || wireguard::enroll_proton(runner, arg1, arg2).map(|s|success(&s))),
        "windscribe_enroll" => attempt::scoped(attempt::DESKTOP, || wireguard::enroll_windscribe(runner, arg1, arg2).map(|s|with_ok(&s))),
        // The hashed account and its session live in the service's state.
        "windscribe_account" => crate::control::read_service_data(windscribe::ACCOUNT).map(|data| with_ok(&data)),
        "windscribe_regions" => crate::control::read_service_data(windscribe::REGIONS),
        "windscribe_signup" => crate::control::read_service_data(windscribe::SIGNUP).map(|data| with_ok(&data)),
        "windscribe_login" => crate::control::read_service_data(&format!("{}{}", windscribe::LOGIN, arg1.trim())).map(|data| with_ok(&data)),
        "windscribe_captcha" => crate::control::read_service_data(&format!("{}{}", windscribe::CAPTCHA, arg1.trim())).map(|data| with_ok(&data)),
        "windscribe_forget" => crate::control::read_service_data(windscribe::FORGET).map(|data| with_ok(&data)),
        // The service holds the Tor state, so it fetches the list.
        "proton_regions" => crate::control::read_service_data(proton::REGIONS),
        "wireguard_import" => wireguard::Provider::from_id(arg1).ok_or_else(||"Unknown WireGuard provider".to_string())
            .and_then(|provider| wireguard::import(provider, arg2)).map(|s|success(&s)),
        "connect" => {
            let was_idle = openvpn::active().is_none() && gota::active().is_none() && masque::active().is_none() && !masque::layered();
            let result = attempt::scoped(attempt::DESKTOP, || warp::connect(
                || change(runner, true, arg1, arg2),
                || control::read_service_data(warp::RECOVER),
            ));
            if was_idle && attempt::scoped(attempt::DESKTOP, attempt::cancelled) {
                let started = match arg1 {
                    "riseup" | "vpngate" => openvpn::active().is_some() || openvpn::provider().is_some() || layer::layered(),
                    "warp" if masque::active().is_some() => true,
                    id => gota::active().is_some_and(|(provider, _, _)| provider.id()==id),
                };
                if started { let _ = change(runner, false, arg1, ""); }
                let _ = kill_switch::after_disconnect();
                Err(attempt::CANCELLED.into())
            } else { result }
        }
        "disconnect" => change(runner, false, arg1, arg2),
        _ => Err("Unsupported operation".into()),
    };
    result.unwrap_or_else(|e| failure(&e))
}

/// The service executable's modes, which need no desktop session.
pub fn run_service() -> i32 {
    let result = std::panic::catch_unwind(|| {
        let args: Vec<_> = std::env::args().skip(1).collect();
        let admin = sys::is_admin();
        let result = match args.first().map(String::as_str) {
            Some("--recover-network") if args.len()==1 && admin => routing_service::recover_network().map(|_|String::new()),
            Some("--restore-firewall") if args.len()==1 && admin => kill_switch::restore().map(|_|String::new()),
            #[cfg(unix)]
            Some("--dns-router") if args.len()==1 && admin => routing_service::serve().map(|_|String::new()),
            // CI runs this inside the service's sandbox to test the self-update
            // path with a package it placed in the update cache.
            #[cfg(unix)]
            Some("--apply-service-update") if args.len()==2 && admin =>
                update::apply_service_update(std::path::Path::new(&args[1])).map(|_|String::new()),
            #[cfg(windows)]
            Some("--dns-router") if args.len()==1 && sys::is_local_system() =>
                sys::service::dispatch(routing_service::serve, routing_service::request_stop).map(|_|String::new()),
            #[cfg(windows)]
            Some("--install-service") if args.len()==2 && admin =>
                sys::service::install(&args[1], &sys::path(crate::control::OWNER_FILE)).map(|_|"Mustela VPN service installed.".into()),
            #[cfg(windows)]
            Some("--uninstall-service") if args.len()==1 && admin => sys::service::uninstall().map(|_|String::new()),
            _ => Err("Invalid internal application mode".into()),
        };
        match result { Ok(message) => { if !message.is_empty() { println!("{message}"); } 0 },
            Err(message) => {
                // The Windows build has no console, so keep setup errors where the installer can show them.
                #[cfg(windows)]
                sys::service::log(&format!("{}: {message}", args.join(" ")));
                eprintln!("{message}"); 1
            } }
    });
    result.unwrap_or(1)
}

/// Runs one desktop request and returns its JSON reply.
pub fn invoke(action: &str, arg1: &str, arg2: &str) -> String {
    std::panic::catch_unwind(|| request(&System, action, arg1, arg2))
        .unwrap_or_else(|_| failure("Internal controller error"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escaped_unicode_profile_names() {
        assert_eq!(fields(r"uuid:Montréal\: VPN\\profile:vpn"),
            vec!["uuid", "Montréal: VPN\\profile", "vpn"]);
    }
    #[test]
    fn json_escaping() {
        assert_eq!(quote("a\"\\\n\u{0}é"), "\"a\\\"\\\\\\n\\u0000é\"");
    }
    #[test]
    fn unknown_requests_fail_cleanly() {
        assert!(invoke("unsupported", "", "").contains("Unsupported operation"));
    }
}
