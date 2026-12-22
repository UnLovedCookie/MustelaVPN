//! The request channel between the desktop and the service: a Unix socket on
//! Linux, a named pipe on Windows. The desktop sends one text request per
//! connection (`request`, `read_service_data`); the service checks that it
//! comes from the authorized user and answers `ok`, `data\n...` or an error.
use crate::System;
use crate::sys::{self, ipc};
use std::{fs, io, sync::{atomic::{AtomicBool, Ordering}, OnceLock}, thread, time::{Duration, Instant}};

pub(crate) const OWNER_FILE: &str = "/usr/local/mustela/owner";
const MAX_REQUEST: u64 = 32_768;

/// The desktop user the installer authorized: a UID on Linux, a SID on Windows.
pub(crate) fn owner() -> Option<String> {
    let owner = fs::read_to_string(sys::path(OWNER_FILE)).ok()?.trim().to_owned();
    let valid = if cfg!(windows) { owner.starts_with("S-1-") && owner != "S-1-5-18" }
        else { owner.parse::<u32>().is_ok_and(|uid| uid != 0) };
    valid.then_some(owner)
}

pub(crate) fn available() -> bool {
    owner() == Some(sys::user_id()) && ipc::available()
}

pub(crate) fn request(message: &str) -> Result<(), String> {
    exchange(message, false).map(drop)
}

type Handler = fn(&str) -> Option<Result<String, String>>;

/// The service's own request handler, set by `start`: its requests (Automatic's comparison asks for
/// Proton's and WARP's timings) are answered in process instead of through its socket. Only `start`
/// may name the handler, or the desktop links the service's Tor, SQLite and tunnels (15 MB).
static IN_PROCESS: OnceLock<Handler> = OnceLock::new();

pub(crate) fn read_service_data(request: &str) -> Result<String, String> {
    if let Some(reply) = IN_PROCESS.get().and_then(|handle| handle(request)) {
        return reply.map(|reply| reply.strip_prefix("data\n").map_or(reply.clone(), str::to_owned));
    }
    exchange(request,true)
}

pub(crate) fn fetch_https(resource: &str) -> Result<String, String> {
    read_service_data(&format!("https {resource}"))
}

fn exchange(message: &str, expect_data: bool) -> Result<String, String> {
    let cancellable = crate::attempt::source() == crate::attempt::DESKTOP
        && ["wireguard ", "openvpn ", "masque ", "masque-prepare", "warp-enroll", crate::warp::RECOVER, "https ", "riseup-prepare", "wireguard-endpoint ",
            "wireguard-layer ", "masque-layer ", crate::masque::ENDPOINT_REQUEST, "openvpn-vpngate ", "proton-enroll ", crate::wireguard::WINDSCRIBE_ENROLL, crate::vpngate::RESOURCE]
            .iter().any(|prefix| message.starts_with(prefix));
    if cancellable && crate::attempt::cancelled() {
        return Err(crate::attempt::CANCELLED.into());
    }
    let mut stream = ipc::Client::connect().map_err(|e| {
        if cfg!(windows) && e.kind() == std::io::ErrorKind::NotFound {
            return "The Mustela VPN service is not running. Reinstall Mustela VPN, or start the \"Mustela VPN Service\" in Services. \
                Details are in C:\\ProgramData\\MustelaVPN\\service.log.".to_string();
        }
        format!("Mustela VPN firewall service is unavailable: {e}")
    })?;
    // A release download can take several minutes.
    // A Windscribe account request may try an entry layer after another.
    let seconds = if windscribe_routed_request(message) || message.starts_with(crate::wireguard::WINDSCRIBE_ENROLL) { 240 }
        else if message.starts_with("release-download ") || message.starts_with("service-update ") { 1000 }
        else if message == "sync" || cancellable || message == "masque-prepare" || message.starts_with("https ")
        || message.starts_with("wireguard ") || message.starts_with("openvpn ") || message.starts_with("masque ")
        || message.starts_with("wireguard-layer ") || message.starts_with("masque-layer ") || message.starts_with("openvpn-vpngate ") || message == crate::vpngate::RESOURCE
        || message == crate::proton::REGIONS || crate::service_api::windscribe_account_request(message)
        { 90 } else { 16 };
    stream.send(message.as_bytes()).map_err(|e| e.to_string())?;
    let mut output = Vec::new();
    let mut buffer = [0; 1024];
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        if cancellable && crate::attempt::cancelled() {
            drop(stream);
            // The service handles requests in order. Wait for the abandoned
            // request to finish rolling back before another connect is allowed.
            crate::attempt::scoped(-1, || request("sync"))?;
            return Err(crate::attempt::CANCELLED.into());
        }
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(size) if output.len() + size <= (if expect_data { 65_544 } else { 4096 }) =>
                output.extend_from_slice(&buffer[..size]),
            Ok(_) => return Err("Mustela VPN service response is too long.".into()),
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
                && Instant::now() < deadline => {},
            Err(error) => return Err(error.to_string()),
        }
    }
    let reply = String::from_utf8_lossy(&output);
    match reply.as_ref() {
        "ok" if expect_data && message.starts_with(crate::wireguard::WINDSCRIBE_ENROLL) =>
            Ok(crate::object(&[("message", crate::quote("Windscribe profile ready."))])),
        "ok" if !expect_data => Ok(String::new()),
        data if expect_data && data.starts_with("data\n") => Ok(data[5..].into()),
        "" => Err("No response from the Mustela VPN firewall service.".into()),
        _ => Err(reply.into_owned()),
    }
}

/// Windscribe requests that make or sign in to an account. They run through an
/// entry layer (see `windscribe::routed`), which is a tunnel, so they are
/// handled in order with the other tunnel requests.
fn windscribe_routed_request(message: &str) -> bool {
    use crate::windscribe::*;
    message == SIGNUP || message.starts_with(LOGIN) || message.starts_with(CAPTCHA)
}

pub(crate) fn start(stop: &'static AtomicBool) -> Result<Option<thread::JoinHandle<()>>, String> {
    let Some(uid) = owner() else { return Ok(None); };
    let listener = ipc::Listener::bind()?;
    let _ = IN_PROCESS.set(crate::service_api::handle);
    Ok(Some(thread::spawn(move || {
        let mut recovery = None;
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok(mut stream) => {
                    if stop.load(Ordering::Relaxed) { break; }
                    let request = stream.read_request(MAX_REQUEST);
                    if stream.peer().as_deref() != Some(uid.as_str()) { continue; }
                    if let Some(args) = request.as_deref().and_then(|message| message.strip_prefix("release-download ")) {
                        let args = args.to_owned();
                        thread::spawn(move || {
                            let reply = crate::attempt::scoped(stream.source(), || crate::update::stage(&args))
                                .map(|path| format!("data\n{}", path.display()))
                                .unwrap_or_else(|error| error);
                            stream.reply(reply.as_bytes());
                        });
                        continue;
                    }
                    // Automatic's Proton comparison times servers for up to
                    // a second, so it runs beside other requests.
                    if let Some(args) = request.as_deref().and_then(|message| message.strip_prefix(crate::proton::FASTEST)) {
                        let args = args.to_owned();
                        thread::spawn(move || {
                            let reply = crate::service_api::proton_fastest(&args).unwrap_or_else(|error| error);
                            stream.reply(reply.as_bytes());
                        });
                        continue;
                    }
                    // WARP's handshake timing waits up to a second for the network.
                    if request.as_deref() == Some(crate::auto::HANDSHAKE_REQUEST) {
                        thread::spawn(move || {
                            let reply = crate::handshake_probe::service_warp().map(|data| format!("data\n{data}")).unwrap_or_else(|error| error);
                            stream.reply(reply.as_bytes());
                        });
                        continue;
                    }
                    if request.as_deref() == Some(crate::auto::MASQUE_REQUEST) {
                        thread::spawn(move || {
                            let reply = crate::masque_speed::service().map(|data| format!("data\n{data}")).unwrap_or_else(|error| error);
                            stream.reply(reply.as_bytes());
                        });
                        continue;
                    }
                    if let Some(args) = request.as_deref().and_then(|message| message.strip_prefix(crate::windscribe::FASTEST)) {
                        let args = args.to_owned();
                        thread::spawn(move || {
                            let reply = crate::service_api::windscribe_fastest(&args).unwrap_or_else(|error| error);
                            stream.reply(reply.as_bytes());
                        });
                        continue;
                    }
                    // Downloads (provider lists, setup files) can take seconds
                    // over Tor. They change no tunnel state, so they run beside
                    // other requests: a background refresh used to hold up the
                    // next connect until it finished (5 to 10 s for Riseup).
                    if let Some(message) = request.as_deref().filter(|message| crate::service_api::is_download(message) && !windscribe_routed_request(message)) {
                        let message = message.to_owned();
                        thread::spawn(move || {
                            let reply = crate::attempt::scoped(stream.source(), || crate::service_api::download(&message))
                                .unwrap_or_else(|error| error);
                            stream.reply(reply.as_bytes());
                        });
                        continue;
                    }
                    // Automatic's whole comparison, with the offline kill switch open to its probes.
                    if let Some(args) = request.as_deref().and_then(|message| message.strip_prefix(crate::auto::SERVICE_PICK)) {
                        let args = args.to_owned();
                        thread::spawn(move || {
                            let (region, choice) = args.split_once(' ').unwrap_or((&args, "auto"));
                            let reply = crate::attempt::scoped(stream.source(), || {
                                crate::kill_switch::with_probe_window(|| crate::auto::pick(region, choice, &|_, _| None)).and_then(|picked| picked)
                            }).map(|data| format!("data\n{data}")).unwrap_or_else(|error| error);
                            stream.reply(reply.as_bytes());
                        });
                        continue;
                    }
                    if let Some(tag) = request.as_deref().and_then(|message| message.strip_prefix("service-update ")) {
                        let tag = tag.to_owned();
                        thread::spawn(move || {
                            let reply = crate::attempt::scoped(stream.source(), || crate::update::update_service(&tag))
                                .map(|()| String::from("ok"))
                                .unwrap_or_else(|error| error);
                            stream.reply(reply.as_bytes());
                        });
                        continue;
                    }
                    let response = if let Some(message) = request {
                        let result = crate::attempt::scoped(stream.source(), || {
                            if message == crate::warp::RECOVER {
                                let renewed = match recovery.take() {
                                    Some(action) => crate::warp::Recovery::run(action)?,
                                    None => false,
                                };
                                return Ok(if renewed { "data\nrenewed" } else { "data\nunchanged" }.to_owned());
                            }
                            if windscribe_routed_request(&message) { return crate::service_api::download(&message); }
                            if message == "warp-enroll" {
                                return crate::wireguard::service_enroll_warp().map(|()| String::from("ok"));
                            }
                            if let Some(request) = message.strip_prefix("proton-enroll") {
                                return crate::wireguard::service_enroll_proton(request.trim()).map(|()| String::from("ok"));
                            }
                            if let Some(request) = message.strip_prefix(crate::wireguard::WINDSCRIBE_ENROLL) {
                                return crate::wireguard::service_enroll_windscribe(request.trim());
                            }
                            if message == crate::masque::ENDPOINT_REQUEST {
                                return crate::masque::endpoint().map(|endpoint| format!("data\n{endpoint}"));
                            }
                            if let Some(id) = message.strip_prefix("wireguard-endpoint ") {
                                let provider=crate::wireguard::Provider::from_id(id).ok_or("Unknown WireGuard provider")?;
                                // A second line marks a Proton Stealth (TCP) peer for the kill switch.
                                let stealth = if crate::wireguard::stealth(provider) { "\nstealth" } else { "" };
                                return crate::wireguard::pinned_profile(provider,false)
                                    .map(|(_,endpoint)| format!("data\n{endpoint}{stealth}"));
                            }
                            if let Some(payload)=message.strip_prefix("wireguard-import ") {
                                let (id,profile)=payload.split_once(' ').ok_or("Missing WireGuard profile")?;
                                let provider=crate::wireguard::Provider::from_id(id).ok_or("Unknown WireGuard provider")?;
                                return crate::wireguard::service_import(provider,profile).map(|()| String::from("ok"));
                            }
                            if message=="riseup-prepare" {
                                return crate::riseup::service_credentials().map(|()| String::from("ok"));
                            }
                            if let Some(result) = tunnel_request(&message) {
                                if message.starts_with("wireguard ") || message.starts_with("masque ") || message.starts_with("masque-layer ") {
                                    recovery = result.as_ref().err().and_then(|e| crate::warp::Recovery::from_failure(&message, e));
                                    if recovery.is_some() { return result.map(|_| String::from("ok")).map_err(|e| format!("{}{e}", crate::warp::RETRY)); }
                                }
                                return result.map(|_| String::from("ok"));
                            }
                            crate::kill_switch::apply(&System, &message).map(|()| String::from("ok"))
                        });
                        let result = result.and_then(|reply| {
                            if matches!(message.as_str(),"lock"|"unlock"|"tor-setup-on"|"tor-setup-off") ||
                                message.starts_with("live ") || message.starts_with("live-masque ") { crate::kill_switch::publish_preferences()?; }
                            if message == "unlock" && crate::openvpn::active().is_none()
                                && crate::gota::active().is_none() && crate::masque::active().is_none() {
                                crate::routing_service::cleanup()?;
                            }
                            Ok(reply)
                        });
                        result.unwrap_or_else(|error| error)
                    } else { "Invalid firewall request.".into() };
                    stream.reply(response.as_bytes());
                    crate::routing_service::notify_change();
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                // A Windows pipe client can disconnect before its connection completes.
                Err(e) if cfg!(windows) && !stop.load(Ordering::Relaxed) => {
                    eprintln!("Mustela VPN firewall listener: {e}");
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => { eprintln!("Mustela VPN firewall listener: {e}"); break; }
            }
        }
        drop(listener);
    })))
}

/// Ends the request thread. A request still running (a connect, a Tor
/// sign-up) is not waited for beyond a few seconds: systemd kills a service
/// that takes 30 s to stop, before it can remove its tunnel and firewall.
pub(crate) fn stop(handle: thread::JoinHandle<()>) {
    ipc::wake();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !handle.is_finished() {
        if Instant::now() >= deadline {
            eprintln!("Mustela VPN: stopping without waiting for the request in progress");
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = handle.join();
}

/// Starts or stops a tunnel or an entry layer; None for any other request.
fn tunnel_request(message: &str) -> Option<Result<(), String>> {
    let (name, args) = message.split_once(' ').unwrap_or((message, ""));
    Some(match name {
        "wireguard" => crate::gota::start(args),
        "wireguard-layer" => crate::gota::start_layer(args),
        "openvpn" => crate::openvpn::start(args),
        "openvpn-vpngate" => crate::openvpn::start_vpngate(args),
        "masque" => {
            let Some((mode, guard @ ("guard" | "open"))) = args.split_once(' ') else { return Some(Err("Invalid MASQUE request".into())); };
            crate::masque::start(mode, guard == "guard")
        }
        "masque-layer" => crate::masque::start_layer(args),
        "masque-prepare" if args.is_empty() => crate::masque::endpoint().map(drop),
        "live-masque" if args == crate::masque::DEVICE && crate::masque::active().is_some() =>
            crate::masque::endpoint().and_then(|endpoint| crate::kill_switch::apply(&System,
                &format!("live {}", crate::kill_switch::masque_rule(args, endpoint)))),
        "live-masque" => Err("No active MASQUE tunnel".into()),
        // Stopping a tunnel stops the entry layer it ran inside too.
        "wireguard-stop" if args.is_empty() => {
            let started = Instant::now();
            let stopped = crate::gota::stop();
            crate::timing("WireGuard stop", started);
            let result = stopped.and_then(|()| after_tunnel_stopped(Ok(())));
            crate::timing("WireGuard disconnect in the service", started);
            result
        }
        "openvpn-stop" if args.is_empty() => crate::openvpn::stop().and_then(|()| after_tunnel_stopped(Ok(()))),
        // A MASQUE exit resets the firewall and DNS even when it fails to stop.
        "masque-stop" if args.is_empty() => after_tunnel_stopped(crate::masque::stop()),
        _ => return None,
    })
}

/// After a tunnel stops: its entry layer, the firewall and DNS.
fn after_tunnel_stopped(tunnel: Result<(), String>) -> Result<(), String> {
    let tunnel = tunnel.and_then(|()| crate::layer::stop_service());
    let firewall = crate::kill_switch::after_disconnect_service();
    tunnel.and(firewall).and(crate::routing_service::cleanup())
}
