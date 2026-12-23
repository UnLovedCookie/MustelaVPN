//! What the desktop window asks for (`invoke`): connecting, disconnecting,
//! status, regions, sign-ins and updates. Privileged work goes on to the
//! service through `control`. Android's counterpart is android/native/src/controller.rs.
use crate::*;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum State { Connected, Connecting, Disconnected, NeedsSetup }
impl State {
    fn name(&self) -> &'static str {
        match self {
            Self::Connected => "connected", Self::Connecting => "connecting",
            Self::Disconnected => "disconnected",
            Self::NeedsSetup => "needs_setup",
        }
    }
}
pub(crate) fn status<R: Runner>(runner: &R, provider: &str) -> Result<String, String> {
    let (state, detail) = match provider {
        "warp" if masque::active().is_some() => (State::Connected,"MASQUE · verified WARP egress".into()),
        "riseup" => riseup::status(runner)?,
        "vpngate" => vpngate_connect::status(),
        id => wireguard::status(wireguard::Provider::from_id(id).ok_or("Unknown provider")?),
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

pub(crate) fn change<R: Runner + Sync>(runner: &R, connect: bool, provider: &str, value: &str) -> Result<String, String> {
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

pub(crate) fn snapshot<R: Runner + Sync>(r: &R) -> String {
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
pub(crate) fn enable_lock<R:Runner>(r:&R)->Result<String,String>{
    let device = TUNNEL;
    if tunnel_has_ipv4_route(device) {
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
pub(crate) fn check_updates<R: Runner>(r: &R) -> String {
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
        "start_update" => crate::control::request(&format!("service-update {arg1}")).map(|_| success("")),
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

/// Runs one desktop request and returns its JSON reply.
pub fn invoke(action: &str, arg1: &str, arg2: &str) -> String {
    std::panic::catch_unwind(|| request(&System, action, arg1, arg2))
        .unwrap_or_else(|_| failure("Internal controller error"))
}
