//! What the window shows: the choices the settings select and the derived View.
use super::*;

impl App {

    /// Whether the Automatic provider is selected.
    pub(super) fn auto(&self) -> bool { self.selected_provider == AUTO }
    /// The provider that connects: the selected one, or Automatic's choice
    /// ("" before Automatic has compared).
    pub(crate) fn provider(&self) -> &str {
        if self.auto() { self.auto_pick.as_ref().map_or("", |pick| pick.provider.as_str()) } else { &self.selected_provider }
    }
    /// A provider's "VPN protocol" setting. Under Automatic it is the protocol
    /// the comparison measured fastest ("auto" before it has compared).
    pub(super) fn protocol_setting(&self, provider: &str) -> &'static str {
        if self.auto() {
            let chosen = self.auto_pick.as_ref().filter(|pick| pick.provider == provider).map(|pick| pick.protocol.as_str());
            return match chosen {
                Some("wireguard") => "wireguard", Some("stealth") => "stealth", Some("masque") => "masque",
                Some("udp") => "udp", Some("tcp") => "tcp", _ => "auto",
            };
        }
        match provider {
            "riseup" => RISEUP_PROTOCOLS[self.protocol_index].0,
            "warp" => WARP_PROTOCOLS[self.warp_protocol_index].0,
            "proton" => PROTON_PROTOCOLS[self.proton_protocol_index].0,
            // Windscribe connects over WireGuard only.
            "windscribe" => "wireguard",
            "vpngate" => VPNGATE_PROTOCOLS[self.vpngate_protocol_index].0,
            _ => "auto",
        }
    }
    /// The region id Automatic chose, under Automatic.
    pub(super) fn auto_pick_region(&self) -> Option<String> {
        self.auto().then(|| self.auto_pick.as_ref().map_or_else(|| "auto".to_owned(), |pick| pick.region.clone()))
    }
    /// Riseup's OpenVPN transport before any fallback: Automatic starts with UDP.
    pub(super) fn protocol(&self) -> &'static str { if self.protocol_setting("riseup") == "tcp" { "tcp" } else { "udp" } }
    pub(super) fn route_slot(&self, provider: &str) -> usize { VPN_PROVIDERS.iter().position(|p| *p == provider).unwrap_or(0) }
    /// The provider's "Route through" choice, as a ROUTES index. Automatic
    /// connects directly.
    pub(super) fn route(&self, provider: &str) -> usize { if self.auto() { 0 } else { self.route_index[self.route_slot(provider)] } }
    /// Automatic picks the transport and may fall back to another one, but a
    /// routed connection already gets past the network through its entry
    /// layer, so it keeps to UDP and skips the TCP-over-TCP fallback.
    pub(super) fn automatic_fallback(&self, provider: &str) -> bool {
        self.route(provider) == 0 && matches!(provider, "riseup" | "warp" | "proton") && self.protocol_setting(provider) == "auto"
    }
    /// Proton over Stealth (WireGuard over TLS): chosen, or Automatic after
    /// WireGuard failed on this network.
    pub(super) fn using_stealth(&self) -> bool {
        match self.protocol_setting("proton") {
            "stealth" => true,
            "auto" => self.stealth_fallback,
            _ => false,
        }
    }
    /// The saved protocol, or Automatic where this provider and filtering
    /// choice do not offer it (DoQ on Cloudflare, DNSCrypt on Control D).
    pub(super) fn dns_protocol_index(&self) -> usize {
        if self.dns_protocol_available(self.dns_mode_index) { self.dns_mode_index } else { 0 }
    }
    pub(super) fn dns_protocol_available(&self, index: usize) -> bool {
        mustela_core::valid_dns_mode(&format!("{}-{}", self.dns_configuration(), DNS_PROTOCOLS[index].0))
    }
    pub(super) fn dns_configuration_key(&self) -> String {
        format!("dnsConfiguration.{}", self.dns_provider)
    }
    pub(super) fn dns_configuration(&self) -> &str {
        let saved = self.settings.string(&self.dns_configuration_key());
        if let Some((id, _)) = mustela_core::dns_configurations(&self.dns_provider).find(|(id, _)| saved == Some(*id)) {
            id
        } else {
            &self.dns_provider
        }
    }
    pub fn dns_selection(&self) -> String {
        format!("{}-{}", self.dns_configuration(), DNS_PROTOCOLS[self.dns_protocol_index()].0)
    }
    pub(super) fn system_owns_dns(&self) -> bool { flag(&self.dns_state, "global_route") }
    pub(super) fn default_dns(&self) -> bool { self.dns_provider == "default" }
    pub(super) fn custom_dns(&self) -> bool { !self.default_dns() }
    pub(super) fn active_transition(&self) -> bool { self.vpn_state == "connecting" || self.vpn_state == "disconnecting" }
    pub(super) fn can_edit_dns(&self) -> bool {
        self.initialized && !self.operation_busy && self.intent == Intent::None && !self.active_transition()
    }
    pub(super) fn using_masque(&self) -> bool {
        self.provider() == "warp" && match self.protocol_setting("warp") {
            "masque" => true,
            // Automatic uses MASQUE inside Proton Stealth.
            "auto" => self.masque_fallback || self.layer_entry() == "stealth",
            _ => false,
        }
    }
    pub(super) fn using_wireguard(&self) -> bool { !matches!(self.provider(), "riseup" | "vpngate") }
    /// The entry layer for the selected provider: "" for Direct, or for a
    /// choice this provider cannot run inside.
    pub(super) fn layer_entry(&self) -> &'static str {
        let route = self.route(self.provider());
        if route == 0 || !self.route_usable(route) { "" } else { ROUTES[route].0 }
    }
    /// `route_available` for the selected provider and its protocol: WARP
    /// runs inside Proton Stealth over MASQUE (Automatic picks it), not over
    /// WireGuard, which shares Stealth's engine.
    pub(super) fn route_usable(&self, index: usize) -> bool {
        route_available(self.provider(), index) && !(self.provider() == "warp" && index == STEALTH
            && self.protocol_setting("warp") == "wireguard")
    }
    pub(super) fn dns_matches_selection(&self) -> bool {
        flag(&self.dns_state, "selected") && text(&self.dns_state, "mode") == self.dns_selection()
    }

    pub fn connection_options(&self) -> String {
        let region = if let Some(region) = self.auto_pick_region() { region }
        else if self.regions_protocol == self.protocol() {
            self.regions.get(self.region_index).map_or("auto".to_owned(), |r| r.1.clone())
        } else { self.settings.text("region", "auto") };
        let transport = if self.using_masque() { "endpoint/masque".to_owned() }
            else if self.provider() == "proton" && self.using_stealth() { "endpoint/stealth".to_owned() }
            else if self.using_wireguard() { "endpoint/wireguard".to_owned() }
            else if self.provider() == "vpngate" {
                let country = self.auto_pick_region().unwrap_or_else(|| self.vpngate_regions.get(self.vpngate_region_index)
                    .map_or_else(|| self.settings.text("vpngateRegion", "auto"), |r| r.1.clone()));
                let protocol = match self.protocol_setting("vpngate") {
                    "auto" if !self.layer_entry().is_empty() => "udp",
                    protocol => protocol,
                };
                format!("{country}/{protocol}")
            }
            else { format!("{region}/{}", if self.tcp_fallback { "tcp" } else { self.protocol() }) };
        let entry = self.layer_entry();
        let entry = if entry.is_empty() { String::new() } else { format!("{entry}>") };
        format!("{entry}{transport}/{}{}", if self.default_dns() { "default".to_owned() } else { self.dns_selection() },
            if self.offline_lock { "/guard" } else { "" })
    }

    // ----- Derived view -----

    pub fn view(&self) -> View {
        let mut display = self.vpn_state.as_str();
        if self.intent == Intent::Connect && display != "connected" { display = "connecting"; }
        if self.intent == Intent::Disconnect && display != "disconnected" { display = "disconnecting"; }
        let online = self.vpn_state == "connected" && self.intent != Intent::Disconnect;
        let engaged = active(&self.vpn_state) || self.intent != Intent::None;
        let changing = self.active_transition() || self.intent != Intent::None || self.enrolling_warp || self.restart_after_disconnect;
        let ready = self.initialized && self.vpn_state != "unknown" && self.vpn_state != "unavailable";
        let mut text = if self.picking { "Finding the fastest VPN…" } else if self.windscribe_busy { "Setting up Windscribe…" } else if self.enrolling_warp { match self.provider() { "proton" => "Connecting to Proton…", "windscribe" => "Connecting to Windscribe…", _ => "Registering WARP…" } } else { match display {
            "connected" => match self.dns_setup { DnsSetup::Failed => "VPN active", DnsSetup::Confirmed => "Connected", DnsSetup::Pending => "Applying DNS…" },
            "connecting" => "Connecting…",
            "disconnecting" => "Disconnecting…",
            "disconnected" | "needs_setup" => if self.firewall_armed { "Traffic blocked" } else { "Disconnected" },
            "unavailable" => "Service unavailable",
            _ => if self.initialized { "Status unavailable" } else { "Checking…" },
        } };
        if self.restart_after_disconnect { text = "Reconnecting…"; }
        if self.cancelling { text = "Cancelling…"; }
        let profile_missing = self.selected_provider == "proton" && display == "needs_setup";
        let connecting = self.picking || self.enrolling_warp || display == "connecting";
        let phase = if online { Phase::Online } else if connecting { Phase::Connecting } else if profile_missing { Phase::Missing } else { Phase::Idle };
        let can_cancel = self.operation_busy && (self.intent == Intent::Connect || self.enrolling_warp || self.picking) && !self.cancelling;
        let power_enabled = can_cancel || (!self.operation_busy && !self.windscribe_busy && ready && display != "disconnecting");
        let power_name = if can_cancel { "Cancel connection" } else if engaged { "Disconnect VPN" } else { "Connect VPN" };
        let system_route = self.system_owns_dns();
        let dns_on = !system_route && flag(&self.dns_state, "running") && flag(&self.dns_state, "selected");
        let mode = super::text(&self.dns_state, "mode");
        let (configuration, configured_protocol) = mode.split_once('-').unwrap_or((mode.as_str(), ""));
        let winner = super::text(&self.dns_state, "resolver");
        let id = if winner.is_empty() { configuration } else { winner.as_str() };
        let active_dns = if dns_on {
            let provider = id.split_once('_').map_or(id, |(provider, _)| provider);
            let title = dns_title(provider);
            if !winner.is_empty() || id != provider {
                mustela_core::dns_configurations(provider).find(|(configuration, _)| *configuration == id)
                    .map_or_else(|| title.to_owned(), |(_, label)| format!("{title} ({label})"))
            } else {
                title.to_owned()
            }
        } else if self.default_dns() && online && !system_route { "VPN Default".into() } else { "System DNS".into() };
        let endpoint = if online && !self.active_provider.is_empty() {
            let protocol = super::text(&self.dns_state, "protocol");
            let reported = if system_route {
                Some(("system", ""))
            } else if dns_on && !id.is_empty() {
                Some((id, if protocol.is_empty() { configured_protocol } else { protocol.as_str() }))
            } else {
                None
            };
            route_summary_with_dns(&self.active_provider, &self.active_options, reported)
        } else if self.auto() {
                // Automatic compares again on every connect, so until then it names no provider.
                let dns = if self.default_dns() { "default".to_owned() } else { self.dns_selection() };
                route_summary(AUTO, &format!("auto/auto/{dns}"))
            }
            else { route_summary(&self.selected_provider, &self.connection_options()) };
        let benchmarking = self.benchmark.is_some();
        let editable = self.can_edit_dns() && !benchmarking;
        let open = !self.operation_busy && !self.active_transition() && !benchmarking;
        let power_enabled = power_enabled && !benchmarking;
        View {
            text: self.benchmark_status().unwrap_or_else(|| text.into()),
            phase, online, engaged, changing, can_cancel, power_enabled, power_name,
            power_tip: if profile_missing { "Connect as a Proton guest".into() } else { power_name.into() },
            profile_missing,
            state_tip: if online && self.dns_setup == DnsSetup::Failed && system_route {
                "The system resolver owns the default DNS route.".into() } else { String::new() },
            endpoint,
            endpoint_tip: if self.default_dns() { "DNS is configured by the VPN provider.".into() }
                else if self.dns_state.is_empty() { "Checking the active resolver".into() }
                else { format!("Active resolver: {active_dns}") },
            location: if online { self.connected_location() } else { String::new() },
            show_duration: online && self.connected_clock.is_some(),
            offline_lock_enabled: self.initialized && !self.operation_busy && self.intent == Intent::None && (online || !engaged),
            tor_enabled: self.initialized && !self.operation_busy && self.intent == Intent::None,
            providers_enabled: open,
            dns_editable: editable,
            custom_dns: self.custom_dns(),
            region_enabled: open && self.regions.len() > 1 && self.regions_protocol == self.protocol(),
            protocol_enabled: open,
            wireguard_setup_visible: self.selected_provider == "warp" && ready && !engaged,
            wireguard_setup_enabled: !self.operation_busy && !self.choosing_profile,
            tray_action: if can_cancel { "Cancel connection" } else if engaged { "Disconnect" } else { "Connect" },
            interval: if self.intent != Intent::None || (online && self.dns_setup == DnsSetup::Pending) || self.active_transition() {
                Duration::from_millis(250) } else if self.window_visible { Duration::from_secs(5) } else { Duration::from_secs(30) },
        }
    }

    /// Riseup reports its gateway's city; WireGuard and MASQUE report the exit
    /// country and the Cloudflare data center seen by the egress check.
    pub(super) fn connected_location(&self) -> String {
        let provider = if self.active_provider.is_empty() { self.provider() } else { &self.active_provider };
        if provider.is_empty() { return String::new(); }
        let state = child(&self.latest, provider);
        let city = text(&state, "city");
        let via = match text(&state, "via").as_str() {
            "masque" => " · via Warp MASQUE", "stealth" => " · via Proton Stealth", "warp" => " · via Cloudflare WARP", "proton" => " · via Proton VPN",
            "windscribe" => " · via Windscribe", _ => "",
        };
        if !city.is_empty() { return format!("Location: {city}{via}"); }
        let code = text(&state, "country");
        let country = if code.is_empty() { String::new() } else { country_name(&code) };
        let colo = text(&state, "colo");
        if provider == "warp" && !colo.is_empty() {
            return if country.is_empty() { format!("Location: Cloudflare {colo}") } else { format!("Location: {country} · Cloudflare {colo}") };
        }
        if country.is_empty() { String::new() } else { format!("Location: {country}") }
    }

    pub(super) fn duration_text(&self) -> String {
        let Some(clock) = self.connected_clock else { return String::new() };
        let seconds = self.connected_base + clock.elapsed().as_secs() as i64;
        format!("Connected for {:02}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60)
    }
}
