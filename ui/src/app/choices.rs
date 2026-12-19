//! Changing the provider, region, protocol, route and DNS choices, and
//! refreshing the region lists behind them.
use super::*;

impl App {
    pub fn select_provider(&mut self, id: &str) {
        if !VPN_PROVIDERS.contains(&id) && id != AUTO { return; }
        let changed = self.selected_provider != id;
        self.selected_provider = id.into();
        self.settings.set("provider", id);
        // Choosing Automatic compares again, also while connected elsewhere.
        if changed && id == AUTO { self.auto_pick = None; }
        if self.initialized {
            if id == "riseup" { self.refresh_regions(); }
            if id == "vpngate" { self.refresh_vpngate_regions(); }
            if id == "proton" { self.refresh_proton_regions(); }
            if id == "windscribe" { self.refresh_windscribe(true); self.refresh_windscribe_regions(); }
            if id == AUTO { self.refresh_auto_regions(); }
            if self.active_provider.is_empty() {
                let state = state_of(&self.latest, self.provider());
                self.vpn_state = if !state.is_empty() { state } else if self.provider().is_empty() { "disconnected".into() } else { "unknown".into() };
            }
            if changed { self.queue_refresh(); }
        }
    }

    pub(super) fn select_dns(&mut self, id: &str) {
        if !self.can_edit_dns() || id == self.dns_provider { return; }
        self.dns_provider = id.into();
        self.settings.set("dnsProfile", id);
        self.queue_refresh();
    }

    pub(super) fn set_region(&mut self, index: usize) {
        if index == self.region_index { return; }
        self.region_index = index;
        if let Some((_, id)) = self.regions.get(index) { let id = id.clone(); self.settings.set("region", id); }
        self.queue_refresh();
    }

    pub(super) fn set_protocol(&mut self, index: usize) {
        if index == self.protocol_index || index >= RISEUP_PROTOCOLS.len() { return; }
        self.protocol_index = index;
        self.settings.set("riseupProtocol", RISEUP_PROTOCOLS[index].0);
        self.tcp_fallback = false;
        self.refresh_regions();
        self.queue_refresh();
    }

    pub(super) fn set_warp_protocol(&mut self, index: usize) {
        if index == self.warp_protocol_index || index >= WARP_PROTOCOLS.len() { return; }
        self.warp_protocol_index = index;
        self.settings.set("warpProtocol", WARP_PROTOCOLS[index].0);
        self.masque_fallback = false;
        self.queue_refresh();
    }

    pub(super) fn set_proton_protocol(&mut self, index: usize) {
        if index == self.proton_protocol_index || index >= PROTON_PROTOCOLS.len() { return; }
        self.proton_protocol_index = index;
        self.settings.set("protonProtocol", PROTON_PROTOCOLS[index].0);
        self.stealth_fallback = false;
        self.queue_refresh();
    }

    pub(crate) fn set_dns_mode(&mut self, index: usize) {
        // Compare with the saved choice too: Cloudflare shows a saved DoQ as
        // Automatic, and picking Automatic there must replace it.
        if index == self.dns_protocol_index() && index == self.dns_mode_index { return; }
        self.dns_mode_index = index;
        self.settings.set("dnsMode", DNS_PROTOCOLS[index].0);
        self.queue_refresh();
    }

    pub(super) fn set_dns_configuration(&mut self, configuration: &str) {
        if configuration == self.dns_configuration() { return; }
        self.settings.set(&self.dns_configuration_key(), configuration);
        self.queue_refresh();
    }

    pub(super) fn set_vpngate_region(&mut self, index: usize) {
        if index == self.vpngate_region_index { return; }
        self.vpngate_region_index = index;
        if let Some((_, id)) = self.vpngate_regions.get(index) { let id = id.clone(); self.settings.set("vpngateRegion", id); }
        self.queue_refresh();
    }

    /// The selected Proton region id ("auto", or a 2-letter country code).
    pub(super) fn proton_region(&self) -> String {
        self.auto_pick_region().unwrap_or_else(|| self.proton_regions.get(self.proton_region_index).map_or_else(
            || self.settings.text("protonRegion", "auto"), |r| r.1.clone()))
    }

    /// Automatic's region setting ("auto", or a 2-letter country code).
    pub(super) fn auto_region(&self) -> String {
        self.auto_regions.get(self.auto_region_index).filter(|_| self.auto_regions.len() > 1)
            .map_or_else(|| self.settings.text("autoRegion", "auto"), |r| r.1.clone())
    }

    pub(super) fn set_auto_region(&mut self, index: usize) {
        if index == self.auto_region_index { return; }
        self.auto_region_index = index;
        if let Some((_, id)) = self.auto_regions.get(index) { let id = id.clone(); self.settings.set("autoRegion", id); }
        self.auto_pick = None;
        self.queue_refresh();
    }

    pub(super) fn set_auto_protocol(&mut self, index: usize) {
        if index == self.auto_protocol_index || index >= AUTO_PROTOCOLS.len() { return; }
        self.auto_protocol_index = index;
        self.settings.set("autoProtocol", AUTO_PROTOCOLS[index].0);
        self.auto_pick = None;
        self.queue_refresh();
    }

    /// While Automatic is selected and disconnected, compare in the
    /// background every 100 s. Round trips stay cached for 120 s (see
    /// `core/src/fastest.rs`), so a connect then picks without timing anything.
    pub(super) fn warm_automatic(&mut self) {
        // Not while an auto-connect is about to compare anyway.
        if !self.auto() || self.smoke || self.operation_busy || self.intent != Intent::None || active(&self.vpn_state)
            || self.auto_connect_pending || self.picking
            || self.auto_warmed.is_some_and(|at| at.elapsed() < Duration::from_secs(100)) { return; }
        self.auto_warmed = Some(Instant::now());
        let (region, protocol) = (self.auto_region(), AUTO_PROTOCOLS[self.auto_protocol_index].0);
        self.background(move || invoke("auto_pick", &region, protocol), |_, _| {});
    }

    /// Compare the providers, then connect to the fastest (see `finished`).
    pub(super) fn pick_automatic(&mut self) {
        let region = self.auto_region();
        let mut request = AUTO_PROTOCOLS[self.auto_protocol_index].0.to_owned();
        if !self.auto_failed.is_empty() { request.push_str(&format!(" skip={}", self.auto_failed.join(","))); }
        self.picking = true;
        self.run("auto_pick", &region, &request);
    }

    /// Takes Automatic's choice: the provider then connects as it would on its
    /// own page, with the chosen region and protocol and no fallback yet.
    pub(crate) fn apply_pick(&mut self, pick: AutoPick) {
        self.tcp_fallback = false;
        self.masque_fallback = false;
        self.stealth_fallback = false;
        self.proton_retries = 0;
        self.proton_dns_retried = false;
        self.windscribe_retries = 0;
        let state = state_of(&self.latest, &pick.provider);
        self.auto_pick = Some(pick);
        if self.active_provider.is_empty() { self.vpn_state = if state.is_empty() { "disconnected".into() } else { state }; }
    }

    /// Connects to the provider Automatic chose: Proton and WARP first set up
    /// their WireGuard profile, as a connect from their own page does.
    pub(super) fn begin_connect(&mut self) {
        if self.using_masque() { self.request_vpn(false); return; }
        if self.provider() == "proton" {
            // Automatic can revisit Proton on the other transport after a comparison.
            if self.benchmark.is_none() && self.auto_failed.iter().any(|s| s.starts_with("proton:")) {
                self.enroll_proton(" fallback");
            } else { self.start_proton_guest(); }
            return;
        }
        if self.provider() == "windscribe" { self.start_windscribe(false); return; }
        if self.provider() == "warp" && self.vpn_state == "needs_setup" {
            self.enrolling_warp = true;
            self.run("warp_enroll", "", "");
            return;
        }
        self.request_vpn(false);
    }

    /// The countries any provider serves, for Automatic's region menu. Asking
    /// also warms a Proton guest session, so Proton is compared on connect.
    pub(super) fn refresh_auto_regions(&mut self) {
        if !self.auto() || self.smoke || self.auto_regions_requested ||
            self.auto_regions_refreshed.is_some_and(|t| t.elapsed() < Duration::from_secs(300)) { return; }
        self.auto_regions_requested = true;
        self.background(|| invoke("auto_regions", "", ""), |app, reply| {
            app.auto_regions_requested = false;
            app.auto_regions_refreshed = Some(Instant::now());
            if !flag(&reply, "ok") { warn(&format!("Automatic regions: {}", text(&reply, "message"))); return; }
            let previous = app.settings.text("autoRegion", "");
            app.auto_regions = vec![("Automatic".into(), "auto".into())];
            app.auto_region_index = 0;
            for entry in reply.get("regions").and_then(Value::as_array).into_iter().flatten() {
                let Some(item) = entry.as_object() else { continue };
                let id = text(item, "id");
                app.auto_regions.push((text(item, "name"), id.clone()));
                if id == previous { app.auto_region_index = app.auto_regions.len() - 1; }
            }
        });
    }

    /// Start a Proton guest enrollment for the selected region. Each connect
    /// re-enrolls, so the region takes effect without a saved profile.
    pub(super) fn start_proton_guest(&mut self) { self.enroll_proton(""); }

    /// Enroll again on a different server, after the last one failed.
    pub(super) fn start_proton_on_another_server(&mut self) { self.enroll_proton(" another"); }

    pub(super) fn enroll_proton(&mut self, retry: &str) {
        self.enrolling_warp = true;
        let region = self.proton_region();
        let transport = if self.using_stealth() { "stealth" } else { "wireguard" };
        let transport = format!("{transport}{retry}");
        self.run("proton_enroll", &region, &transport);
    }

    pub(super) fn set_proton_region(&mut self, index: usize) {
        if index == self.proton_region_index { return; }
        self.proton_region_index = index;
        if let Some((_, id)) = self.proton_regions.get(index) { let id = id.clone(); self.settings.set("protonRegion", id); }
        // Re-enroll into the new region when Proton is already connected.
        if self.active_provider == "proton" && active(&self.vpn_state) && !self.operation_busy {
            self.restart_after_disconnect = true;
            self.request_vpn(true);
        } else {
            self.queue_refresh();
        }
    }

    pub(super) fn set_vpngate_protocol(&mut self, index: usize) {
        if index == self.vpngate_protocol_index || index >= VPNGATE_PROTOCOLS.len() { return; }
        self.vpngate_protocol_index = index;
        self.settings.set("vpngateProtocol", VPNGATE_PROTOCOLS[index].0);
        self.queue_refresh();
    }

    pub(super) fn set_route(&mut self, index: usize) {
        let slot = self.route_slot(&self.selected_provider);
        if index == self.route_index[slot] || index >= ROUTES.len() || !self.route_usable(index) { return; }
        self.route_index[slot] = index;
        self.settings.set(&format!("{}Route", self.selected_provider), ROUTES[index].0);
        self.tcp_fallback = false;
        self.masque_fallback = false;
        self.stealth_fallback = false;
        self.queue_refresh();
    }

    /// The countries VPN Gate lists servers in, from the service's copy of its list.
    pub(super) fn refresh_vpngate_regions(&mut self) {
        if self.selected_provider != "vpngate" || self.smoke || self.vpngate_regions_requested ||
            self.vpngate_regions_refreshed.is_some_and(|t| t.elapsed() < Duration::from_secs(300)) { return; }
        self.vpngate_regions_requested = true;
        self.background(|| invoke("vpngate_regions", "", ""), |app, reply| {
            app.vpngate_regions_requested = false;
            app.vpngate_regions_refreshed = Some(Instant::now());
            if !flag(&reply, "ok") { warn(&format!("VPN Gate countries: {}", text(&reply, "message"))); return; }
            let previous = app.settings.text("vpngateRegion", "");
            app.vpngate_regions = vec![("Automatic".into(), "auto".into())];
            app.vpngate_region_index = 0;
            for entry in reply.get("regions").and_then(Value::as_array).into_iter().flatten() {
                let Some(item) = entry.as_object() else { continue };
                let id = text(item, "id");
                app.vpngate_regions.push((text(item, "name"), id.clone()));
                if id == previous { app.vpngate_region_index = app.vpngate_regions.len() - 1; }
            }
        });
    }

    /// The countries Proton offers free guest servers in. Fetching the list
    /// opens a short-lived guest session, so it is cached for 30 minutes.
    pub(super) fn refresh_proton_regions(&mut self) {
        if self.selected_provider != "proton" || self.smoke || self.proton_regions_requested ||
            self.proton_regions_refreshed.is_some_and(|t| t.elapsed() < Duration::from_secs(1800)) { return; }
        self.proton_regions_requested = true;
        self.background(|| invoke("proton_regions", "", ""), |app, reply| {
            app.proton_regions_requested = false;
            app.proton_regions_refreshed = Some(Instant::now());
            if !flag(&reply, "ok") { warn(&format!("Proton regions: {}", text(&reply, "message"))); return; }
            let previous = app.settings.text("protonRegion", "");
            app.proton_regions = vec![("Automatic".into(), "auto".into())];
            app.proton_region_index = 0;
            for entry in reply.get("regions").and_then(Value::as_array).into_iter().flatten() {
                let Some(item) = entry.as_object() else { continue };
                let id = text(item, "id");
                app.proton_regions.push((text(item, "name"), id.clone()));
                if id == previous { app.proton_region_index = app.proton_regions.len() - 1; }
            }
        });
    }

    pub(super) fn refresh_regions(&mut self) {
        if self.selected_provider != "riseup" || self.smoke { return; }
        let transport = self.protocol().to_owned();
        if !self.regions_requested.is_empty() || (self.regions_protocol == transport &&
            self.regions_refreshed.is_some_and(|t| t.elapsed() < Duration::from_secs(300))) { return; }
        self.regions_requested = transport.clone();
        let request = transport.clone();
        self.background(move || invoke("riseup_regions", &request, ""), move |app, reply| {
            app.regions_requested.clear();
            if transport != app.protocol() { app.refresh_regions(); return; }
            if !flag(&reply, "ok") {
                app.region_tip = text(&reply, "message");
                if app.regions_protocol == transport { app.regions_refreshed = Some(Instant::now()); }
                return;
            }
            let previous = app.settings.text("region", "");
            app.regions = vec![("Automatic".into(), "auto".into())];
            app.region_index = 0;
            for entry in reply.get("regions").and_then(Value::as_array).into_iter().flatten() {
                let Some(item) = entry.as_object() else { continue };
                let id = text(item, "id");
                app.regions.push((text(item, "name"), id.clone()));
                if id == previous { app.region_index = app.regions.len() - 1; }
            }
            if app.region_index > 0 { let id = app.regions[app.region_index].1.clone(); app.settings.set("region", id); }
            app.regions_protocol = transport;
            app.regions_refreshed = Some(Instant::now());
            app.region_tip = "Regions advertised by Riseup for the selected protocol.".into();
        });
    }
}
