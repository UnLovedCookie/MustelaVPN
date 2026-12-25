//! Changing the provider, region, protocol, route and DNS choices, and
//! refreshing the region lists behind them.
use super::*;

/// A country or place a provider lists, with its flag and where it is on the map.
pub(crate) struct Region { pub(super) name: String, id: String, pub(super) flag: Option<usize>, pub(super) spot: Option<(f32, f32)> }

impl Region {
    fn new(name: String, id: String, country: &str) -> Self {
        let country = if country.is_empty() { id.to_lowercase() } else { country.to_owned() };
        Self { flag: mustela_core::map::flag(&country), spot: mustela_core::map::place(&country, &name), name, id }
    }
}

/// One provider's choices on the VPN page: its region menu, and the index of
/// its "VPN protocol" and "Route through" choices.
#[derive(Default)]
pub(crate) struct Menus {
    /// The regions the provider listed, without Automatic.
    pub(super) listed: Vec<Region>,
    /// What `listed` was requested with: Riseup's regions differ between UDP and TCP.
    listed_for: String,
    /// The chosen region: 0 is Automatic, 1 the first of `listed`.
    region_index: usize,
    refreshed: Option<Instant>,
    requested: bool,
    protocol_index: usize,
    pub(super) route: usize,
}

/// Where a provider is in `providers::VPN`, and so in `App::menus`.
fn slot(provider: &str) -> usize { providers::VPN.iter().position(|card| card.id == provider).unwrap_or(0) }

/// The settings key for a provider's region. Riseup's predates the others.
fn region_key(provider: &str) -> String { if provider == "riseup" { "region".into() } else { format!("{provider}Region") } }

impl Menus {
    pub(super) fn load(settings: &Settings, card: &providers::Card) -> Self {
        let saved = settings.string(&format!("{}Protocol", card.id))
            // "masque" was Warp MASQUE's own choice before it joined Proton Stealth's.
            .map(|id| if card.id == AUTO && id == "masque" { "stealth" } else { id });
        Self { protocol_index: choice(card.protocols, saved), route: saved_route(settings, card.id), ..Self::default() }
    }
    pub(super) fn region_index(&self) -> usize { self.region_index }
    pub(super) fn chosen(&self) -> Option<&Region> { self.region_index.checked_sub(1).and_then(|index| self.listed.get(index)) }
    /// The chosen region's flag and name. Before the list has loaded, a saved country's.
    pub(super) fn region_name(&self, settings: &Settings, provider: &str) -> (Option<usize>, String) {
        let saved = self.region(settings, provider);
        if let Some(region) = self.chosen() { (region.flag, region.name.clone()) }
        else if saved.len() == 2 { (mustela_core::map::flag(&saved), mustela_core::country_name(&saved)) } else { (None, "Automatic".into()) }
    }
    /// The chosen region's id, or the saved one until the provider's list has loaded.
    pub(super) fn region(&self, settings: &Settings, provider: &str) -> String {
        if self.listed.is_empty() { return settings.text(&region_key(provider), "auto"); }
        self.chosen().map_or("auto".into(), |region| region.id.clone())
    }
    pub(super) fn protocol_index(&self) -> usize { self.protocol_index }
    /// The "VPN protocol" setting. A provider without that menu has one protocol, which "auto" names.
    pub(super) fn protocol(&self, provider: &str) -> &'static str {
        providers::protocols(provider).get(self.protocol_index).map_or("auto", |protocol| protocol.0)
    }
    /// Asks for the list again at the next `refresh_regions`.
    pub(super) fn expire(&mut self) { self.refreshed = None; }
    /// How long a list stays fresh. Proton's opens a short-lived guest session
    /// and Windscribe's rarely changes. Riseup's is asked for again soon after a failure.
    fn lifetime(&self, provider: &str) -> Duration {
        Duration::from_secs(match provider {
            "proton" | "windscribe" => 1800,
            "riseup" if self.listed.is_empty() => 10,
            _ => 300,
        })
    }
}

impl App {
    pub fn select_provider(&mut self, id: &str) {
        if !providers::VPN.iter().any(|card| card.id == id) { return; }
        let changed = self.selected_provider != id;
        self.selected_provider = id.into();
        self.settings.set("provider", id);
        // Choosing Automatic compares again, also while connected elsewhere.
        if changed && id == AUTO { self.auto_pick = None; }
        if self.initialized {
            if id == "windscribe" { self.refresh_windscribe(true); }
            self.refresh_regions();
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

    /// `provider`'s choices on its page.
    pub(super) fn menus(&self, provider: &str) -> &Menus { &self.menus[slot(provider)] }
    pub(super) fn menus_mut(&mut self, provider: &str) -> &mut Menus { &mut self.menus[slot(provider)] }

    /// The region `provider` connects to: Automatic's pick, or its page's choice.
    pub(crate) fn region(&self, provider: &str) -> String {
        self.auto_pick_region().unwrap_or_else(|| self.menus(provider).region(&self.settings, provider))
    }

    /// Chooses an entry of the selected provider's region menu.
    pub(super) fn set_region(&mut self, index: usize) {
        let provider = self.selected_provider.clone();
        if index == self.menus(&provider).region_index { return; }
        self.menus_mut(&provider).region_index = index;
        let id = self.menus(&provider).region(&self.settings, &provider);
        self.settings.set(&region_key(&provider), id);
        if provider == AUTO { self.auto_pick = None; }
        // Proton and Windscribe enroll for a region, which their connect options do not show.
        if matches!(provider.as_str(), "proton" | "windscribe") && self.active_provider == provider
            && active(&self.vpn_state) && !self.operation_busy {
            self.restart_after_disconnect = true;
            self.request_vpn(true);
        } else {
            self.queue_refresh();
        }
    }

    /// Chooses an entry of the selected provider's "VPN protocol" menu.
    pub(super) fn set_protocol(&mut self, index: usize) {
        let provider = self.selected_provider.clone();
        let Some((id, _)) = providers::protocols(&provider).get(index) else { return };
        if index == self.menus(&provider).protocol_index { return; }
        self.menus_mut(&provider).protocol_index = index;
        self.settings.set(&format!("{provider}Protocol"), *id);
        if provider == AUTO { self.auto_pick = None; }
        self.clear_fallbacks();
        self.refresh_regions();
        self.queue_refresh();
    }

    /// The next connect starts with each provider's first transport again.
    fn clear_fallbacks(&mut self) {
        self.tcp_fallback = false;
        self.masque_fallback = false;
        self.stealth_fallback = false;
    }

    pub(super) fn set_route(&mut self, index: usize) {
        let provider = self.selected_provider.clone();
        if index == self.menus(&provider).route || index >= ROUTES.len() || !self.route_usable(index) { return; }
        self.menus_mut(&provider).route = index;
        self.settings.set(&format!("{provider}Route"), ROUTES[index].0);
        self.clear_fallbacks();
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

    /// Compare the providers, then connect to the fastest (see `finished`).
    pub(super) fn pick_automatic(&mut self) {
        let region = self.menus(AUTO).region(&self.settings, AUTO);
        let mut request = self.menus(AUTO).protocol(AUTO).to_owned();
        if !self.auto_failed.is_empty() { request.push_str(&format!(" skip={}", self.auto_failed.join(","))); }
        self.picking = true;
        self.run("auto_pick", &region, &request);
    }

    /// Takes Automatic's choice: the provider then connects as it would on its
    /// own page, with the chosen region and protocol and no fallback yet.
    pub(crate) fn apply_pick(&mut self, pick: AutoPick) {
        self.clear_fallbacks();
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
        if self.provider() == "proton" { self.start_proton_guest(); return; }
        if self.provider() == "windscribe" { self.start_windscribe(false); return; }
        if self.provider() == "warp" && self.vpn_state == "needs_setup" {
            self.enrolling_warp = true;
            self.run("warp_enroll", "", "");
            return;
        }
        self.request_vpn(false);
    }

    /// Fills the selected provider's region menu. For Automatic, asking also
    /// warms a Proton guest session, so Proton is compared on connect.
    pub(super) fn refresh_regions(&mut self) {
        let provider = self.selected_provider.clone();
        if self.smoke || !providers::VPN.iter().any(|card| card.id == provider && !card.region_note.is_empty())
            || (provider == "windscribe" && !self.windscribe_ready()) { return; }
        let detail = if provider == "riseup" { self.protocol() } else { "" };
        let menus = self.menus_mut(&provider);
        let fresh = menus.refreshed.is_some_and(|at| at.elapsed() < menus.lifetime(&provider));
        if menus.requested || (fresh && menus.listed_for == detail) { return; }
        menus.requested = true;
        let action = format!("{provider}_regions");
        self.background(move || invoke(&action, detail, ""), move |app, reply| {
            app.set_regions(&provider, detail, &reply);
            // Riseup's protocol changed meanwhile.
            app.refresh_regions();
        });
    }

    /// Fills `provider`'s region menu from the reply to its `regions` request, asked with `detail`.
    pub(crate) fn set_regions(&mut self, provider: &str, detail: &str, reply: &Object) {
        let saved = self.settings.text(&region_key(provider), "auto");
        let menus = self.menus_mut(provider);
        menus.requested = false;
        menus.refreshed = Some(Instant::now());
        if flag(reply, "ok") {
            menus.listed = reply.get("regions").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_object)
                .map(|region| Region::new(text(region, "name"), text(region, "id"), &text(region, "country"))).collect();
            // VPN Gate's countries come and go. Dropping the chosen one would quietly connect anywhere.
            if provider == AUTO && saved != "auto" && !menus.listed.iter().any(|region| region.id == saved) {
                let name = mustela_core::country_name(&saved);
                let at = menus.listed.partition_point(|region| region.name < name);
                menus.listed.insert(at, Region::new(name, saved.clone(), ""));
            }
            menus.region_index = menus.listed.iter().position(|region| region.id == saved).map_or(0, |index| index + 1);
        } else {
            warn(&format!("{} regions: {}", provider_title(provider), text(reply, "message")));
            if menus.listed_for != detail { menus.listed.clear(); menus.region_index = 0; }
        }
        menus.listed_for = detail.to_owned();
    }

    /// Start a Proton guest enrollment for the selected region. Each connect
    /// re-enrolls, so the region takes effect without a saved profile.
    pub(super) fn start_proton_guest(&mut self) { self.enroll_proton(false); }

    /// Enroll again on a different server, after the last one failed.
    pub(super) fn start_proton_on_another_server(&mut self) { self.enroll_proton(true); }

    pub(super) fn enroll_proton(&mut self, another: bool) {
        self.enrolling_warp = true;
        let region = self.region("proton");
        let transport = if self.using_stealth() { "stealth" } else { "wireguard" };
        let transport = if another { format!("{transport} another") } else { transport.to_owned() };
        self.run("proton_enroll", &region, &transport);
    }
}
