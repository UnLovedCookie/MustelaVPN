//! Connecting and disconnecting: status polling, running core actions,
//! their results, and the automatic fallbacks and retries.
use super::*;

impl App {
    pub(super) fn poll(&mut self) {
        if self.smoke || self.polling || (self.operation_busy && self.intent != Intent::None) { return; }
        if self.window_visible && self.tab == 1 {
            self.refresh_regions(); self.refresh_vpngate_regions(); self.refresh_proton_regions(); self.refresh_auto_regions();
            self.refresh_windscribe_regions();
        }
        // The account's data use: on its page, and while it carries the connection.
        if (self.window_visible && self.tab == 1 && self.selected_provider == "windscribe") || self.active_provider == "windscribe" {
            self.refresh_windscribe(false);
        }
        self.warm_automatic();
        self.polling = true;
        let epoch = self.generation;
        self.background(|| invoke("snapshot", "", ""), move |app, reply| app.snapshot(epoch, reply));
    }

    pub(super) fn snapshot(&mut self, epoch: u64, reply: Object) {
        self.polling = false;
        if epoch != self.generation { self.poll_at = Some(Instant::now()); return; }
        if !flag(&reply, "ok") { self.error(&text(&reply, "message")); return; }
        self.latest = reply.clone();
        self.dns_state = child(&reply, "dns");
        self.offline_lock = flag(&reply, "offline_lock") || flag(&reply, "firewall_armed");
        self.tor_setup = reply.get("tor_setup").and_then(Value::as_bool).unwrap_or(true);
        self.firewall_armed = flag(&reply, "firewall_armed");
        if !self.initialized && !active(&state_of(&self.latest, self.provider())) {
            if let Some(provider) = VPN_PROVIDERS.iter().find(|p| active(&state_of(&self.latest, p))) {
                // Already connected at startup: Automatic keeps that provider
                // until the next connect compares again.
                if self.auto() { self.auto_pick = Some(AutoPick { provider: (*provider).into(), region: "auto".into(), protocol: "auto".into() }); }
                else { self.select_provider(provider); }
            }
        }
        let connected = VPN_PROVIDERS.iter().find(|p| state_of(&reply, p) == "connected").map(|p| p.to_string()).unwrap_or_default();
        if connected != self.active_provider {
            self.active_provider = connected;
            self.active_options = self.connection_options();
        }
        let provider = if self.active_provider.is_empty() { self.provider().to_owned() } else { self.active_provider.clone() };
        let snapshot = child(&reply, &provider);
        let next = {
            let s = text(&snapshot, "state");
            // Automatic before it has compared: nothing of its own is connected.
            if !s.is_empty() { s } else if provider.is_empty() { "disconnected".to_owned() } else { "unknown".to_owned() }
        };
        if next == "connected" {
            self.connected_base = snapshot.get("connected_seconds").and_then(Value::as_i64).unwrap_or(0);
            self.connected_clock = Some(Instant::now());
        } else { self.connected_clock = None; }
        let first_online = next == "connected" && self.vpn_state != next;
        self.initialized = true;
        if next != self.vpn_state {
            info(&format!("VPN state: {} {next} {}", self.selected_provider, text(&child(&reply, &provider), "message")));
        }
        self.vpn_state = next.clone();
        if next != "connected" {
            if self.intent != Intent::Connect { self.dns_setup = DnsSetup::Pending; }
        } else if self.default_dns() || self.dns_matches_selection() {
            if self.dns_setup == DnsSetup::Failed && self.notice.as_ref().is_some_and(|n| n.1.starts_with("Encrypted DNS setup failed:")) {
                self.notice = None;
                info("Encrypted DNS recovered.");
            }
            self.dns_setup = DnsSetup::Confirmed;
        } else if self.dns_setup == DnsSetup::Confirmed || first_online { self.dns_setup = DnsSetup::Failed; }
        if self.auto_connect_pending && !self.operation_busy && self.intent == Intent::None && next != "unknown" {
            self.auto_connect_pending = false;
            if next == "disconnected" {
                self.toggle_vpn(false);
                self.auto_connecting = self.operation_busy && self.intent == Intent::Connect;
            }
        }
    }

    pub(super) fn run(&mut self, action: &str, a: &str, b: &str) {
        if self.operation_busy { return; }
        if action == "connect" || action == "auto_pick" || action.ends_with("_enroll") { invoke("reset_cancel", "", ""); }
        self.operation_busy = true;
        self.generation += 1;
        self.notice = None;
        info(&format!("Request: {action} {a} {}", if action == "wireguard_import" { "" } else { b }));
        let started = Instant::now();
        let (action, a, b) = (action.to_owned(), a.to_owned(), b.to_owned());
        let (work_action, work_a, work_b) = (action.clone(), a.clone(), b.clone());
        self.background(move || invoke(&work_action, &work_a, &work_b), move |app, reply| app.finished(&action, &a, &b, started, reply));
    }

    pub(super) fn finished(&mut self, action: &str, a: &str, b: &str, started: Instant, reply: Object) {
        self.operation_busy = false;
        self.generation += 1;
        if action.ends_with("_enroll") { self.enrolling_warp = false; }
        if action == "auto_pick" { self.picking = false; }
        let message = text(&reply, "message");
        let ok = flag(&reply, "ok");
        if self.cancelling {
            self.cancelling = false;
            if self.benchmark.take().is_some() { self.auto_pick = None; }
            if action == "connect" && ok { self.request_vpn(true); return; }
            self.intent = Intent::None;
            info(&format!("Connection cancellation finished: {message}"));
            self.poll();
            return;
        }
        if !ok {
            warn(&format!("{action} failed after {} ms", started.elapsed().as_millis()));
            self.intent = Intent::None;
            self.restart_after_disconnect = false;
            // A full key ring can include other devices. Automatic can
            // choose another provider without removing any of their keys.
            if action == "windscribe_enroll" && message == "Windscribe has no available WireGuard key slots."
                && !self.auto() && b != "replace-oldest" && self.provider() == "windscribe" {
                let region = a.to_owned();
                self.choosing_profile = true;
                self.prompt("Windscribe key limit",
                    "Windscribe needs a free slot for a new WireGuard key. Replacing the oldest key could disconnect another device on this account.",
                    Some("Replace oldest key"), "Cancel", move |app, replace| {
                        app.choosing_profile = false;
                        if replace && app.provider() == "windscribe" && !app.operation_busy {
                            app.enrolling_warp = true;
                            app.run("windscribe_enroll", &region, "replace-oldest");
                        } else { app.poll(); }
                    });
                return;
            }
            // The account's state changed (data used up, signed out): show it.
            if action == "windscribe_enroll" { self.refresh_windscribe(true); }
            if action == "connect" && self.fall_back(a, b, &message) { return; }
            // The benchmark notes a pair that does not connect and moves on.
            if self.benchmark.is_some() && matches!(action, "connect" | "warp_enroll" | "proton_enroll") {
                self.benchmark_failed(&message);
                return;
            }
            if action == "disconnect" && self.benchmark.take().is_some() { self.auto_pick = None; }
            if self.auto_retry(action, a) { return; }
            // At login the network can come up after the app. Retry a few times before reporting it.
            if action == "connect" && std::mem::take(&mut self.auto_connecting) && self.auto_connect_retries < 4 {
                self.auto_connect_retries += 1;
                let delay = 15 * u64::from(self.auto_connect_retries);
                info(&format!("Auto-connect failed; retrying in {delay} s: {message}"));
                self.auto_connect_retry_at = Some(Instant::now() + Duration::from_secs(delay));
                self.poll();
                return;
            }
            self.error(&format!("{action}: {message}"));
        } else {
            if action == "windscribe_enroll" && (reply.contains_key("captcha") || flag(&reply, "done")) {
                self.intent = Intent::None;
                self.windscribe_busy = true;
                self.windscribe_connect_after = true;
                self.windscribe_answer(flag(&reply, "signup"), reply);
                return;
            }
            if action.ends_with("_enroll") || (action == "wireguard_import" && a == "warp") {
                self.toggle_vpn(true);
                return;
            }
            if action == "auto_pick" {
                let pick = AutoPick { provider: text(&reply, "provider"), region: text(&reply, "region"), protocol: text(&reply, "protocol") };
                info(&format!("Automatic chose {} (region {}, protocol {}) in {} ms", pick.provider, pick.region, pick.protocol, started.elapsed().as_millis()));
                self.intent = Intent::None;
                if !VPN_PROVIDERS.contains(&pick.provider.as_str()) {
                    self.error("Automatic did not choose a known provider.");
                    self.poll();
                    return;
                }
                self.apply_pick(pick);
                self.begin_connect();
                return;
            }
            info(&format!("{action} succeeded in {} ms: {message}", started.elapsed().as_millis()));
            if action == "connect" {
                let dns_error = text(&reply, "dns_error");
                self.dns_setup = if dns_error.is_empty() { DnsSetup::Confirmed } else { DnsSetup::Failed };
                self.firewall_armed = self.offline_lock;
                self.intent = Intent::None;
                self.vpn_state = "connected".into();
                self.proton_retries = 0;
                self.proton_dns_retried = false;
                self.windscribe_retries = 0;
                self.active_provider = a.into();
                self.active_options = b.into();
                self.connected_base = 0;
                self.connected_clock = Some(Instant::now());
                if !dns_error.is_empty() { self.error(&dns_error); }
                if self.benchmark.is_some() { self.benchmark_connected(); } else { self.measure_auto_speed(a); }
            }
            if action == "disconnect" {
                self.intent = Intent::None;
                self.vpn_state = "disconnected".into();
                self.latest.insert(a.into(), state_object("disconnected"));
                self.active_provider.clear();
                self.connected_clock = None;
                self.firewall_armed = self.offline_lock;
                if self.benchmark.is_some() { self.benchmark_next(); return; }
                if std::mem::take(&mut self.restart_after_disconnect) {
                    if self.auto() && self.auto_pick.is_none() {
                        self.auto_failed.clear();
                        self.intent = Intent::Connect;
                        self.pick_automatic();
                    } else if self.provider() == "warp" && !self.using_masque() && state_of(&self.latest, "warp") == "needs_setup" {
                        self.enrolling_warp = true;
                        self.run("warp_enroll", "", "");
                    } else if self.provider() == "proton" {
                        self.start_proton_guest();
                    } else if self.provider() == "windscribe" {
                        self.start_windscribe(false);
                    } else { self.request_vpn(false); }
                    return;
                }
            }
        }
        if action == "wireguard_import" && ok && !self.active_provider.is_empty() {
            self.active_options.clear();
            if a != self.active_provider { self.latest.insert(a.into(), state_object("disconnected")); }
            self.queue_refresh();
        }
        self.poll();
    }

    /// Retries a failed connect over the fallback transport. Returns true when it handled the failure.
    pub(super) fn fall_back(&mut self, provider: &str, options: &str, message: &str) -> bool {
        let transport = options.split('/').nth(1).unwrap_or("");
        if provider == "riseup" && transport == "udp" && message.starts_with("OpenVPN") && self.automatic_fallback(provider) {
            // Automatic already compared WARP, so it moves on to TCP without asking.
            if !self.auto() && !self.settings.flag("riseupUdpAsked", false) {
                self.settings.set_flag("riseupUdpAsked", true);
                self.choosing_profile = true;
                let message = message.to_owned();
                self.prompt("UDP is blocked",
                    "This network blocks the UDP connection to Riseup VPN. Use Cloudflare WARP with MASQUE instead? It's faster and more secure.",
                    Some("Use Cloudflare MASQUE"), "Keep Riseup", move |app, masque| {
                        app.choosing_profile = false;
                        if masque {
                            app.set_warp_protocol(WARP_PROTOCOLS.iter().position(|p| p.0 == "masque").unwrap_or(0));
                            app.select_provider("warp");
                            app.request_vpn(false);
                        } else if !app.riseup_tcp_fallback() {
                            app.error(&format!("connect: {message}"));
                        }
                    });
                return true;
            }
            return self.riseup_tcp_fallback();
        }
        // Automatic retries Proton over Stealth when WireGuard does not get
        // through this network, once, before trying other servers.
        if provider == "proton" && transport == "wireguard" && !self.stealth_fallback && self.automatic_fallback(provider)
            && (message.contains("egress") || message.contains("handshake")) {
            if self.provider() != provider { return false; }
            info("Proton WireGuard failed; retrying over Stealth");
            self.stealth_fallback = true;
            self.start_proton_guest();
            return true;
        }
        // A Proton free server can be up but fail the egress check, or its
        // local agent can stay silent in this tunnel. Re-enroll a few times,
        // which picks another server, before giving up.
        if provider == "proton" && (message.contains("egress") || message.contains("handshake")
            || message.contains("local agent")) {
            if self.provider() != provider || self.proton_retries >= 3 { return false; }
            // Automatic moves on to the next fastest protocol instead, which is
            // what a WireGuard handshake that never answers usually needs.
            if self.auto() && transport == "wireguard" && message.contains("handshake") { return false; }
            self.proton_retries += 1;
            info(&format!("Proton server failed the connectivity check; trying another ({}/3)", self.proton_retries));
            self.start_proton_on_another_server();
            return true;
        }
        // Encrypted DNS can fail on one Proton server (a far or busy one) and
        // work on the next, so try one other server before giving up.
        if provider == "proton" && message.contains("so your DNS lookups stay private") {
            if self.provider() != provider { return false; }
            // Give up after one other server; the next connect may retry again.
            if std::mem::take(&mut self.proton_dns_retried) { return false; }
            self.proton_dns_retried = true;
            info("Encrypted DNS failed on this Proton server; trying another");
            self.start_proton_on_another_server();
            return true;
        }
        // A Windscribe server that does not answer: try up to two others.
        if provider == "windscribe" && (message.contains("egress") || message.contains("handshake")) {
            if self.provider() != provider || self.windscribe_retries >= 2 { return false; }
            if self.auto() && message.contains("handshake") { return false; }
            self.windscribe_retries += 1;
            info(&format!("Windscribe server failed the connectivity check; trying another ({}/2)", self.windscribe_retries));
            self.start_windscribe(true);
            return true;
        }
        if provider == "warp" && transport == "wireguard" && (message.contains("handshake") || message.contains("egress")) {
            if !self.automatic_fallback(provider) { return false; }
            info("WARP WireGuard failed; retrying over MASQUE");
            self.masque_fallback = true;
            if self.provider() != provider { return false; }
            self.request_vpn(false);
            return true;
        }
        false
    }

    /// Under Automatic, the protocol that failed to connect is left out (the
    /// whole provider when its setup failed) and everything else is compared
    /// again, up to four tries per connect. The core also remembers the failed
    /// protocol for this network.
    pub(super) fn auto_retry(&mut self, action: &str, a: &str) -> bool {
        if !self.auto() || !matches!(action, "connect" | "warp_enroll" | "proton_enroll" | "windscribe_enroll") { return false; }
        let provider = if action == "connect" { a.to_owned() } else { self.provider().to_owned() };
        let protocol = self.protocol_setting(&provider);
        let failed = if action == "connect" && protocol != "auto" { format!("{provider}:{protocol}") } else { provider };
        if failed.is_empty() || self.auto_failed.contains(&failed) || self.auto_failed.len() >= 3 { return false; }
        info(&format!("Automatic: {failed} failed to connect; comparing the rest again"));
        self.auto_failed.push(failed);
        self.intent = Intent::Connect;
        self.pick_automatic();
        true
    }

    /// Once Automatic's connection is up, the core measures its download speed
    /// when this network has none recent for that protocol, so the next
    /// comparison knows how fast each protocol really runs here.
    fn measure_auto_speed(&mut self, provider: &str) {
        if !self.auto() || self.smoke { return; }
        let protocol = self.protocol_setting(provider);
        if protocol == "auto" { return; }
        let provider = provider.to_owned();
        self.background(move || {
            // Let the tunnel's DNS settle first.
            std::thread::sleep(Duration::from_secs(3));
            invoke("protocol_speed", &provider, protocol)
        }, |_, reply| {
            if !flag(&reply, "ok") { info(&format!("Automatic speed check skipped: {}", text(&reply, "message"))); }
        });
    }

    pub(super) fn riseup_tcp_fallback(&mut self) -> bool {
        if !self.automatic_fallback("riseup") { return false; }
        info("Riseup UDP failed; retrying over TCP");
        self.tcp_fallback = true;
        if self.provider() != "riseup" { return false; }
        self.request_vpn(false);
        true
    }

    pub(super) fn choose_wireguard_profile(&mut self) {
        if self.operation_busy || self.choosing_profile || !self.using_wireguard() || self.active_transition() { return; }
        self.choosing_profile = true;
        let provider = self.selected_provider.clone();
        let title = format!("{} setup", provider_title(&provider));
        let (sender, waker) = (self.jobs.0.clone(), self.waker.clone());
        std::thread::spawn(move || {
            let path = rfd::FileDialog::new().set_title(title).add_filter("WireGuard profiles", &["conf"]).pick_file();
            let _ = sender.send(Box::new(move |app: &mut App| {
                app.choosing_profile = false;
                if let Some(path) = path { app.run("wireguard_import", &provider, &path.to_string_lossy()); }
            }));
            waker.wake();
        });
    }

    pub(super) fn request_vpn(&mut self, down: bool) {
        self.intent = if down { Intent::Disconnect } else { Intent::Connect };
        self.dns_setup = DnsSetup::Pending;
        if down { self.reconnect_at = None; }
        let provider = if down && !self.active_provider.is_empty() { self.active_provider.clone() } else { self.provider().to_owned() };
        let options = if down { String::new() } else { self.connection_options() };
        self.run(if down { "disconnect" } else { "connect" }, &provider, &options);
    }

    pub fn toggle_vpn(&mut self, profile_saved: bool) {
        // The tray or a shortcut during a benchmark stops it instead.
        if self.benchmark.is_some() && !profile_saved { self.stop_benchmark(); return; }
        if self.operation_busy && (self.intent == Intent::Connect || self.enrolling_warp) && !self.cancelling {
            self.cancelling = true;
            invoke("cancel_connect", "", "");
            return;
        }
        if self.operation_busy || self.choosing_profile || (!profile_saved && !self.view().power_enabled) { return; }
        self.auto_connect_pending = false;
        self.auto_connecting = false;
        self.auto_connect_retry_at = None;
        let down = active(&self.vpn_state) || self.intent == Intent::Connect;
        // Automatic compares the providers again on every connect.
        if !down && self.auto() && !profile_saved {
            self.auto_failed.clear();
            self.intent = Intent::Connect;
            self.pick_automatic();
            return;
        }
        // Warp MASQUE needs no setup here: the service registers it on first use.
        if !down && self.using_masque() { self.request_vpn(false); return; }
        // Proton re-enrolls on every connect, so the region takes effect and the
        // guest certificate stays fresh, rather than reusing a saved profile.
        if !down && self.provider() == "proton" && !profile_saved {
            self.start_proton_guest();
            return;
        }
        // Windscribe also asks for a fresh profile on every connect, for the
        // chosen region; the first connect makes the account.
        if !down && self.provider() == "windscribe" && !profile_saved {
            self.start_windscribe(false);
            return;
        }
        if !down && self.using_wireguard() && self.vpn_state == "needs_setup" && !profile_saved {
            if self.provider() == "warp" {
                self.enrolling_warp = true;
                self.run("warp_enroll", "", "");
            } else { self.set_tab(1); }
            return;
        }
        self.request_vpn(down);
    }

    pub(super) fn cancel_auto_connect(&mut self) {
        self.auto_connect_pending = false;
        self.auto_connecting = false;
        self.auto_connect_retry_at = None;
    }

    pub(super) fn set_tab(&mut self, index: usize) {
        if index == self.tab { return; }
        let forward = index > self.tab;
        self.tab = index;
        widgets::restart(&self.ctx, Id::unique("page-offset"), if forward { 15.0 } else { -15.0 }, 0.0);
        widgets::restart(&self.ctx, Id::unique("title-fade"), 0.45, 1.0);
        self.ctx.data_mut(|d| d.remove_by_type::<bool>());
        if index == 1 { self.refresh_regions(); }
    }
}
