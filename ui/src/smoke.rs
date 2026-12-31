//! `mustela --smoke-test`: drives the window headlessly through its states
//! and checks the derived text, the fixed-size page layout and interaction.
use crate::app::{App, DnsSetup, Intent, Phase, HEIGHT, WIDTH};
use crate::settings::Settings;
use crate::widgets::{ANIMATE, INSET, ITEM};
use mustela_core::map::place;
use mustela_core::switches::{CARDS, CLOSE_TO_TRAY, KILL_SWITCH};
use eframe::egui::{self, pos2, Event, Pos2, Rect};
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::time::Instant;

struct Harness { ctx: egui::Context, app: App, time: f64, events: Vec<Event> }

impl Harness {
    fn frame(&mut self) {
        self.time += 0.05;
        let mut input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(WIDTH, HEIGHT))),
            time: Some(self.time),
            events: std::mem::take(&mut self.events),
            ..Default::default()
        };
        self.app.release_after_drag(&mut input);
        let app = &mut self.app;
        let mut output = self.ctx.run_ui(input, |ui| { app.tick(); app.draw(ui); });
        output.textures_delta.clear();
    }
    fn frames(&mut self, count: usize) { for _ in 0..count { self.frame(); } }
    fn move_to(&mut self, at: Pos2) { self.events.push(Event::PointerMoved(at)); self.frame(); }
    fn button(&mut self, at: Pos2, pressed: bool) {
        self.events.push(Event::PointerButton { pos: at, button: egui::PointerButton::Primary, pressed, modifiers: Default::default() });
        self.frame();
    }
    fn click(&mut self, at: Pos2) { self.move_to(at); self.button(at, true); self.button(at, false); self.frame(); }
    fn placed(&self, name: &str) -> Vec<Rect> {
        self.app.placed.iter().filter(|(_, n, _)| *n == name).map(|(_, _, r)| *r).collect()
    }
}

/// The middle of row `index` in the open menu.
fn popup_option(h: &mut Harness, index: f32) -> Pos2 {
    h.frames(2);
    let area = h.ctx.memory(|m| m.areas().visible_layer_ids().into_iter()
        .filter(|layer| layer.order == egui::Order::Foreground).find_map(|layer| m.area_rect(layer.id)));
    area.map_or(Pos2::ZERO, |area| area.left_top() + egui::vec2(20.0, INSET + ITEM * (index + 0.5)))
}

fn check(condition: bool, what: &str) -> Result<(), String> { if condition { Ok(()) } else { Err(what.into()) } }

fn scenario(h: &mut Harness) -> Result<(), String> {
    h.frames(2);
    check(h.app.dns_selection() == "auto-auto", "Automatic DNS and protocol are selected by default")?;
    check(h.app.selected_provider == "auto" && h.app.provider().is_empty(), "Automatic is the default provider")?;
    // Include the Proton setup panel and the missing-profile state.
    h.app.latest.insert("proton".into(), serde_json::json!({"state": "needs_setup"}));
    h.app.initialized = true;
    h.app.select_provider("proton");
    let view = h.app.view();
    check(view.text == "Not connected" && view.phase == Phase::Idle && view.power_enabled, "Proton before its first connect")?;
    h.app.dns_provider = "quad9".into();
    h.app.vpn_state = "connected".into();
    let view = h.app.view();
    check(view.dns_editable && view.offline_lock_enabled && view.text == "Applying DNS…", "DNS applying state")?;
    h.app.dns_setup = DnsSetup::Confirmed;
    h.app.connected_base = 3723;
    h.app.connected_clock = Some(Instant::now());
    h.frame();
    let view = h.app.view();
    check(view.text == "Connected" && view.show_duration, "connected state")?;
    check(h.placed("duration").len() == 1, "connected duration row")?;
    h.app.connected_clock = None;
    h.app.dns_setup = DnsSetup::Failed;
    let view = h.app.view();
    check(view.text == "VPN active" && view.phase == Phase::Online, "VPN active without encrypted DNS")?;
    h.app.vpn_state = "needs_setup".into();
    h.app.dns_setup = DnsSetup::Pending;
    h.app.dns_provider = "default".into();
    check(!h.app.view().custom_dns, "default DNS hides encrypted DNS options")?;
    h.app.dns_provider = "quad9".into();
    let view = h.app.view();
    check(view.custom_dns && view.dns_editable && view.offline_lock_enabled, "encrypted DNS options")?;
    // Connected, the line names the VPN, the DNS and what each runs over.
    h.app.vpn_state = "connected".into();
    h.app.active_provider = "proton".into();
    h.app.active_options = "endpoint/wireguard/quad9-auto".into();
    let line = |h: &Harness, expected: &str, tip: &str| {
        let view = h.app.view();
        check(view.line == expected && view.line_tip == format!("Active resolver: {tip}"), &format!("Home line: {} / {}", view.line, view.line_tip))
    };
    h.app.dns_state.insert("global_route".into(), true.into());
    line(h, "Proton WireGuard", "System DNS")?;
    h.app.dns_setup = DnsSetup::Failed;
    line(h, "Proton WireGuard · System DNS", "System DNS")?;
    h.app.dns_setup = DnsSetup::Confirmed;
    h.app.dns_state = serde_json::json!({"running": true, "selected": true, "mode": "adguard-doq"}).as_object().unwrap().clone();
    h.app.dns_provider = "adguard".into();
    line(h, "Proton WireGuard · AdGuard DoQ", "AdGuard DNS")?;
    h.app.dns_state = serde_json::json!({
        "running": true, "selected": true, "mode": "auto_ads-auto", "resolver": "controld_ads", "protocol": "h2"
    }).as_object().unwrap().clone();
    h.app.dns_provider = "auto".into();
    line(h, "Proton WireGuard · Control D DoH2", "Control D (Ads & Tracking)")?;
    h.app.dns_state.insert("protocol".into(), "h3".into());
    line(h, "Proton WireGuard · Control D DoH3", "Control D (Ads & Tracking)")?;
    // What the service runs wins over what was asked for.
    h.app.latest.insert("proton".into(), serde_json::json!({"state": "connected", "protocol": "stealth", "via": "masque"}));
    line(h, "Warp Masque → Proton Stealth · Control D DoH3", "Control D (Ads & Tracking)")?;
    h.app.tab = 0;
    h.frames(2);
    check(h.placed("line")[0].width() < crate::app::WIDTH - 32.0, "the Home line fits the window")?;
    h.app.latest.insert("proton".into(), serde_json::json!({"state": "needs_setup"}));
    h.app.vpn_state = "needs_setup".into();
    h.app.active_provider.clear();
    h.app.dns_setup = DnsSetup::Pending;
    h.app.dns_mode_index = 5;
    h.app.dns_provider = "controld".into();
    check(h.app.dns_selection() == "controld-auto", "Control D uses Automatic protocol with DNSCrypt saved")?;
    h.app.dns_provider = "quad9".into();
    check(h.app.dns_selection() == "quad9-dnscrypt", "Quad9 offers DNSCrypt")?;
    h.app.dns_mode_index = 3;
    h.app.dns_provider = "cloudflare".into();
    check(h.app.dns_selection() == "cloudflare-dot", "Cloudflare offers DoT")?;
    h.app.dns_mode_index = 4;
    h.app.dns_provider = "cloudflare".into();
    check(h.app.dns_selection() == "cloudflare-auto", "Cloudflare uses Automatic protocol with DoQ saved")?;
    h.app.dns_provider = "adguard".into();
    check(h.app.dns_selection() == "adguard-doq", "DoQ preference survives a switch to Cloudflare")?;
    h.app.dns_provider = "cloudflare".into();
    h.app.set_dns_mode(0);
    h.app.dns_provider = "adguard".into();
    check(h.app.dns_selection() == "adguard-auto", "Picking Automatic on Cloudflare replaces a saved DoQ")?;
    h.app.dns_mode_index = 0;
    h.app.dns_state.clear();
    h.app.intent = Intent::Connect;
    let view = h.app.view();
    check(view.phase == Phase::Connecting && view.changing, "connecting state dims the settings pages")?;
    h.app.operation_busy = true;
    let view = h.app.view();
    check(view.power_enabled && view.power_name == "Cancel connection", "cancel while connecting")?;
    h.app.toggle_vpn(false);
    let view = h.app.view();
    check(h.app.cancelling && !view.power_enabled && view.text == "Cancelling…", "cancelling state")?;
    crate::app::invoke("reset_cancel", "", "");
    h.app.cancelling = false;
    h.app.operation_busy = false;
    h.app.intent = Intent::None;
    check(!h.app.view().changing, "settings pages return to full opacity")?;

    // A used-up Windscribe account is replaced without disconnecting. If that fails, the app connects anew.
    h.app.vpn_state = "connected".into();
    h.app.active_provider = "windscribe".into();
    h.app.windscribe = serde_json::json!({"ok": true, "account": true, "signed_in": true, "out_of_data": true, "replace": true}).as_object().cloned().unwrap_or_default();
    h.app.windscribe_data_check();
    check(h.app.windscribe_renewing && h.app.intent == Intent::None && h.app.view().power_enabled, "a new account keeps the connection, which can still be ended")?;
    h.app.windscribe_renewed(serde_json::json!({"ok": true}).as_object().cloned().unwrap_or_default());
    check(!h.app.windscribe_renewing && h.app.vpn_state == "connected" && h.app.intent == Intent::None, "the new account takes over the connection")?;
    h.app.windscribe_data_check();
    h.app.windscribe_renewed(serde_json::json!({"ok": false, "message": "no"}).as_object().cloned().unwrap_or_default());
    check(h.app.restart_after_disconnect && h.app.intent == Intent::Disconnect, "a failed change connects anew")?;
    (h.app.restart_after_disconnect, h.app.operation_busy, h.app.intent) = (false, false, Intent::None);
    h.app.windscribe.clear();

    // A server that went silent is left for another one.
    let silent = serde_json::json!({"ok": true, "windscribe": {"ok": true, "state": "connected", "silent": true}});
    h.app.snapshot(h.app.generation, silent.as_object().cloned().unwrap_or_default());
    check(h.app.server_silent && h.app.intent == Intent::Disconnect && h.app.view().text == "Reconnecting…", "a silent server is left")?;
    (h.app.server_silent, h.app.restart_after_disconnect, h.app.operation_busy, h.app.auto_connecting) = (false, false, false, false);
    h.app.intent = Intent::None;
    h.app.vpn_state = "disconnected".into();
    h.app.active_provider.clear();
    h.app.latest.clear();

    // Every fixed-size page fits with each provider's options and an error, which floats over
    // them and moves nothing.
    let mut spare = f32::INFINITY;
    let mut calm = Vec::new();
    for provider in ["auto", "riseup", "warp", "proton", "windscribe", "vpngate"] {
        for warning in [false, true] {
            h.app.select_provider(provider);
            h.app.notice = warning.then(|| ("A connection error appears here. Full details are available in the log.".into(), String::new()));
            for tab in 0..4 {
                h.app.tab = tab;
                h.frames(2);
                let page = h.app.page_rect;
                let mut places = h.app.placed.clone();
                places.retain(|(_, name, _)| !name.starts_with("notice"));
                if !warning { calm.push(places); } else {
                    check(h.placed("notice").len() == 1, "the error is not shown")?;
                    check(places == calm.remove(0), &format!("page {tab} moved for an error: {provider}"))?;
                }
                for (_, name, rect) in h.app.placed.iter().filter(|(_, name, _)| !name.starts_with("notice")) {
                    check(page.expand(0.5).contains_rect(*rect), &format!("page {tab} overflow: {provider} {name} {rect:?} outside {page:?}"))?;
                    if !warning { spare = spare.min(page.max.y - rect.max.y); }
                }
            }
        }
    }
    h.app.notice = None;
    check(spare < 1.0, &format!("the window is {spare} taller than its tallest page"))?;

    // Every provider shows the same rows: its regions, VPN protocol and Route through, and no fallback switches.
    for (provider, rows) in [("auto", 2), ("riseup", 3), ("warp", 2), ("proton", 3), ("windscribe", 2), ("vpngate", 3)] {
        h.app.select_provider(provider);
        h.app.tab = 1;
        h.frames(2);
        let labels = h.placed("option").len();
        check(labels == rows, &format!("{provider} shows {labels} option rows"))?;
    }
    // No account control appears before signup, after login or at the cap.
    h.app.select_provider("windscribe");
    h.app.tab = 1;
    for summary in [
        serde_json::json!({"ok": true, "account": false}),
        serde_json::json!({"ok": true, "account": true, "signed_in": false}),
        serde_json::json!({"ok": true, "account": true, "signed_in": true}),
        serde_json::json!({"ok": true, "account": true, "signed_in": true, "out_of_data": true}),
    ] {
        h.app.windscribe = summary.as_object().cloned().unwrap_or_default();
        h.frames(2);
        check(h.placed("option").len() == 2, "Windscribe only shows region and routing")?;
        check(h.placed("switch").len() == 1, "Windscribe shows Daily Accounts")?;
    }
    h.app.windscribe.clear();
    // Automatic and Direct are the defaults, except that VPN Gate routes through Warp MASQUE over UDP.
    for (provider, options) in [("riseup", "auto/udp/"), ("warp", "endpoint/wireguard/"), ("proton", "endpoint/wireguard/"), ("windscribe", "endpoint/wireguard/"), ("vpngate", "masque>auto/udp/")] {
        h.app.select_provider(provider);
        let chosen = h.app.connection_options();
        check(chosen.starts_with(options), &format!("{provider} default options: {chosen}"))?;
    }
    // Automatic connects to what it chose: that provider's region and
    // protocol, directly, whatever that provider's own page says.
    h.app.select_provider("auto");
    use crate::app::AutoPick;
    let pick = |provider: &str, region: &str, protocol: &str| AutoPick { provider: provider.into(), region: region.into(), protocol: protocol.into() };
    for (chosen, options) in [
        (pick("proton", "auto", "auto"), "endpoint/wireguard/"), (pick("proton", "de", "stealth"), "endpoint/stealth/"),
        (pick("warp", "auto", "masque"), "endpoint/masque/"), (pick("riseup", "loc-6d6f6e", "tcp"), "loc-6d6f6e/tcp/"),
        (pick("vpngate", "vn", "auto"), "masque>vn/auto/"), (pick("riseup", "auto", "auto"), "auto/udp/"),
    ] {
        h.app.apply_pick(chosen.clone());
        let got = h.app.connection_options();
        check(got.starts_with(options) && h.app.provider() == chosen.provider, &format!("Automatic {chosen:?}: {got}"))?;
    }
    h.app.select_provider("vpngate");
    check(h.app.connection_options().starts_with("masque>auto/udp/"), "VPN Gate keeps its own settings after Automatic")?;
    h.app.select_provider("auto");
    check(h.app.provider().is_empty(), "choosing Automatic again compares again")?;
    h.app.auto_pick = None;
    // Proton offers Stealth as a VPN protocol, so it cannot also pick it under
    // Route through; Warp MASQUE it can.
    h.app.select_provider("proton");
    h.frames(2);
    let route = *h.placed("option").last().ok_or("Route through missing")?;
    h.click(route.center());
    let at = popup_option(h, 2.0); h.click(at);
    check(h.app.connection_options().starts_with("endpoint/wireguard/"), "Proton Stealth could be picked")?;
    h.click(route.center());
    let at = popup_option(h, 1.0); h.click(at);
    let chosen = h.app.connection_options();
    check(chosen.starts_with("masque>endpoint/wireguard/"), &format!("Proton through Warp MASQUE: {chosen}"))?;
    // Proton's VPN protocol offers Stealth, the second combo on its page.
    let protocol = h.placed("option")[1];
    h.click(protocol.center());
    let at = popup_option(h, 2.0); h.click(at);
    let chosen = h.app.connection_options();
    check(chosen.starts_with("masque>endpoint/stealth/"), &format!("Proton over Stealth: {chosen}"))?;
    // Riseup can run inside Proton Stealth.
    h.app.select_provider("riseup");
    h.frames(2);
    let route = *h.placed("option").last().ok_or("Route through missing")?;
    h.click(route.center());
    let at = popup_option(h, 2.0); h.click(at);
    let chosen = h.app.connection_options();
    check(chosen.starts_with("stealth>auto/udp/"), &format!("Riseup through Proton Stealth: {chosen}"))?;
    // WARP runs inside Proton Stealth over MASQUE: Automatic picks MASQUE there.
    h.app.select_provider("warp");
    h.frames(2);
    let route = *h.placed("option").last().ok_or("Route through missing")?;
    h.click(route.center());
    let at = popup_option(h, 2.0); h.click(at);
    let chosen = h.app.connection_options();
    check(chosen.starts_with("stealth>endpoint/masque/"), &format!("WARP through Proton Stealth: {chosen}"))?;
    check(crate::app::route_summary("warp", &chosen).starts_with("Proton Stealth → Warp Masque · "), &format!("WARP Stealth summary: {}", crate::app::route_summary("warp", &chosen)))?;
    // WARP's WireGuard shares Stealth's engine, so choosing it leaves the route Direct.
    let protocol = h.placed("option")[0];
    h.click(protocol.center());
    let at = popup_option(h, 1.0); h.click(at);
    let chosen = h.app.connection_options();
    check(chosen.starts_with("endpoint/wireguard/"), &format!("WARP WireGuard through Proton Stealth: {chosen}"))?;
    h.click(protocol.center());
    let at = popup_option(h, 0.0); h.click(at);
    h.click(route.center());
    let at = popup_option(h, 0.0); h.click(at);
    check(h.app.connection_options().starts_with("endpoint/wireguard/"), "WARP back to Direct")?;

    // Layered and VPN Gate connections name their entry layer and summarize it.
    check(crate::app::route_summary("riseup", "masque>auto/udp/default") == "Warp Masque → Riseup UDP · VPN Default", "layered route summary")?;
    check(crate::app::route_summary("riseup", "stealth>auto/udp/default") == "Proton Stealth → Riseup UDP · VPN Default", "Stealth route summary")?;
    check(crate::app::route_summary("proton", "endpoint/stealth/default") == "Proton Stealth · VPN Default", "Proton Stealth summary")?;
    check(crate::app::route_summary("vpngate", "jp/auto/quad9-h3") == "VPN Gate · Quad9 DoH3", "VPN Gate route summary")?;

    // VPN and DNS start their provider lists and settings at the same offsets.
    h.app.select_provider("proton");
    h.app.tab = 1;
    h.frames(2);
    let vpn_cards = h.placed("card");
    let vpn_first_setting = h.placed("option").first().ok_or("VPN settings missing")?.min.y;
    h.app.tab = 2;
    h.frames(2);
    let dns_cards = h.placed("card");
    let dns_first_setting = h.placed("option").first().ok_or("DNS settings missing")?.min.y;
    check(vpn_cards[0].min.y == dns_cards[0].min.y, "VPN and DNS lists start at the same height")?;
    check(vpn_first_setting - vpn_cards.last().unwrap().max.y == dns_first_setting - dns_cards.last().unwrap().max.y,
        "VPN and DNS leave the same gap before their settings")?;

    // The DNS dropdown opens its menu and selects another protocol.
    let combo = *h.placed("option").first().ok_or("DNS dropdown missing")?;
    h.click(combo.center());
    let row = popup_option(h, 1.0);
    h.click(row);
    check(h.app.dns_mode_index == 1, "DNS protocol dropdown did not select DoH3")?;

    let cards = h.placed("card");
    h.click(cards[3].center());
    let configuration = *h.placed("option").get(1).ok_or("DNS configuration dropdown missing")?;
    check(h.app.dns_selection() == "controld-h3", "Control D starts in its unfiltered configuration")?;
    h.click(configuration.center());
    let row = popup_option(h, 2.0);
    h.click(row);
    check(h.app.dns_selection() == "controld_ads-h3", "Control D configuration dropdown did not select Ads & Tracking")?;
    h.click(cards[2].center());
    check(h.app.dns_selection() == "adguard-h3", "Control D configuration should not affect AdGuard")?;
    h.click(cards[3].center());
    check(h.app.dns_selection() == "controld_ads-h3", "Control D configuration was not remembered")?;

    h.click(cards[0].center());
    check(h.app.dns_selection() == "auto-h3", "Automatic DNS starts with the Automatic configuration")?;
    let configuration = *h.placed("option").get(1).ok_or("Automatic DNS configuration dropdown missing")?;
    for (index, expected) in [(1, "auto_ads-h3"), (2, "auto_malware-h3"), (3, "auto_unfiltered-h3"), (0, "auto-h3")] {
        h.click(configuration.center());
        let row = popup_option(h, index as f32);
        h.click(row);
        check(h.app.dns_selection() == expected, &format!("Automatic DNS Configuration did not select {expected}"))?;
    }

    // A setting's name shows the setting's tooltip.
    h.app.tab = 3;
    h.frames(2);
    let label = *h.placed("switch").first().ok_or("settings row missing")?;
    h.move_to(label.center());
    for _ in 0..30 { h.frame(); }
    let tooltip = h.ctx.memory(|m| m.areas().visible_layer_ids().iter().any(|l| l.order == egui::Order::Tooltip));
    check(tooltip, "hovering a setting's name did not show its tooltip")?;

    // Pressing the top edge starts a window move; hover works again right after it.
    let empty = pos2(WIDTH / 2.0, 5.0);
    h.move_to(empty);
    h.button(empty, true);
    h.frame();
    check(!h.ctx.input(|i| i.pointer.primary_down()), "the pointer stayed pressed after a window move")?;
    let switch = *h.placed("switch").first().ok_or("switch missing")?;
    h.move_to(switch.center());
    h.frame();
    let hovered = h.ctx.read_response(egui::Id::unique(("switch", KILL_SWITCH))).is_some_and(|r| r.hovered());
    check(hovered && !h.ctx.input(|i| i.pointer.any_down()), "the switch did not highlight on hover after a window move")?;

    // Every shared setting has a row, and clicking one saves it.
    let rows = h.placed("switch");
    check(rows.len() == CARDS.iter().map(|card| card.len()).sum::<usize>(), "a setting has no row")?;
    for on in [false, true] {
        h.click(rows[rows.len() - 1].center());
        check(h.app.on(CLOSE_TO_TRAY) == on, "clicking a setting did not switch it")?;
    }
    navigation(h)
}

/// The tabs, dragging and scrolling between pages, the Region screen and the window buttons.
fn navigation(h: &mut Harness) -> Result<(), String> {
    let tab = |index: f32| pos2(WIDTH * (index + 0.5) / 4.0, HEIGHT - 40.0);
    h.click(tab(0.0));
    check(h.app.tab == 0, "the Home tab did not open")?;
    // Dragging an empty place moves the window and stays on the page. A button is not such a place.
    for (at, moves) in [(pos2(20.0, 60.0), true), (h.placed("power")[0].center(), false)] {
        h.app.vpn_state = "disconnected".into();
        h.move_to(at);
        h.button(at, true);
        check(h.app.drag_release == moves, &format!("a drag from {at:?} should{} move the window", if moves { "" } else { " not" }))?;
        h.move_to(at + egui::vec2(180.0, 0.0));
        h.button(at + egui::vec2(180.0, 200.0), false);
        h.frames(2);
        check(h.app.tab == 0 && h.app.intent == Intent::None, "dragging turned the page, or pressed Connect")?;
    }
    h.click(tab(1.0));
    // An error takes the place of the window's buttons. The window moves by it, and its own button closes it.
    let corner = pos2(WIDTH - 20.0, 6.0);
    h.app.error("A connection error");
    h.frame();
    h.click(corner);
    check(h.app.notice.is_some(), "a click above the error closed it")?;
    let text = h.placed("notice")[0].left_center() + egui::vec2(30.0, 0.0);
    h.move_to(text);
    h.button(text, true);
    check(h.app.drag_release, "a drag on the error should move the window")?;
    h.button(text, false);
    let close = h.placed("notice-close")[0].center();
    h.click(close);
    check(h.app.notice.is_none() && h.placed("notice").is_empty() && h.app.tab == 1, "the error did not close")?;
    // One two-finger swipe turns one page however long it is.
    for _ in 0..8 {
        h.events.push(Event::MouseWheel { unit: egui::MouseWheelUnit::Point, delta: egui::vec2(-40.0, 0.0),
            phase: egui::TouchPhase::Move, modifiers: Default::default(), source: egui::MouseWheelSource::Unknown });
        h.frame();
    }
    check(h.app.tab == 2, &format!("a two-finger swipe went to page {}", h.app.tab))?;

    h.click(tab(0.0));
    h.app.select_provider("proton");
    let reply = serde_json::json!({"ok": true, "regions": [{"id": "jp", "name": "Japan"}, {"id": "nl", "name": "Netherlands"}]});
    h.app.set_regions("proton", "", reply.as_object().unwrap());
    h.frame();
    let row = h.placed("region-row")[0].center();
    h.click(row);
    check(h.app.map_open && h.placed("region").len() == 3, "Region did not open its screen")?;
    // On Automatic the dot is where the VPN comes out, and goes away with the connection.
    h.app.latest.insert("proton".into(), serde_json::json!({"state": "connected", "country": "NL"}));
    (h.app.vpn_state, h.app.active_provider) = ("connected".into(), "proton".into());
    check(h.app.spot(&h.app.view()) == place("nl", ""), "no dot where Automatic connected")?;
    h.app.latest.insert("proton".into(), serde_json::json!({"state": "connected", "country": "US", "city": "Seattle"}));
    check(h.app.spot(&h.app.view()) == place("us", "Seattle"), "the dot is not at the city Automatic connected to")?;
    (h.app.vpn_state, h.app.active_provider) = ("disconnected".into(), String::new());
    check(h.app.spot(&h.app.view()).is_none(), "the dot stayed after disconnecting")?;
    let japan = h.placed("region")[1].center();
    h.click(japan);
    check(h.app.map_open && h.app.region("proton") == "jp", "clicking Japan did not choose it")?;
    check(h.app.spot(&h.app.view()) == place("jp", ""), "the dot is not at the chosen region")?;
    let back = h.placed("back")[0].center();
    h.click(back);
    check(!h.app.map_open && h.app.tab == 0, "Back did not return to Home")?;
    tailscale(h, tab(3.0))
}

/// The Tailscale page: its rows in each state, and the way there and back.
fn tailscale(h: &mut Harness, settings: Pos2) -> Result<(), String> {
    h.click(settings);
    let row = h.placed("Tailscale")[0].center();
    h.click(row);
    check(h.app.tailscale_open, "Tailscale did not open its page")?;
    let window = Rect::from_min_size(Pos2::ZERO, egui::vec2(WIDTH, HEIGHT));
    for (state, rows) in [("off", 5), ("waiting", 7), ("connecting", 6), ("sign_in", 7), ("connected", 8), ("failed", 8)] {
        h.app.tailscale = serde_json::json!({"ok": true, "state": state, "default_name": "mustela"}).as_object().unwrap().clone();
        if state == "connected" { h.app.tailscale.insert("address".into(), "100.64.0.2".into()); }
        h.frames(2);
        let placed: Vec<Rect> = h.app.placed.iter().map(|(_, _, rect)| *rect).collect();
        check(placed.len() == rows + 1, &format!("{} rows while {state}", placed.len() - 1))?;
        check(placed.iter().all(|rect| window.shrink(15.5).contains_rect(*rect)), &format!("the Tailscale page does not fit while {state}"))?;
    }
    // What is typed is asked for in a prompt. Escape closes that first, then the page.
    let name = h.placed("Device name")[0].center();
    h.click(name);
    for open in [true, false] {
        let key = Event::Key { key: egui::Key::Escape, physical_key: None, pressed: true, repeat: false, modifiers: Default::default() };
        h.events.push(key);
        h.frames(2);
        check(h.app.tailscale_open == open, "Escape did not go back one step")?;
    }
    check(h.app.tab == 3 && h.placed("switch").len() > 2, "Back did not return to Settings")
}

pub fn run() -> ExitCode {
    ANIMATE.store(false, Ordering::Relaxed);
    let ctx = egui::Context::default();
    let app = App::new(&ctx, Settings::unsaved(""), None, true, true);
    let mut harness = Harness { ctx, app, time: 0.0, events: Vec::new() };
    let result = scenario(&mut harness);
    match result {
        Ok(()) => { println!("Fixed-window page layout smoke passed"); ExitCode::SUCCESS }
        Err(message) => { eprintln!("Smoke test failed: {message}"); ExitCode::FAILURE }
    }
}
