//! The "Automatic" provider: compares every provider's protocols on their
//! fastest servers and picks the provider, region and protocol to connect with.
//!
//! Each provider ranks its own servers with `crate::auto::fastest` (a TCP handshake
//! to each, weighed by the provider's own hint such as server load or listed
//! line speed). Automatic runs those side by side and turns each provider's
//! best server into one offer per protocol, each timed the way that protocol
//! travels:
//!
//! - TCP protocols (Proton Stealth, OpenVPN over TCP) by the TCP handshake.
//! - WARP MASQUE by a QUIC packet to Cloudflare (see `crate::auto::udp_probe`).
//! - OpenVPN over UDP by an OpenVPN reset packet to the chosen server's UDP port.
//! - WireGuard answers nothing without a known key, so it takes the server's
//!   TCP round trip, and counts as measured only once a QUIC or OpenVPN UDP
//!   answer showed that UDP gets through this network.
//!
//! Offers are compared by
//!
//!   cost = round trip × provider hint × `weight(provider)` × `overhead(protocol)`
//!          × how far a short download through the tunnel fell short of the fastest one
//!            timed now (`crate::auto::tunnel_speed`); a tunnel with no speed counts as the slowest timed
//!
//! Nothing is remembered between connects: every comparison measures afresh.
//! The desktop connects with exactly the protocol chosen; when it fails, it
//! asks again with that protocol skipped, so the next fastest protocol or
//! provider takes over.
pub(crate) mod fastest;
pub(crate) mod handshake_probe;
pub(crate) mod masque_speed;
pub(crate) mod tunnel_speed;
pub(crate) mod udp_probe;
use fastest::{Best, Candidate};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::mpsc,
    time::{Duration, Instant},
};

/// Every provider and protocol Automatic compares, in the order that breaks
/// ties: the open source, no-logs providers first, and within a provider the
/// protocol with the least overhead first. VPN Gate is left out (Aiden,
/// 2026-12-18): its volunteer servers take seconds to connect and often fail,
/// which stalls Automatic's connects and speed comparisons. It only serves
/// the countries no provider here has (see `without_offers`).
const PAIRS: [(&str, &str); 7] = [
    ("proton", "wireguard"), ("proton", "stealth"), ("warp", "wireguard"), ("warp", "masque"), ("windscribe", "wireguard"),
    ("riseup", "udp"), ("riseup", "tcp"),
];
const PROVIDERS: [&str; 4] = ["proton", "warp", "windscribe", "riseup"];

/// Automatic's VPN protocol choices. "stealth" covers both protocols made to
/// get through blocking networks, Proton Stealth and WARP MASQUE; "masque" is
/// the older name of that choice.
const CHOICES: [&str; 6] = ["auto", "wireguard", "stealth", "masque", "udp", "tcp"];

/// How long Automatic waits for every provider's server list, timing and
/// in-process speed burst. Bursts take turns (see `crate::auto::tunnel_speed`), each
/// about half a second with its setup, so four of them take a few seconds; a
/// provider still busy after this is left out of this choice.
const WAIT: Duration = Duration::from_secs(8);
/// Once one provider has a timed offer, how much longer the others get.
const GRACE: Duration = Duration::from_secs(7);
/// One comparison at a time, so two never time the same servers at once.
static COMPARING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Cloudflare WARP's anycast entries: its WireGuard endpoint and its MASQUE
/// endpoint, which also answers HTTPS on TCP 443. Anycast reaches the nearest
/// Cloudflare data center, which is also where WARP traffic leaves, so the
/// handshake to either is WARP's round trip.
const WARP_ENTRIES: [Ipv4Addr; 2] = [Ipv4Addr::new(162, 159, 192, 1), Ipv4Addr::new(162, 159, 198, 1)];
/// WARP's MASQUE (QUIC) endpoint.
const WARP_MASQUE: (Ipv4Addr, u16) = (Ipv4Addr::new(162, 159, 198, 1), 443);

/// Round trip assumed for WARP when it cannot be timed (the kill switch is
/// armed): anycast is normally a nearby data center.
const WARP_UNTIMED_MS: f64 = 15.0;

/// What a round trip does not show about each provider's tunnel:
///
/// - Proton and WARP run WireGuard, which adds little beyond the round trip.
///   Proton's own hint already counts its server load.
/// - Riseup runs OpenVPN, which is slower in user space than WireGuard, and its
///   few donated gateways carry everyone with no load figure to weigh. So its
///   round trip counts a quarter more.
/// - Windscribe runs WireGuard too, but a free account has a small monthly
///   data allowance, so it counts a tenth more: on a tie, the providers
///   without a cap carry the traffic. Its short speed burst spends a little
///   of that data.
///   It is compared only with a signed-in account that has data left.
fn weight(provider: &str) -> f64 {
    match provider { "riseup" => 1.25, "windscribe" => 1.1, _ => 1.0 }
}

/// What a protocol costs beyond its round trip: tunnels over TCP stall on
/// every lost packet (Proton Stealth is WireGuard inside TLS), so they count a
/// little slower than the UDP ones.
fn overhead(protocol: &str) -> f64 {
    match protocol { "stealth" | "tcp" => 1.15, _ => 1.0 }
}

/// The most a slow burst multiplies a tunnel's cost.
const MAX_SLOW: f64 = 3.0;
/// The least a tunnel with no speed costs extra, so it does not beat a timed one on a
/// similar round trip even when only one other tunnel was timed.
const NO_SPEED: f64 = 2.0;

/// One provider's protocol on its best server, as compared.
#[derive(Clone, Debug)]
struct Offer {
    provider: &'static str,
    protocol: &'static str,
    /// The region id that provider's connect takes: "auto", a country code, or
    /// for Riseup a gateway location id.
    region: String,
    /// Round trip × every factor in ms, or None when nothing is known.
    cost: Option<f64>,
    measured: bool,
    /// A UDP protocol timed over TCP only (WireGuard): measured only once some
    /// UDP probe answered.
    needs_udp: bool,
    /// Whether this offer's own UDP probe answered: Some(false) when it was
    /// sent and nothing came back.
    udp_answer: Option<bool>,
    /// The download speed of a short burst through the tunnel in Mbit/s, when one ran.
    mbps: Option<f64>,
    detail: String,
}

impl Offer {
    /// A choice made without a comparison.
    fn untimed(provider: &'static str, protocol: &'static str, region: &str, detail: &str) -> Self {
        Self { provider, protocol, region: region.into(), cost: None, measured: false, needs_udp: false, udp_answer: None, mbps: None, detail: detail.into() }
    }
}

/// Whether the protocol `chosen` in Automatic's setting covers a provider's
/// protocol.
fn covers(chosen: &str, protocol: &str) -> bool {
    match chosen {
        "auto" => true,
        "stealth" | "masque" => matches!(protocol, "stealth" | "masque"),
        chosen => chosen == protocol,
    }
}

pub(crate) use crate::auto::fastest::{iso, valid_region};

/// `skip=` entries: a provider ("proton") or one of its protocols
/// ("proton:wireguard") that failed on this connect.
fn skipped(skip: &[&str], provider: &str, protocol: &str) -> bool {
    skip.iter().any(|entry| match entry.split_once(':') {
        Some((p, q)) => p == provider && q == protocol,
        None => *entry == provider,
    })
}

/// `auto_pick <region> <protocol>[ skip=<provider>[:<protocol>],...]`: the
/// provider, region and protocol to connect with, as JSON for the desktop.
/// `skip` names what just failed on this connect.
pub(crate) fn pick(region: &str, request: &str, tunnel_speed: &dyn Fn(&str, &str) -> Option<f64>) -> Result<String, String> {
    let mut words = request.split_whitespace();
    let chosen = words.next().unwrap_or("auto");
    let skip: Vec<&str> = words.find_map(|word| word.strip_prefix("skip=")).map(|list| list.split(',').collect()).unwrap_or_default();
    if !valid_region(region) { return Err("Choose an Automatic region.".into()); }
    if !CHOICES.contains(&chosen) { return Err("Unknown Automatic protocol.".into()); }
    let probe = fastest::can_probe(false);
    let eligible: Vec<(&'static str, &'static str)> = PAIRS.iter().copied().filter(|(provider, protocol)| covers(chosen, protocol)
        && !skipped(&skip, provider, protocol)
        && (*protocol != "stealth" || crate::proton::stealth::AVAILABLE)
        // WARP has no regions: anycast picks the nearest data center.
        && !(*provider == "warp" && region != "auto")).collect();
    if eligible.is_empty() {
        return Err("No other VPN provider can connect with this region and protocol. Choose another in VPN settings.".into());
    }
    // Nothing is reused from an earlier connect.
    fastest::forget();
    udp_probe::forget();
    let start = Instant::now();
    let mut offers = {
        let _one = COMPARING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        collect(&eligible, region, probe)?
    };
    crate::timing("Automatic provider comparison", start);
    // OpenVPN cannot run in process, so Riseup is speed-tested last through a real
    // system tunnel, which `tunnel_speed` brings up and takes down again.
    if probe {
        // TCP is Riseup's fallback for networks that block UDP: when UDP answered it is
        // never the better choice, so it is neither offered nor tested.
        if offers.iter().any(|offer| offer.provider == "riseup" && offer.protocol == "udp" && offer.measured) {
            offers.retain(|offer| !(offer.provider == "riseup" && offer.protocol == "tcp"));
        }
        let riseup_start = Instant::now();
        let beat = beatable(&offers);
        if let Some(offer) = offers.iter_mut().filter(|offer| offer.provider == "riseup" && offer.measured && base(offer) < beat)
            .min_by_key(|offer| offer.protocol != "udp") {
            offer.mbps = tunnel_speed(&offer.region, offer.protocol);
            if let Some(mbps) = offer.mbps { offer.detail.push_str(&format!(", {mbps:.0} Mbit/s")); }
        }
        crate::timing("Automatic Riseup tunnel speed", riseup_start);
    }
    crate::attempt::check()?;
    settle(&mut offers);
    let choice = match choose(&offers) {
        Some(choice) => choice.clone(),
        None if region != "auto" => without_offers(region, chosen, &eligible, &listed_countries())?,
        // Nothing answered in time: WARP needs no list, so take it when it
        // can serve, else the first eligible pair in tie order, and let its
        // own connect pick the server.
        None => {
            let (provider, protocol) = eligible.iter().copied().find(|(provider, _)| *provider == "warp").unwrap_or(eligible[0]);
            Offer::untimed(provider, protocol, "auto", "no provider answered in time")
        }
    };
    let mut ranked: Vec<&Offer> = offers.iter().collect();
    ranked.sort_by(|a, b| rank(a, b));
    let summary = ranked.iter().map(|offer| format!("{}:{} {}{}", offer.provider, offer.protocol, match offer.cost {
        Some(cost) if offer.measured => format!("{cost:.0}"),
        Some(cost) => format!("~{cost:.0} (not timed)"),
        None => "unknown".into(),
    }, offer.mbps.map_or_else(String::new, |mbps| format!(" @{mbps:.0}Mbit/s")))).collect::<Vec<_>>().join(", ");
    crate::diagnostic("INFO", &format!("Automatic chose {} {} ({}, region {}) by cost [{summary}]; setting {chosen}.",
        choice.provider, choice.protocol, choice.detail, choice.region));
    Ok(crate::object(&[
        ("ok", "true".into()),
        ("provider", crate::quote(choice.provider)),
        ("region", crate::quote(&choice.region)),
        ("protocol", crate::quote(choice.protocol)),
        ("message", crate::quote(&format!("Automatic chose {} {}.", choice.provider, choice.protocol))),
    ]))
}

/// What connects in a chosen country when no compared provider offered a server
/// there. VPN Gate does only if none of them lists the country: one that lists it
/// but did not answer must not hand the traffic to a volunteer's server.
/// The apps run VPN Gate through Warp MASQUE here, so it also suits "stealth".
fn without_offers(region: &str, chosen: &str, eligible: &[(&'static str, &'static str)], listed: &[Listed]) -> Result<Offer, String> {
    // The country as that provider spells it (Proton's "uk" is "gb").
    let served = |provider: &str| listed.iter().filter(|(id, _)| *id == provider)
        .find_map(|(_, countries)| countries.as_ref().ok()?.iter().find(|code| iso(code) == region));
    // Riseup connects by location rather than country, so it cannot go without its offer.
    if let Some((provider, protocol, code)) = eligible.iter().filter(|(provider, _)| *provider != "riseup")
        .find_map(|(provider, protocol)| Some((provider, protocol, served(provider)?))) {
        return Ok(Offer::untimed(provider, protocol, code, "did not answer in time"));
    }
    if listed.iter().any(|(provider, _)| served(provider).is_some()) {
        return Err("No provider that Automatic compares has a server for that region and protocol right now. Choose another region or protocol, or VPN Gate itself.".into());
    }
    if let Some((provider, Err(error))) = listed.iter().find(|(_, countries)| countries.is_err()) {
        return Err(format!("Could not check whether {} serves that region, so Automatic did not use VPN Gate's volunteer servers: {error}",
            crate::providers::provider_title(provider)));
    }
    let protocol = match chosen {
        "udp" => "udp",
        "tcp" => "tcp",
        "wireguard" => return Err("Only VPN Gate serves that region, over OpenVPN. Choose Automatic or OpenVPN as the VPN protocol.".into()),
        _ => "auto",
    };
    Ok(Offer::untimed("vpngate", protocol, region, "the only provider in this region"))
}

/// An offer's cost before its speed counts: the least it can end up costing.
fn base(offer: &Offer) -> f64 { offer.cost.map_or(f64::INFINITY, |cost| cost * overhead(offer.protocol)) }

/// What Riseup has to beat: the best other tunnel's final cost. A Riseup server whose base cost is
/// above it is not tested (seconds, in a real tunnel), because it would have to be faster than
/// every tunnel tested before it, and those already show the line's speed.
fn beatable(offers: &[Offer]) -> f64 {
    let mut settled = offers.to_vec();
    settle(&mut settled);
    settled.retain(|offer| offer.provider != "riseup" && offer.measured);
    choose(&settled).and_then(|offer| offer.cost).unwrap_or(f64::INFINITY)
}

/// Applies what is known once every offer is in: WireGuard counts as measured
/// only if some UDP probe answered (and not at all if UDP probes were sent and
/// none answered), and every cost takes the protocol's overhead and how far its
/// burst fell short of the fastest (no burst counts as the slowest timed).
fn settle(offers: &mut [Offer]) {
    let udp_answered = offers.iter().any(|offer| offer.udp_answer == Some(true));
    let udp_silent = !udp_answered && offers.iter().any(|offer| offer.udp_answer == Some(false));
    // A burst that ran shows how far each tunnel falls short of the fastest one
    // timed now, up to `MAX_SLOW`; one that did not run counts as the fastest.
    let best = offers.iter().filter_map(|offer| offer.mbps).fold(0.0, f64::max);
    let slow_for = |mbps: f64| (best / mbps).clamp(1.0, MAX_SLOW);
    // A burst that did not run (or failed) shows nothing: it counts as the slowest
    // timed one, never as the fastest, so a tunnel that cannot show its speed does not win by it.
    let slowest = offers.iter().filter_map(|offer| offer.mbps).map(slow_for).fold(NO_SPEED, f64::max);
    for offer in offers.iter_mut() {
        let slow = offer.mbps.map_or(slowest, slow_for);
        if offer.needs_udp && offer.measured && !udp_answered {
            offer.measured = false;
            if udp_silent { offer.detail.push_str(", UDP did not answer"); }
        }
        offer.cost = offer.cost.map(|_| base(offer) * slow);
    }
}

/// Measured offers first by cost, then untimed ones by estimated cost, then
/// the rest, keeping tie order.
fn rank(a: &Offer, b: &Offer) -> std::cmp::Ordering {
    let key = |offer: &Offer| match (offer.measured, offer.cost) {
        (true, Some(cost)) => (0, cost),
        (false, Some(cost)) => (1, cost),
        (_, None) => (2, 0.0),
    };
    let position = |offer: &Offer| PAIRS.iter().position(|pair| *pair == (offer.provider, offer.protocol));
    let (a_key, b_key) = (key(a), key(b));
    a_key.0.cmp(&b_key.0).then(a_key.1.total_cmp(&b_key.1)).then(position(a).cmp(&position(b)))
}

fn choose(offers: &[Offer]) -> Option<&Offer> {
    offers.iter().min_by(|a, b| rank(a, b))
}

/// Asks every provider with an eligible protocol for its offers at once, and
/// keeps the answers that come within `WAIT`.
fn collect(eligible: &[(&'static str, &'static str)], region: &str, probe: bool) -> Result<Vec<Offer>, String> {
    let (sender, receiver) = mpsc::channel();
    let providers: Vec<&'static str> = PROVIDERS.iter().copied().filter(|p| eligible.iter().any(|(e, _)| e == p)).collect();
    for &provider in &providers {
        let protocols: Vec<&'static str> = eligible.iter().filter(|(p, _)| *p == provider).map(|(_, q)| *q).collect();
        let (sender, region) = (sender.clone(), region.to_owned());
        // Detached, so a slow list download does not hold up the choice.
        let spawned = std::thread::Builder::new().name("mustela-auto".into()).spawn(move || {
            let offers = offers(provider, &protocols, &region, probe);
            if let Err(error) = &offers { crate::diagnostic("WARN", &format!("Automatic: {provider} unavailable: {error}")); }
            let _ = sender.send(offers.unwrap_or_default());
        });
        if spawned.is_err() { continue; }
    }
    drop(sender);
    let mut deadline = Instant::now() + WAIT;
    let mut offers: Vec<Offer> = Vec::new();
    let mut waiting = providers.len();
    while waiting > 0 {
        crate::attempt::check()?;
        let Some(left) = deadline.checked_duration_since(Instant::now()) else { break };
        // Short waits, so a cancelled connect stops at once.
        match receiver.recv_timeout(left.min(Duration::from_millis(50))) {
            Ok(list) => {
                if list.iter().any(|offer| offer.measured) && !offers.iter().any(|known| known.measured) {
                    deadline = deadline.min(Instant::now() + GRACE);
                }
                offers.extend(list);
                waiting -= 1;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(offers)
}

/// How long to wait for a UDP answer from a server whose TCP round trip is
/// `tcp`: a few round trips, within the timing budget.
fn udp_budget(tcp: Option<Duration>) -> Duration {
    tcp.map_or(fastest::BUDGET, |tcp| (tcp * 3 + Duration::from_millis(150)).min(fastest::BUDGET))
}

/// An OpenVPN offer: TCP as timed; UDP retimed with an OpenVPN packet to the
/// server's UDP port, and not measured when that does not answer.
fn openvpn_offer(provider: &'static str, protocol: &'static str, best: Best, region: String, detail: String,
    endpoint: SocketAddr, probe: bool) -> Offer {
    let hint = match (best.cost_ms, best.time) {
        (Some(cost), Some(time)) if time.as_secs_f64() > 0.0 => cost / (time.as_secs_f64() * 1000.0),
        _ => 1.0,
    };
    let mut offer = Offer { provider, protocol, region, cost: best.cost_ms.map(|cost| cost * weight(provider)),
        measured: best.time.is_some(), needs_udp: false, udp_answer: None, mbps: None, detail };
    if protocol == "udp" && probe {
        match udp_probe::openvpn(endpoint, udp_budget(best.time)) {
            Some(time) => {
                offer.cost = Some(time.as_secs_f64() * 1000.0 * hint * weight(provider));
                offer.measured = true;
                offer.udp_answer = Some(true);
            }
            None => { offer.measured = false; offer.udp_answer = Some(false); offer.detail.push_str(", UDP did not answer"); }
        }
    }
    offer
}

fn offers(provider: &'static str, protocols: &[&'static str], region: &str, probe: bool) -> Result<Vec<Offer>, String> {
    let mut out = Vec::new();
    match provider {
        "proton" => if let Some((base, tunnels)) = proton(region, protocols, probe)? {
            for &protocol in protocols {
                let (shown, mbps) = match protocol { "wireguard" => (tunnels.wireguard, tunnels.wireguard.flatten()), _ => (tunnels.stealth, tunnels.stealth.flatten()) };
                // A tunnel that came up shows UDP (or TLS) passes; WireGuard silent while
                // Stealth answered shows UDP does not reach Proton here.
                // A good speed over WireGuard made a test of Stealth pointless, and so an offer of it.
                if protocol == "stealth" && tunnels.stealth.is_none() && tunnels.wireguard.flatten().is_some() { continue; }
                let udp_answer = match protocol { "wireguard" => if shown.is_some() { Some(true) } else { tunnels.stealth.map(|_| false) }, _ => None };
                let detail = match (shown, mbps) { (Some(_), Some(mbps)) => format!("{}, {mbps:.0} Mbit/s", base.detail), _ => base.detail.clone() };
                out.push(Offer { protocol, needs_udp: protocol == "wireguard" && shown.is_none(), udp_answer, mbps, detail, ..base.clone() });
            }
        },
        "windscribe" => if let Some(offer) = windscribe(region, probe)? { out.push(offer); },
        "riseup" => for &protocol in protocols {
            if let Some((best, location, detail, endpoint)) = crate::riseup::fastest(region, protocol, probe)? {
                let region = if region == "auto" { "auto".into() } else { location };
                out.push(openvpn_offer(provider, protocol, best, region, detail, endpoint, probe));
            }
        },
        _ => out.extend(warp(protocols, probe)),
    }
    Ok(out)
}

/// Proton's offer, from the service, which holds the guest session. Both
/// protocols run on the same server, timed on its Stealth port.
/// What the in-process tunnels to Proton's chosen server showed: whether each protocol's
/// handshake completed, and its burst speed.
#[derive(Default)]
struct Tunnels { wireguard: Option<Option<f64>>, stealth: Option<Option<f64>> }

fn proton(region: &str, protocols: &[&str], probe: bool) -> Result<Option<(Offer, Tunnels)>, String> {
    let reply = crate::control::read_service_data(&format!("{}{region} {} {}", crate::proton::FASTEST, u8::from(probe), protocols.join(",")))?;
    let reply = crate::json::parse(&reply)?;
    if reply.get("none").is_some() { return Ok(None); }
    let cost = match reply.get("cost") { Some(crate::json::Json::Number(cost)) if cost.is_finite() && *cost >= 0.0 => Some(*cost), _ => None };
    let measured = matches!(reply.get("measured"), Some(crate::json::Json::Bool(true)));
    let country = reply.get("country").and_then(crate::json::Json::text).unwrap_or("").to_owned();
    if region != "auto" && !valid_region(&country) && country != "uk" { return Err("Proton named an invalid country.".into()); }
    let detail: String = reply.get("detail").and_then(crate::json::Json::text).unwrap_or("").chars().take(80).collect();
    let number = |name| match reply.get(name) { Some(crate::json::Json::Number(n)) if n.is_finite() && *n > 0.0 => Some(*n), _ => None };
    let tunnels = Tunnels {
        wireguard: number("wireguard_ms").map(|_| number("wireguard_mbps")),
        stealth: number("stealth_ms").map(|_| number("stealth_mbps")),
    };
    Ok(Some((Offer {
        provider: "proton", protocol: "stealth", region: if region == "auto" { "auto".into() } else { country },
        cost: cost.map(|cost| cost * weight("proton")), measured, needs_udp: false, udp_answer: None, mbps: None, detail,
    }, tunnels)))
}

/// Windscribe's WireGuard offer, from the service, which holds the account.
/// None without a signed-in account with data left (see `windscribe::service_fastest`).
fn windscribe(region: &str, probe: bool) -> Result<Option<Offer>, String> {
    let reply = crate::control::read_service_data(&format!("{}{region} {}", crate::windscribe::FASTEST, u8::from(probe)))?;
    let reply = crate::json::parse(&reply)?;
    if reply.get("none").is_some() { return Ok(None); }
    let cost = match reply.get("cost") { Some(crate::json::Json::Number(cost)) if cost.is_finite() && *cost >= 0.0 => Some(*cost), _ => None };
    let measured = matches!(reply.get("measured"), Some(crate::json::Json::Bool(true)));
    let country = reply.get("country").and_then(crate::json::Json::text).unwrap_or("").to_owned();
    if !valid_region(&country) || country == "auto" { return Err("Windscribe named an invalid country.".into()); }
    let detail: String = reply.get("detail").and_then(crate::json::Json::text).unwrap_or("").chars().take(80).collect();
    let number = |name| match reply.get(name) { Some(crate::json::Json::Number(n)) if n.is_finite() && *n > 0.0 => Some(*n), _ => None };
    // A completed handshake shows UDP gets through; its burst gives the speed.
    let shown = number("wireguard_ms").is_some();
    let mbps = number("wireguard_mbps");
    let detail = mbps.map_or(detail.clone(), |mbps| format!("{detail}, {mbps:.0} Mbit/s"));
    Ok(Some(Offer {
        provider: "windscribe", protocol: "wireguard", region: if region == "auto" { "auto".into() } else { country },
        cost: cost.map(|cost| cost * weight("windscribe")), measured, needs_udp: !shown, udp_answer: shown.then_some(true), mbps, detail,
    }))
}

/// WARP's offers: WireGuard by a real handshake (see `crate::auto::handshake_probe`),
/// run fresh on every comparison, or by the TCP round trip to its anycast
/// entries when no handshake could be timed; MASQUE by a QUIC packet to its
/// endpoint. The QUIC answer is also what shows that UDP gets through to Cloudflare.
fn warp(protocols: &[&'static str], probe: bool) -> Vec<Offer> {
    let (tcp, quic, handshake, masque) = std::thread::scope(|scope| {
        let masque = scope.spawn(|| if probe && protocols.contains(&"masque") { service_speed(MASQUE_REQUEST) } else { None });
        let quic = scope.spawn(|| probe.then(|| udp_probe::quic(SocketAddr::from(WARP_MASQUE), fastest::BUDGET)));
        let handshake = scope.spawn(|| if probe && protocols.contains(&"wireguard") { warp_handshake() } else { None });
        let candidates: Vec<Candidate> = WARP_ENTRIES.iter()
            .map(|ip| Candidate::new(SocketAddr::from((*ip, 443)), "warp")).collect();
        let tcp = fastest::best(&candidates, probe).and_then(|best| best.time);
        (tcp, quic.join().ok().flatten(), handshake.join().ok().flatten(), masque.join().ok().flatten())
    });
    let ms = |time: Duration| time.as_secs_f64() * 1000.0;
    protocols.iter().map(|&protocol| {
        let (time, udp_answer, live) = match protocol {
            // No QUIC answer: MASQUE is likely blocked here, so it only wins
            // when nothing else was timed.
            "masque" => (quic.flatten(), quic.map(|answer| answer.is_some()), false),
            // A completed handshake is the proof that UDP works to WARP. Its cost stays the
            // round trip, like the other protocols': a handshake also counts the server's
            // crypto, which would count against WireGuard alone.
            _ if handshake.is_some() => (tcp.or(handshake.map(|(time, _)| time)), Some(true), true),
            _ => (tcp, quic.map(|answer| answer.is_some()), false),
        };
        Offer {
            provider: "warp", protocol, region: "auto".into(),
            cost: Some(time.map_or(WARP_UNTIMED_MS, ms) * weight("warp")),
            // Timing was possible and nothing answered: WARP is likely
            // blocked here, so it only wins when nothing else was timed.
            measured: time.is_some(), needs_udp: protocol == "wireguard" && !live, udp_answer,
            mbps: if live { handshake.and_then(|(_, mbps)| mbps) } else if protocol == "masque" { masque.and_then(|(_, mbps)| mbps) } else { None },
            detail: time.map_or_else(|| "anycast, not timed".into(), |time| format!("anycast {} ms{}", time.as_millis(), match handshake.filter(|_| live).or(masque.filter(|_| protocol == "masque")) {
                Some((handshake, mbps)) => format!(", tunnel {} ms{}", handshake.as_millis(), mbps.map_or_else(String::new, |mbps| format!(", {mbps:.0} Mbit/s"))),
                None => String::new(),
            })),
        }
    }).collect()
}

/// The service request for WARP's handshake time (see `crate::auto::handshake_probe`); the
/// reply is `{"ms":..,"port":..}` or `{"none":true}` (the Android app answers it in
/// process, and only once WARP has saved a profile; until then it falls back to the TCP round trip).
pub(crate) const HANDSHAKE_REQUEST: &str = "wireguard-handshake warp";

/// WARP's live WireGuard handshake time and a short download speed through it,
/// asked of the service (it holds the key).
fn warp_handshake() -> Option<(Duration, Option<f64>)> { service_speed(HANDSHAKE_REQUEST) }

/// The service request for the whole comparison, which the desktop sends while the kill switch
/// is on: only the service can hold the firewall open for its probes (`auto-pick <region> <request>`).
#[allow(dead_code)]
pub(crate) const SERVICE_PICK: &str = "auto-pick ";

/// The service request for WARP MASQUE's open time and speed (see `crate::auto::masque_speed`).
pub(crate) const MASQUE_REQUEST: &str = "masque-speed";

/// A tunnel's setup time and burst speed from a service request: `{"ms":..,"mbps":..}`.
fn service_speed(request: &str) -> Option<(Duration, Option<f64>)> {
    let reply = crate::json::parse(&crate::control::read_service_data(request).ok()?).ok()?;
    let number = |name| match reply.get(name) { Some(crate::json::Json::Number(n)) if n.is_finite() && *n > 0.0 => Some(*n), _ => None };
    Some((Duration::from_secs_f64(number("ms")? / 1000.0), number("mbps")))
}

/// `auto_regions`: the countries any provider serves, for the Automatic
/// region menu. Proton's list comes from the service, which signs up a guest
/// for it when none is warm, so Proton is compared by the time the user connects.
/// VPN Gate's countries are listed too, though it is never compared.
pub(crate) fn regions() -> Result<String, String> {
    let (riseup, proton, vpngate) = std::thread::scope(|scope| {
        let proton = scope.spawn(|| service_countries(crate::proton::REGIONS));
        let vpngate = scope.spawn(crate::vpngate::servers);
        (crate::riseup::countries(), proton.join().unwrap_or_else(|_| Ok(Vec::new())).unwrap_or_default(), vpngate.join().unwrap_or_else(|_| Ok(Vec::new())))
    });
    let vpngate = vpngate.unwrap_or_else(|error| { crate::diagnostic("WARN", &format!("Automatic's regions leave out VPN Gate: {error}")); Vec::new() });
    let mut countries: Vec<(String, String)> = Vec::new();
    let mut add = |code: &str, name: Option<&str>| {
        let code = iso(code);
        if !valid_region(&code) || code == "auto" || countries.iter().any(|(known, _)| *known == code) { return; }
        let name = name.map(str::to_owned).unwrap_or_else(|| crate::proton::country_title(&code));
        countries.push((code, name));
    };
    // Proton's and Riseup's names first, as the other region menus show them.
    for code in &proton { add(code, None); }
    for code in riseup.as_deref().unwrap_or_default() { add(code, None); }
    // VPN Gate names the countries Mustela has no name for.
    for server in &vpngate {
        let unnamed = crate::proton::country_title(&server.country).len() == 2;
        add(&server.country, unnamed.then_some(server.country_name.as_str()));
    }
    if countries.is_empty() {
        return Err(riseup.err().unwrap_or_else(|| "No provider listed any regions yet.".into()));
    }
    countries.sort_by(|a, b| a.1.cmp(&b.1));
    let rows = countries.iter().map(|(code, name)| crate::object(&[
        ("id", crate::quote(code)), ("name", crate::quote(name)),
    ])).collect::<Vec<_>>().join(",");
    Ok(crate::object(&[("ok", "true".into()), ("regions", format!("[{rows}]"))]))
}

/// A compared provider and the countries it lists, or why its list is missing.
type Listed = (&'static str, Result<Vec<String>, String>);

/// The countries of every compared provider that has any. Windscribe lists none without an account.
fn listed_countries() -> Vec<Listed> {
    std::thread::scope(|scope| {
        let service = [("proton", crate::proton::REGIONS), ("windscribe", crate::windscribe::REGIONS)]
            .map(|(provider, request)| (provider, scope.spawn(move || service_countries(request))));
        let mut listed = vec![("riseup", crate::riseup::countries())];
        listed.extend(service.map(|(provider, list)| (provider, list.join().unwrap_or_else(|_| Err("its region list failed".into())))));
        listed
    })
}

/// The country codes in one of the service's region lists.
fn service_countries(request: &str) -> Result<Vec<String>, String> {
    let reply = crate::json::parse(&crate::control::read_service_data(request)?)?;
    Ok(reply.get("regions").and_then(crate::json::Json::array).ok_or("Invalid region list")?.iter()
        .filter_map(|region| region.get("id").and_then(crate::json::Json::text)).map(str::to_owned).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(provider: &'static str, protocol: &'static str, cost: Option<f64>, measured: bool) -> Offer {
        Offer { provider, protocol, region: "auto".into(), cost, measured, needs_udp: false, udp_answer: None, mbps: None, detail: String::new() }
    }

    #[test]
    fn stealth_choice_covers_proton_stealth_and_warp_masque() {
        let covered = |chosen: &str| PAIRS.iter().filter(|(_, q)| covers(chosen, q)).copied().collect::<Vec<_>>();
        assert_eq!(covered("stealth"), vec![("proton", "stealth"), ("warp", "masque")]);
        assert_eq!(covered("masque"), covered("stealth"));
        assert_eq!(covered("wireguard"), vec![("proton", "wireguard"), ("warp", "wireguard"), ("windscribe", "wireguard")]);
        assert_eq!(covered("tcp"), vec![("riseup", "tcp")]);
        assert!(!PAIRS.iter().any(|(provider, _)| *provider == "vpngate"), "VPN Gate is not part of Automatic");
        assert_eq!(covered("auto").len(), PAIRS.len());
    }

    #[test]
    fn skips_providers_or_single_protocols() {
        assert!(skipped(&["proton"], "proton", "stealth"));
        assert!(skipped(&["warp:wireguard"], "warp", "wireguard"));
        assert!(!skipped(&["warp:wireguard"], "warp", "masque"));
    }

    #[test]
    fn chooses_lowest_measured_cost_then_estimates() {
        let offers = [offer("riseup", "udp", Some(30.0), true), offer("proton", "stealth", Some(40.0), true), offer("warp", "masque", Some(15.0), false)];
        assert_eq!(choose(&offers).unwrap().provider, "riseup");
        let offers = [offer("warp", "wireguard", Some(20.0), false), offer("proton", "wireguard", Some(25.0), false), offer("riseup", "tcp", None, false)];
        assert_eq!(choose(&offers).unwrap().provider, "warp");
        // Ties go to the earlier pair in PAIRS.
        let offers = [offer("warp", "masque", Some(20.0), true), offer("warp", "wireguard", Some(20.0), true), offer("proton", "stealth", Some(20.0), true)];
        assert_eq!((choose(&offers).unwrap().provider, choose(&offers).unwrap().protocol), ("proton", "stealth"));
        assert!(choose(&[]).is_none());
    }

    #[test]
    fn wireguard_counts_as_timed_only_when_udp_gets_through() {
        let wireguard = || Offer { needs_udp: true, ..offer("proton", "wireguard", Some(20.0), true) };
        let stealth = || offer("proton", "stealth", Some(20.0), true);
        // A QUIC answer from Cloudflare: WireGuard (less overhead) wins.
        let mut offers = vec![wireguard(), stealth(), Offer { udp_answer: Some(true), ..offer("warp", "masque", Some(40.0), true) }];
        settle(&mut offers);
        assert_eq!(choose(&offers).unwrap().protocol, "wireguard");
        // UDP probes went unanswered: the TCP protocol wins.
        let mut offers = vec![wireguard(), stealth(), Offer { udp_answer: Some(false), ..offer("warp", "masque", None, false) }];
        settle(&mut offers);
        assert_eq!(choose(&offers).unwrap().protocol, "stealth");
    }

    #[test]
    fn a_slow_burst_costs_more_than_the_fastest_and_no_burst_counts_as_the_slowest() {
        let burst = |provider, mbps| Offer { mbps, ..offer(provider, "wireguard", Some(20.0), true) };
        let mut offers = vec![burst("proton", Some(100.0)), burst("warp", Some(200.0)), burst("windscribe", None), burst("riseup", Some(10.0))];
        settle(&mut offers);
        let cost = |provider: &str| offers.iter().find(|o| o.provider == provider).and_then(|o| o.cost).unwrap();
        assert!((cost("warp") - 20.0).abs() < 1e-9);
        // No speed counts as the slowest timed (here the capped 3x).
        assert!((cost("windscribe") - 60.0).abs() < 1e-9);
        assert!((cost("proton") - 40.0).abs() < 1e-9);
        // Capped at MAX_SLOW.
        assert!((cost("riseup") - 60.0).abs() < 1e-9);
        // With one timed tunnel only, an untimed one still costs double.
        let mut offers = vec![burst("proton", Some(100.0)), burst("warp", None)];
        settle(&mut offers);
        assert!((offers[0].cost.unwrap() - 20.0).abs() < 1e-9 && (offers[1].cost.unwrap() - 40.0).abs() < 1e-9);
    }

    #[test]
    fn riseup_is_tested_only_when_as_fast_as_the_others_it_would_win() {
        let warp = |mbps| Offer { mbps, ..offer("warp", "wireguard", Some(15.0), true) };
        let proton = |mbps| Offer { mbps, ..offer("proton", "wireguard", Some(20.0), true) };
        let riseup = offer("riseup", "udp", Some(25.0), true);
        // The best other one costs 15 at full speed, 30 without any speed, and 20 when WARP is slow.
        for (others, beat) in [([warp(Some(50.0)), proton(Some(50.0))], 15.0), ([warp(None), proton(None)], 30.0), ([warp(Some(10.0)), proton(Some(50.0))], 20.0)] {
            let [warp, proton] = others;
            assert!((beatable(&[warp, proton, riseup.clone()]) - beat).abs() < 1e-9);
        }
        // Nothing else timed: always tested.
        assert!(beatable(&[offer("warp", "wireguard", Some(15.0), false), riseup]).is_infinite());
    }

    #[test]
    fn vpn_gate_serves_only_countries_nobody_else_lists() {
        let listed = |proton: Result<&[&str], &str>| -> Vec<Listed> {
            let own = |codes: &[&str]| codes.iter().map(|code| (*code).to_owned()).collect::<Vec<_>>();
            vec![("riseup", Ok(own(&["FR", "CA"]))), ("proton", proton.map(own).map_err(str::to_owned)), ("windscribe", Ok(Vec::new()))]
        };
        let known = listed(Ok(&["jp", "uk"]));
        let choose = |region, chosen, listed: &[Listed]| {
            let eligible: Vec<_> = PAIRS.iter().copied().filter(|(provider, protocol)| *provider != "warp" && covers(chosen, protocol)).collect();
            without_offers(region, chosen, &eligible, listed).map(|offer| (offer.provider, offer.protocol, offer.region))
        };
        let gate = |protocol| Ok(("vpngate", protocol, "vn".to_owned()));
        for (chosen, protocol) in [("auto", "auto"), ("stealth", "auto"), ("udp", "udp"), ("tcp", "tcp")] {
            assert_eq!(choose("vn", chosen, &known), gate(protocol));
        }
        assert!(choose("vn", "wireguard", &known).is_err());
        // Listed elsewhere: that provider, or an error, never VPN Gate.
        assert_eq!(choose("gb", "auto", &known).unwrap(), ("proton", "wireguard", "uk".to_owned()));
        assert!(choose("jp", "tcp", &known).is_err() && choose("fr", "auto", &known).is_err());
        // An unknown list could hold the country.
        assert!(choose("vn", "auto", &listed(Err("offline"))).is_err());
    }

    #[test]
    fn rejects_bad_requests() {
        let pick = |region, request| pick(region, request, &|_, _| None);
        assert!(pick("USA", "auto").is_err());
        assert!(pick("auto", "ipsec").is_err());
        // Stealth is Proton's and WARP's alone; in a country WARP is out too.
        assert!(pick("de", "stealth skip=proton").is_err());
        assert!(pick("auto", "stealth skip=proton,warp").is_err());
    }

    #[test]
    fn normalizes_country_codes() {
        assert_eq!(iso("UK"), "gb");
        assert_eq!(iso("De"), "de");
    }

    #[test]
    fn udp_wait_follows_the_round_trip() {
        assert_eq!(udp_budget(None), fastest::BUDGET);
        assert_eq!(udp_budget(Some(Duration::from_millis(20))), Duration::from_millis(210));
        assert_eq!(udp_budget(Some(Duration::from_millis(400))), fastest::BUDGET);
    }
}
