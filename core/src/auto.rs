//! The "Automatic" provider: compares every provider's fastest server and
//! picks the provider, region and protocol to connect with.
//!
//! Each provider ranks its own servers with `crate::fastest` (a TCP handshake
//! to each, weighed by the provider's own hint such as server load or listed
//! line speed). Automatic runs those side by side and compares their best
//! servers by
//!
//!   cost = round trip × the provider's own hint × `weight(provider)`
//!
//! The weight stands for what a TCP handshake does not show about the tunnel
//! itself (see `weight`). The desktop then connects to the chosen provider as
//! it would on that provider's own page, with the region the comparison chose
//! and that provider's Automatic protocol, which starts with its fastest
//! transport (WireGuard, or OpenVPN over UDP) and falls back to the one that
//! gets through blocking networks (MASQUE, Stealth, or OpenVPN over TCP).
use crate::fastest::{self, Best, Candidate};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::mpsc,
    time::{Duration, Instant},
};

/// The providers Automatic compares, in the order that breaks ties: the open
/// source, no-logs providers first and the volunteer-run one last.
const PROVIDERS: [&str; 4] = ["proton", "warp", "riseup", "vpngate"];

/// How long Automatic waits for every provider's server list and timing. A
/// list already in memory answers at once and timing takes at most
/// `fastest::BUDGET`; a provider still downloading its list after this is left
/// out of this choice.
const WAIT: Duration = Duration::from_secs(2);
/// Once one provider has a timed offer, how much longer the others get. Each
/// times its servers in parallel within `fastest::BUDGET`, and stops early
/// once a fast one answered, so a provider still busy after this is one whose
/// servers answer slowly.
const GRACE: Duration = Duration::from_millis(450);

/// Cloudflare WARP's anycast entries: its WireGuard endpoint and its MASQUE
/// endpoint, which also answers HTTPS on TCP 443. Anycast reaches the nearest
/// Cloudflare data center, which is also where WARP traffic leaves, so the
/// handshake to either is WARP's round trip.
const WARP_ENTRIES: [Ipv4Addr; 2] = [Ipv4Addr::new(162, 159, 192, 1), Ipv4Addr::new(162, 159, 198, 1)];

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
/// - VPN Gate's volunteer servers are often home lines that are slow or gone,
///   and they keep connection logs. Its own hint already counts the listed line
///   speed, and its round trip counts half again on top of that, so it wins
///   only when it is clearly the closest, or is the only one in the region.
fn weight(provider: &str) -> f64 {
    match provider { "riseup" => 1.25, "vpngate" => 1.5, _ => 1.0 }
}

/// One provider's best server, as compared.
#[derive(Clone, Debug)]
struct Offer {
    provider: &'static str,
    /// The region id that provider's connect takes: "auto", a country code, or
    /// for Riseup a gateway location id.
    region: String,
    /// Round trip × hint × weight in ms, or None when nothing is known.
    cost: Option<f64>,
    measured: bool,
    detail: String,
}

/// Whether `provider` can serve `protocol` (Automatic's protocol setting:
/// auto, wireguard, stealth, masque, udp or tcp), and the provider's own
/// setting for it.
fn provider_protocol(provider: &str, protocol: &str) -> Option<&'static str> {
    Some(match (provider, protocol) {
        (_, "auto") => "auto",
        ("proton" | "warp", "wireguard") => "wireguard",
        ("proton", "stealth") => "stealth",
        ("warp", "masque") => "masque",
        ("riseup" | "vpngate", "udp") => "udp",
        ("riseup" | "vpngate", "tcp") => "tcp",
        _ => return None,
    })
}

fn valid_region(region: &str) -> bool {
    region == "auto" || (region.len() == 2 && region.bytes().all(|b| b.is_ascii_lowercase()))
}

/// The ISO code for a provider's country code ("uk" is "gb").
fn iso(code: &str) -> String {
    let code = code.to_ascii_lowercase();
    if code == "uk" { "gb".into() } else { code }
}

/// `auto_pick <region> <protocol>[ skip=<provider>,...]`: the provider,
/// region and protocol to connect with, as JSON for the desktop. `skip` names
/// providers that just failed on this connect.
pub(crate) fn pick(region: &str, request: &str) -> Result<String, String> {
    let mut words = request.split_whitespace();
    let protocol = words.next().unwrap_or("auto");
    let skip: Vec<&str> = words.find_map(|word| word.strip_prefix("skip=")).map(|list| list.split(',').collect()).unwrap_or_default();
    if !valid_region(region) { return Err("Choose an Automatic region.".into()); }
    if !matches!(protocol, "auto" | "wireguard" | "stealth" | "masque" | "udp" | "tcp") { return Err("Unknown Automatic protocol.".into()); }
    let probe = fastest::can_probe(false);
    let eligible: Vec<&'static str> = PROVIDERS.iter().copied().filter(|provider| !skip.contains(provider)
        && provider_protocol(provider, protocol).is_some()
        // WARP has no regions: anycast picks the nearest data center.
        && !(*provider == "warp" && region != "auto")).collect();
    if eligible.is_empty() {
        return Err("No other VPN provider can connect with this region and protocol. Choose another in VPN settings.".into());
    }
    let start = Instant::now();
    let offers = collect(&eligible, region, protocol, probe);
    crate::timing("Automatic provider comparison", start);
    let choice = match choose(&offers) {
        Some(choice) => choice.clone(),
        // In a chosen country, no answer means no provider has a server there.
        None if region != "auto" => return Err("No VPN provider has a server in that region right now. Choose another region.".into()),
        // Nothing answered in time: WARP needs no list, so take it when it
        // can serve, else the first eligible provider in tie order, and let
        // its own connect pick the server.
        None => Offer { provider: if eligible.contains(&"warp") { "warp" } else { eligible[0] }, region: "auto".into(),
            cost: None, measured: false, detail: "no provider answered in time".into() },
    };
    let summary = offers.iter().map(|offer| format!("{} {}", offer.provider, match offer.cost {
        Some(cost) if offer.measured => format!("{cost:.0}"),
        Some(cost) => format!("~{cost:.0} (not timed)"),
        None => "unknown".into(),
    })).collect::<Vec<_>>().join(", ");
    crate::diagnostic("INFO", &format!("Automatic chose {} ({}, region {}) by cost [{summary}]; protocol {protocol}.",
        choice.provider, choice.detail, choice.region));
    let protocol = provider_protocol(choice.provider, protocol).unwrap_or("auto");
    Ok(crate::object(&[
        ("ok", "true".into()),
        ("provider", crate::quote(choice.provider)),
        ("region", crate::quote(&choice.region)),
        ("protocol", crate::quote(protocol)),
        ("message", crate::quote(&format!("Automatic chose {}.", choice.provider))),
    ]))
}

/// Measured offers first by cost, then untimed ones by estimated cost, then
/// the rest, keeping tie order.
fn choose(offers: &[Offer]) -> Option<&Offer> {
    offers.iter().min_by(|a, b| {
        let key = |offer: &Offer| match (offer.measured, offer.cost) {
            (true, Some(cost)) => (0, cost),
            (false, Some(cost)) => (1, cost),
            (_, None) => (2, 0.0),
        };
        let (a_key, b_key) = (key(a), key(b));
        a_key.0.cmp(&b_key.0).then(a_key.1.total_cmp(&b_key.1))
            .then(PROVIDERS.iter().position(|p| *p == a.provider).cmp(&PROVIDERS.iter().position(|p| *p == b.provider)))
    })
}

/// Asks every eligible provider for its best server at once, and keeps the
/// answers that come within `WAIT`.
fn collect(eligible: &[&'static str], region: &str, protocol: &str, probe: bool) -> Vec<Offer> {
    let (sender, receiver) = mpsc::channel();
    for &provider in eligible {
        let (sender, region, protocol) = (sender.clone(), region.to_owned(), protocol.to_owned());
        // Detached, so a slow list download does not hold up the choice.
        let spawned = std::thread::Builder::new().name("mustela-auto".into()).spawn(move || {
            let offer = offer(provider, &region, &protocol, probe);
            if let Err(error) = &offer { crate::diagnostic("WARN", &format!("Automatic: {provider} unavailable: {error}")); }
            let _ = sender.send(offer.ok().flatten());
        });
        if spawned.is_err() { continue; }
    }
    drop(sender);
    let mut deadline = Instant::now() + WAIT;
    let mut offers: Vec<Offer> = Vec::new();
    for _ in eligible {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else { break };
        match receiver.recv_timeout(left) {
            Ok(Some(offer)) => {
                if offer.measured && !offers.iter().any(|known| known.measured) { deadline = deadline.min(Instant::now() + GRACE); }
                offers.push(offer);
            }
            Ok(None) => {}
            Err(_) => break,
        }
    }
    offers
}

fn offer(provider: &'static str, region: &str, protocol: &str, probe: bool) -> Result<Option<Offer>, String> {
    let make = |best: Best, region: String, detail: String| Offer {
        provider, region, cost: best.cost_ms.map(|cost| cost * weight(provider)), measured: best.time.is_some(), detail,
    };
    Ok(match provider {
        "proton" => proton(region, probe)?,
        "riseup" => {
            let transport = if protocol == "tcp" { "tcp" } else { "udp" };
            crate::riseup::fastest(&crate::System, region, transport, probe)?.map(|(best, location, detail)|
                make(best, if region == "auto" { "auto".into() } else { location }, detail))
        }
        "vpngate" => {
            let transport = provider_protocol(provider, protocol).unwrap_or("auto");
            crate::vpngate::fastest(region, transport, probe)?.map(|(best, detail)| make(best, region.to_owned(), detail))
        }
        _ => Some(warp(probe)),
    })
}

/// Proton's offer, from the service, which holds the guest session.
fn proton(region: &str, probe: bool) -> Result<Option<Offer>, String> {
    let reply = crate::kill_switch::read_service_data(&format!("{}{region} {}", crate::proton::FASTEST, u8::from(probe)))?;
    let reply = crate::json::parse(&reply)?;
    if reply.get("none").is_some() { return Ok(None); }
    let cost = match reply.get("cost") { Some(crate::json::Json::Number(cost)) if cost.is_finite() && *cost >= 0.0 => Some(*cost), _ => None };
    let measured = matches!(reply.get("measured"), Some(crate::json::Json::Bool(true)));
    let country = reply.get("country").and_then(crate::json::Json::text).unwrap_or("").to_owned();
    if region != "auto" && !valid_region(&country) && country != "uk" { return Err("Proton named an invalid country.".into()); }
    let detail: String = reply.get("detail").and_then(crate::json::Json::text).unwrap_or("").chars().take(80).collect();
    Ok(Some(Offer {
        provider: "proton", region: if region == "auto" { "auto".into() } else { country },
        cost: cost.map(|cost| cost * weight("proton")), measured, detail,
    }))
}

fn warp(probe: bool) -> Offer {
    let candidates: Vec<Candidate> = WARP_ENTRIES.iter()
        .map(|ip| Candidate::new(SocketAddr::from((*ip, 443)), "warp")).collect();
    let best = fastest::best(&candidates, probe);
    let time = best.and_then(|best| best.time);
    Offer {
        provider: "warp", region: "auto".into(),
        cost: Some(time.map_or(WARP_UNTIMED_MS, |time| time.as_secs_f64() * 1000.0) * weight("warp")),
        // Timing was possible and neither entry answered: WARP is likely
        // blocked here, so it only wins when nothing else was timed.
        measured: time.is_some(),
        detail: time.map_or_else(|| "anycast, not timed".into(), |time| format!("anycast {} ms", time.as_millis())),
    }
}

/// `auto_regions`: the countries any provider serves, for the Automatic
/// region menu. Proton's list comes from the service, which signs up a guest
/// for it when none is warm, so Proton is compared by the time the user connects.
pub(crate) fn regions() -> Result<String, String> {
    let (vpngate, riseup, proton) = std::thread::scope(|scope| {
        let riseup = scope.spawn(|| crate::riseup::countries(&crate::System));
        let proton = scope.spawn(proton_countries);
        let vpngate = crate::vpngate::countries();
        (vpngate, riseup.join().unwrap_or_else(|_| Err("Riseup gateway list failed.".into())), proton.join().unwrap_or_default())
    });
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
    for (code, name) in vpngate.as_deref().unwrap_or_default() {
        let known = crate::proton::country_title(&iso(code));
        add(code, if known.len() == 2 { Some(name.as_str()) } else { None });
    }
    if countries.is_empty() {
        let errors = [riseup.err(), vpngate.err()].into_iter().flatten().collect::<Vec<_>>().join(" ");
        return Err(if errors.is_empty() { "No provider listed any regions yet.".into() } else { errors });
    }
    countries.sort_by(|a, b| a.1.cmp(&b.1));
    let rows = countries.iter().map(|(code, name)| crate::object(&[
        ("id", crate::quote(code)), ("name", crate::quote(name)),
    ])).collect::<Vec<_>>().join(",");
    Ok(crate::object(&[("ok", "true".into()), ("regions", format!("[{rows}]"))]))
}

/// Proton's free countries, from the service's region list.
fn proton_countries() -> Vec<String> {
    let Ok(reply) = crate::kill_switch::read_service_data(crate::proton::REGIONS) else { return Vec::new() };
    let Ok(reply) = crate::json::parse(&reply) else { return Vec::new() };
    reply.get("regions").and_then(crate::json::Json::array).into_iter().flatten()
        .filter_map(|region| region.get("id").and_then(crate::json::Json::text).map(str::to_owned)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(provider: &'static str, cost: Option<f64>, measured: bool) -> Offer {
        Offer { provider, region: "auto".into(), cost, measured, detail: String::new() }
    }

    #[test]
    fn protocols_limit_providers() {
        assert_eq!(provider_protocol("proton", "stealth"), Some("stealth"));
        assert_eq!(provider_protocol("warp", "stealth"), None);
        assert_eq!(provider_protocol("warp", "masque"), Some("masque"));
        assert_eq!(provider_protocol("riseup", "wireguard"), None);
        assert_eq!(provider_protocol("vpngate", "tcp"), Some("tcp"));
        assert_eq!(provider_protocol("riseup", "auto"), Some("auto"));
    }

    #[test]
    fn chooses_lowest_measured_cost_then_estimates() {
        let offers = [offer("riseup", Some(30.0), true), offer("proton", Some(40.0), true), offer("warp", Some(15.0), false)];
        assert_eq!(choose(&offers).unwrap().provider, "riseup");
        let offers = [offer("vpngate", Some(20.0), false), offer("proton", Some(25.0), false), offer("riseup", None, false)];
        assert_eq!(choose(&offers).unwrap().provider, "vpngate");
        // Ties go to the earlier provider in PROVIDERS.
        let offers = [offer("warp", Some(20.0), true), offer("proton", Some(20.0), true)];
        assert_eq!(choose(&offers).unwrap().provider, "proton");
        assert!(choose(&[]).is_none());
    }

    #[test]
    fn rejects_bad_requests() {
        assert!(pick("USA", "auto").is_err());
        assert!(pick("auto", "ipsec").is_err());
        // Stealth is Proton's alone, so skipping Proton leaves nothing.
        assert!(pick("auto", "stealth skip=proton").is_err());
        // WARP has no regions, and MASQUE is WARP's alone.
        assert!(pick("de", "masque").is_err());
    }

    #[test]
    fn normalizes_country_codes() {
        assert_eq!(iso("UK"), "gb");
        assert_eq!(iso("De"), "de");
    }
}
