//! Choosing a Proton server: which free servers fit a region, skipping ones
//! that failed, and timing them for Automatic.
use super::*;
use crate::auto::handshake_probe::Signin;

/// True when a free logical is online and in the chosen region ("" / "auto"
/// matches any country).
pub(super) fn usable(logical: &Json, region: &str) -> bool {
    number(logical, "Tier") == Some(0.0)
        && !number(logical, "Status").is_some_and(|s| s == 0.0)
        && (region.is_empty() || region == "auto"
            || exit_country(logical).as_deref() == Some(region))
}

/// The bit of a logical server's "Features" that says it carries IPv6.
const IPV6: u32 = 1 << 4;

/// All online free-tier servers in `region` ("" / "auto" matches any country).
pub(super) fn candidates(logicals: &Json, region: &str) -> Vec<Server> {
    let Some(logicals) = logicals.get("LogicalServers").and_then(Json::array) else { return Vec::new() };
    let mut found = Vec::new();
    for logical in logicals {
        if !usable(logical, region) { continue; }
        let Some(servers) = logical.get("Servers").and_then(Json::array) else { continue; };
        for server in servers {
            if number(server, "Status").is_some_and(|s| s == 0.0) { continue; }
            let (Ok(entry), Ok(public)) = (text(server, "EntryIP"), text(server, "X25519PublicKey")) else { continue; };
            let Ok(entry) = entry.parse::<std::net::Ipv4Addr>() else { continue; };
            if !valid_key(public) { continue; }
            found.push(Server {
                entry, public: public.to_owned(), stealth: stealth_entry(server, entry),
                country: exit_country(logical).unwrap_or_default(), place: place(logical),
                ipv6: number(logical, "Features").is_some_and(|features| features as u32 & IPV6 != 0),
                load: number(logical, "Load").filter(|load| (0.0..=100.0).contains(load)).unwrap_or(50.0),
            });
        }
    }
    found
}

/// A logical server's position from its "Location", when given.
pub(super) fn place(logical: &Json) -> Option<(f64, f64)> {
    let location = logical.get("Location")?;
    let (lat, long) = (number(location, "Lat")?, number(location, "Long")?);
    ((-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&long)).then_some((lat, long))
}

/// Servers handed out recently that then failed, skipped for a while so a
/// retry lands elsewhere. The last pick moves here when the desktop asks for
/// another server.
pub(super) static FAILED: Mutex<Vec<(std::net::Ipv4Addr, Instant)>> = Mutex::new(Vec::new());
pub(super) static LAST_PICK: Mutex<Option<std::net::Ipv4Addr>> = Mutex::new(None);
pub(super) const FAILED_FOR: Duration = Duration::from_secs(15 * 60);

/// Marks the server handed out last as failed, so the next pick avoids it.
pub(super) fn skip_last_pick() {
    let Some(last) = LAST_PICK.lock().ok().and_then(|mut last| last.take()) else { return };
    if let Ok(mut failed) = FAILED.lock() {
        failed.retain(|(ip, at)| *ip != last && at.elapsed() < FAILED_FOR);
        failed.push((last, Instant::now()));
    }
}

pub(super) fn recently_failed(ip: std::net::Ipv4Addr) -> bool {
    FAILED.lock().is_ok_and(|failed| failed.iter().any(|(known, at)| *known == ip && at.elapsed() < FAILED_FOR))
}

/// Pick the fastest online free-tier server, in `region` when one is given.
/// Servers are timed with a TCP handshake to their Stealth port (the same
/// host as the WireGuard entry), and a busy server's round trip counts for
/// more, as Proton's apps weigh load. A server that just failed is skipped.
pub(super) fn pick_server(logicals: &Json, region: &str, probe: bool) -> Result<Server, String> {
    let mut servers = working_candidates(logicals, region);
    if servers.is_empty() {
        return Err(if region.is_empty() || region == "auto" {
            "Proton has no free guest servers available right now.".into()
        } else {
            "Proton has no free server in that region right now. Choose another region.".into()
        });
    }
    let choices = timing_choices(&servers);
    let ranked = crate::auto::fastest::order(&choices, probe);
    let (index, time) = ranked.first().copied().ok_or(ERR)?;
    let server = servers.swap_remove(index);
    crate::diagnostic("INFO", &format!("Proton chose {} ({}, load {:.0}%{}) from {} servers.",
        server.entry, server.country.to_ascii_uppercase(), server.load,
        time.map_or_else(|| ", not timed".to_owned(), |t| format!(", {} ms", t.as_millis())), choices.len()));
    if let Ok(mut last) = LAST_PICK.lock() { *last = Some(server.entry); }
    Ok(server)
}

/// The servers in `region`, leaving out ones that just failed unless no
/// others are left.
pub(super) fn working_candidates(logicals: &Json, region: &str) -> Vec<Server> {
    let mut servers = candidates(logicals, region);
    if servers.iter().any(|server| !recently_failed(server.entry)) {
        servers.retain(|server| !recently_failed(server.entry));
    }
    servers
}

/// Each server as `crate::auto::fastest` times it: a TCP handshake to its Stealth
/// port, counting a busy server's round trip for more.
pub(super) fn timing_choices(servers: &[Server]) -> Vec<crate::auto::fastest::Candidate> {
    servers.iter().map(|server| crate::auto::fastest::Candidate {
        probe: server.stealth.into(),
        group: server.country.clone(),
        place: server.place,
        // Load 0 is neutral, a full server counts as 50% slower.
        factor: 1.0 + server.load / 200.0,
    }).collect()
}

/// The service request for Automatic's Proton offer: "proton-fastest <region> <probe 0|1> <protocols>",
/// with the protocols to try tunnels of, such as "wireguard,stealth".
/// The guest session and its server list live in the service's state, which
/// only the service can read, so the comparison runs there.
pub(crate) const FASTEST: &str = "proton-fastest ";

/// Service side of `FASTEST`: Proton's fastest free server in the region, as
/// JSON with its cost, whether it was timed, its country and a description,
/// or `{"none":true}` when no guest session is warm yet (one is then started
/// in the background) or no server is free there.
pub(crate) fn service_fastest(request: &str) -> Result<String, String> {
    let mut words = request.splitn(3, ' ');
    let (Some(region), Some(probe), Some(protocols)) = (words.next(), words.next(), words.next()) else { return Err("Invalid Proton comparison request.".into()) };
    if !valid_region(region) || region.is_empty() { return Err("Choose a Proton region.".into()); }
    let probe = match probe { "1" => true, "0" => false, _ => return Err("Invalid Proton comparison request.".into()) };
    let Some((best, detail, country, trial)) = fastest(region, probe) else { return Ok(crate::object(&[("none", "true".into())])) };
    let tunnels = tunnels(&trial, if probe { protocols } else { "" });
    Ok(crate::object(&[
        ("wireguard_ms", tunnels[0].clone()), ("wireguard_mbps", tunnels[1].clone()),
        ("stealth_ms", tunnels[2].clone()), ("stealth_mbps", tunnels[3].clone()),
        ("cost", best.cost_ms.map_or_else(|| "null".into(), |cost| format!("{cost:.3}"))),
        ("measured", best.time.is_some().to_string()),
        ("country", quote(&country)),
        ("detail", quote(&detail)),
    ]))
}

/// What a test of Proton's tunnels needs: a profile per protocol and the local agent's sign-in.
pub(super) struct Trial { wireguard: String, stealth: String, signin: std::sync::Arc<Signin> }

/// Proton's tunnels, tried in process (see `crate::auto::handshake_probe`): each
/// one's setup time and speed in ms and Mbit/s, as JSON numbers or "null".
///
/// One after the other on the same server: they use one key, and a server answers only the tunnel
/// that shook hands last. Only Stealth's TLS connection opens beside WireGuard's test. Stealth then needs no
/// sign-in of its own: a second one often got no answer (8 of 18 tries on the laptop, 2026-12-25).
/// On two servers at once both get their speed, but then Proton's local agents ignored the next connect in 6 of 47 tries, for up to 20 s (laptop, 2026-12-25; 0 of 32 before).
fn tunnels(trial: &Trial, protocols: &str) -> [String; 4] {
    let number = |value: Option<f64>| value.map_or_else(|| "null".to_owned(), |value| format!("{value:.1}"));
    let wants = |protocol| protocols.split(',').any(|wanted| wanted == protocol) && crate::wireguard::validate(&trial.wireguard).is_ok();
    let test = |profile: &str, stealth, turn| crate::auto::handshake_probe::profile(profile, stealth, Some(trial.signin.clone()), turn);
    let turn = tokio_util::sync::CancellationToken::new();
    let (wireguard, stealth) = std::thread::scope(|scope| {
        // Gives Stealth its turn even if WireGuard's test panics, or the scope would wait forever.
        let done = turn.clone().drop_guard();
        let stealth = (wants("stealth") && crate::proton::stealth::AVAILABLE).then(|| scope.spawn(|| test(&trial.stealth, true, turn.clone())));
        let wireguard = wants("wireguard").then(|| test(&trial.wireguard, false, crate::auto::handshake_probe::now())).flatten();
        drop(done);
        (wireguard, stealth.and_then(|test| test.join().ok()).flatten())
    });
    let ms = |found: &Option<crate::auto::handshake_probe::Found>| number(found.as_ref().map(|found| found.handshake.as_secs_f64() * 1000.0));
    let mbps = |found: &Option<crate::auto::handshake_probe::Found>| number(found.as_ref().and_then(|found| found.mbps));
    [ms(&wireguard), mbps(&wireguard), ms(&stealth), mbps(&stealth)]
}

/// Proton's fastest free server in `region`: its cost (see
/// `crate::auto::fastest::best`), a description, and the server's country as Proton
/// names it, the region to enroll in when one was asked for (Proton has used
/// "uk" for the ISO code "gb"). None when no guest session is warm yet or no
/// server is free there.
pub(super) fn fastest(region: &str, probe: bool) -> Option<(crate::auto::fastest::Best, String, String, Trial)> {
    let guest = warm_guest()?;
    let list = json::parse_bounded(&guest.logicals, LOGICALS_LIMIT).ok()?;
    let mut servers = working_candidates(&list, region);
    if servers.is_empty() && region == "gb" { servers = working_candidates(&list, "uk"); }
    let best = crate::auto::fastest::best(&timing_choices(&servers), probe)?;
    let server = &servers[best.index];
    let profile = |stealth| super::config_profile(&guest.secret, server, stealth);
    let trial = Trial { wireguard: profile(false), stealth: profile(true), signin: Signin::new(agent_tls(&guest).ok()?) };
    Some((best, format!("{} {} load {:.0}%", server.entry, server.country.to_ascii_uppercase(), server.load), server.country.clone(), trial))
}
