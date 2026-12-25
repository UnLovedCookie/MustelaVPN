//! Choosing a Proton server: which free servers fit a region, skipping ones
//! that failed, and timing them for Automatic.
use super::*;

/// True when a free logical is online and in the chosen region ("" / "auto"
/// matches any country).
pub(super) fn usable(logical: &Json, region: &str) -> bool {
    number(logical, "Tier") == Some(0.0)
        && !number(logical, "Status").is_some_and(|s| s == 0.0)
        && (region.is_empty() || region == "auto"
            || exit_country(logical).as_deref() == Some(region))
}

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
    if let Some(last) = LAST_PICK.lock().ok().and_then(|mut last| last.take()) { mark_failed(last); }
}

fn mark_failed(server: std::net::Ipv4Addr) {
    if let Ok(mut failed) = FAILED.lock() {
        failed.retain(|(ip, at)| *ip != server && at.elapsed() < FAILED_FOR);
        failed.push((server, Instant::now()));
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

/// What a test of Proton's tunnels needs: a profile per protocol and its server, and
/// the local agent's sign-in.
pub(super) struct Trial { wireguard: String, stealth: String, servers: [std::net::Ipv4Addr; 2], agent: std::sync::Arc<rustls::ClientConfig> }

/// Proton's tunnels, tried in process (see `crate::auto::handshake_probe`): each
/// one's setup time and speed in ms and Mbit/s, as JSON numbers or "null".
///
/// Both use one key, and a server answers only the tunnel that shook hands last. So Stealth is
/// tried on the next best server, at the same time, and waits for WireGuard only where the region
/// has a single server. A server whose tunnel came up but carried nothing, while the other's did,
/// is left out of the next picks, so that the connect does not land on it.
fn tunnels(trial: &Trial, protocols: &str) -> [String; 4] {
    let number = |value: Option<f64>| value.map_or_else(|| "null".to_owned(), |value| format!("{value:.1}"));
    let wants = |protocol| protocols.split(',').any(|wanted| wanted == protocol) && crate::wireguard::validate(&trial.wireguard).is_ok();
    let test = |profile: &str, stealth| crate::auto::handshake_probe::profile(profile, stealth, Some(trial.agent.clone()));
    let wireguard = || wants("wireguard").then(|| test(&trial.wireguard, false)).flatten();
    let stealth = || (wants("stealth") && crate::proton::stealth::AVAILABLE).then(|| test(&trial.stealth, true)).flatten();
    let (wireguard, stealth) = if trial.servers[0] == trial.servers[1] { (wireguard(), stealth()) } else {
        std::thread::scope(|scope| {
            let stealth = scope.spawn(stealth);
            (wireguard(), stealth.join().ok().flatten())
        })
    };
    let speed = |found: &Option<crate::auto::handshake_probe::Found>| found.as_ref().map(|found| found.mbps.is_some());
    let dead = match (speed(&wireguard), speed(&stealth)) { (Some(false), Some(true)) => Some(trial.servers[0]), (Some(true), Some(false)) => Some(trial.servers[1]), _ => None };
    if let Some(server) = dead.filter(|_| trial.servers[0] != trial.servers[1]) {
        crate::diagnostic("WARN", &format!("Proton's server {server} carried no traffic in its test; other servers go first."));
        mark_failed(server);
    }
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
    let choices = timing_choices(&servers);
    let best = crate::auto::fastest::best(&choices, probe)?;
    let server = &servers[best.index];
    // Ranked by the times `best` has just taken.
    let next = crate::auto::fastest::order(&choices, false).into_iter().map(|(index, _)| &servers[index])
        .find(|other| other.entry != server.entry && other.public != server.public).unwrap_or(server);
    let trial = Trial {
        wireguard: super::config_profile(&guest.secret, server, false),
        stealth: super::config_profile(&guest.secret, next, true),
        servers: [server.entry, next.entry], agent: agent_tls(&guest).ok()?,
    };
    Some((best, format!("{} {} load {:.0}%", server.entry, server.country.to_ascii_uppercase(), server.load), server.country.clone(), trial))
}
