//! Read-only verification of resolver state.
#[cfg(unix)]
use crate::checked;
use crate::{dns, object, quote, routing_service, Runner};
use std::{fs, thread, time::{Duration, Instant}};

#[cfg_attr(windows, allow(dead_code))]
fn global_value(text: &str) -> &str {
    text.lines().find_map(|line|line.trim().strip_prefix("Global:")).unwrap_or("").trim()
}
#[cfg(unix)]
fn system_dns<R: Runner>(r: &R) -> Result<(String,String),String> {
    Ok((checked(r,"resolvectl",&["dns"],5)?,checked(r,"resolvectl",&["domain"],5)?))
}
/// Whether the system resolver uses the Mustela VPN forwarder, and whether
/// another catch-all DNS route is installed globally.
#[cfg(unix)]
fn resolver_state<R: Runner>(r: &R) -> Result<(bool,bool),String> {
    let (servers,domains)=system_dns(r)?;
    Ok((forwarder_routes(&servers,&domains), global_conflict(&servers,&domains)))
}
/// The forwarder is in use when the link that lists it also carries the
/// catch-all domain, as the service sets it up on the tunnel.
#[cfg(any(unix, test))]
fn forwarder_routes(servers: &str, domains: &str) -> bool {
    routing_service::forwarder_links(servers).into_iter().any(|link|
        routing_service::link_values(domains, link).contains(&"~."))
}
#[cfg(windows)]
fn resolver_state<R: Runner>(_: &R) -> Result<(bool,bool),String> {
    let servers=crate::sys::dns::routed_servers()?;
    let forwarder=dns::ADDRESS.split(':').next();
    Ok((servers.iter().any(|server| Some(server.as_str())==forwarder), !servers.is_empty()))
}
#[cfg_attr(windows, allow(dead_code))]
fn global_conflict(servers: &str, domains: &str) -> bool {
    !global_value(servers).is_empty() && global_value(domains).split_whitespace().any(|word|word=="~.")
}
struct DnsStatus {
    uuid: String,
    mode: String,
    resolver: Option<String>,
    protocol: Option<String>,
}

fn service_mode() -> Option<DnsStatus> {
    let data = fs::read_to_string(crate::sys::path(routing_service::STATUS)).ok()?;
    parse_status(&data)
}

fn parse_status(data: &str) -> Option<DnsStatus> {
    let mut fields = data.lines().peekable();
    let uuid = fields.next()?;
    let mode = fields.next()?;
    let resolver = if fields.peek().is_some_and(|value| !value.starts_with("protocol=")) {
        fields.next()
    } else {
        None
    };
    let protocol = if let Some(field) = fields.next() {
        let id = field.strip_prefix("protocol=")?;
        if !matches!(id, "h3" | "h2" | "dot" | "doq" | "dnscrypt") { return None; }
        Some(id.into())
    } else {
        None
    };
    if !crate::valid_uuid(uuid) || !dns::valid_status_resolver(mode, resolver) || fields.next().is_some() {
        return None;
    }
    Some(DnsStatus { uuid: uuid.into(), mode: mode.into(), resolver: resolver.map(str::to_owned), protocol })
}
/// The service's latest DNS setup error for this connection, if any.
fn setup_error(uuid: &str, mode: &str) -> Option<String> {
    let detail=fs::read_to_string(crate::sys::path(routing_service::DNS_ERROR)).ok()?;
    let mut lines=detail.lines();
    (lines.next()==Some(uuid) && lines.next()==Some(mode)).then(|| lines.next().map(str::to_owned)).flatten()
}
pub(crate) fn wait_for_service(uuid: &str, mode: &str) -> Result<(),String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        crate::attempt::check()?;
        if service_mode().is_some_and(|status| status.uuid == uuid && status.mode == mode) {
            return Ok(());
        }
        // The service retries a failed setup only after the same timeouts, so
        // report the first failure at once; the desktop can then try another server.
        if let Some(message)=setup_error(uuid,mode) {
            return Err(format!("Encrypted DNS setup failed: {message}"));
        }
        if Instant::now() >= deadline { break; }
        thread::sleep(Duration::from_millis(20));
    }
    if let Some(message)=setup_error(uuid,mode) { return Err(format!("Encrypted DNS setup failed: {message}")); }
    Err(if cfg!(windows) { "Mustela VPN DNS service did not confirm this profile. See the Mustela VPN service log." }
        else { "Mustela VPN DNS service did not confirm this profile. See journalctl -u mustela.service." }.into())
}
pub fn status<R: Runner>(r: &R) -> String {
    let state=service_mode();
    let (ours,conflict)=if state.is_some() {resolver_state(r).unwrap_or_default()} else {Default::default()};
    let selected=state.is_some() && ours;
    object(&[("ok","true".into()),
        ("mode", quote(state.as_ref().map(|status| status.mode.as_str()).unwrap_or(""))),
        ("resolver", quote(state.as_ref().and_then(|status| status.resolver.as_deref()).unwrap_or(""))),
        ("protocol", quote(state.as_ref().and_then(|status| status.protocol.as_deref()).unwrap_or(""))),
        ("running",selected.to_string()),("selected",selected.to_string()),
        ("global_route",(!selected && conflict).to_string())])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_status_keeps_the_requested_mode_and_reports_the_live_protocol() {
        let uuid = "01234567-89ab-cdef-0123-456789abcdef";
        let automatic = parse_status(&format!("{uuid}\nauto-auto\ncontrold\nprotocol=h2\n")).unwrap();
        assert_eq!(automatic.mode, "auto-auto");
        assert_eq!(automatic.resolver.as_deref(), Some("controld"));
        assert_eq!(automatic.protocol.as_deref(), Some("h2"));

        let manual = parse_status(&format!("{uuid}\nquad9-doq\nprotocol=doq\n")).unwrap();
        assert_eq!(manual.resolver, None);
        assert_eq!(manual.protocol.as_deref(), Some("doq"));

        let legacy = parse_status(&format!("{uuid}\nauto-auto\ncontrold\n")).unwrap();
        assert_eq!(legacy.resolver.as_deref(), Some("controld"));
        assert_eq!(legacy.protocol, None);
        assert!(parse_status(&format!("{uuid}\nquad9-doq\n")).is_some());
        assert!(parse_status(&format!("{uuid}\nauto-auto\ncontrold\nprotocol=udp\n")).is_none());
    }
    #[test]
    fn global_route_conflicts_depend_on_servers_and_domains() {
        assert!(global_conflict("Global: 127.0.0.1","Global: ~."));
        assert!(!global_conflict("Global: 127.0.0.1","Global:"));
        assert!(!global_conflict("Global:","Global: ~."));
    }
    #[test]
    fn the_forwarder_counts_only_with_its_catch_all_domain() {
        let servers=format!("Global:\nLink 24 (mustela0): {}\nLink 2 (wlan0): 10.0.0.1",dns::ADDRESS);
        assert!(forwarder_routes(&servers,"Global:\nLink 24 (mustela0): ~.\nLink 2 (wlan0):"));
        assert!(!forwarder_routes(&servers,"Global: ~.\nLink 24 (mustela0):\nLink 2 (wlan0):"));
        assert!(!forwarder_routes("Global:\nLink 2 (wlan0): 10.0.0.1","Global:\nLink 2 (wlan0): ~."));
    }
}
