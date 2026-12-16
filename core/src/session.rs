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
/// Whether the system resolver uses the Mustela VPN forwarder, and whether any
/// catch-all DNS route is installed.
#[cfg(unix)]
fn resolver_state<R: Runner>(r: &R) -> Result<(bool,bool),String> {
    let (servers,domains)=system_dns(r)?;
    let conflict=global_conflict(&servers,&domains);
    Ok((global_value(&servers)==dns::ADDRESS && conflict, conflict))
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
}

fn service_mode() -> Option<DnsStatus> {
    let data = fs::read_to_string(crate::sys::path(routing_service::STATUS)).ok()?;
    let mut fields = data.lines();
    let uuid = fields.next()?;
    let mode = fields.next()?;
    let resolver = fields.next();
    if !crate::valid_uuid(uuid) || !dns::valid_status_resolver(mode, resolver) || fields.next().is_some() {
        return None;
    }
    Some(DnsStatus { uuid: uuid.into(), mode: mode.into(), resolver: resolver.map(str::to_owned) })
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
        ("running",selected.to_string()),("selected",selected.to_string()),
        ("global_route",(!selected && conflict).to_string())])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn global_route_conflicts_depend_on_servers_and_domains() {
        assert!(global_conflict("Global: 127.0.0.1","Global: ~."));
        assert!(!global_conflict("Global: 127.0.0.1","Global:"));
        assert!(!global_conflict("Global:","Global: ~."));
    }
}
