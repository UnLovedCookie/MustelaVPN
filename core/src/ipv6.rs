//! A temporary IPv6 block for app-managed Riseup connections.
// The nftables table is the Linux form; Windows uses firewall filters.
#![cfg_attr(windows, allow(dead_code, unused_imports))]
use crate::{checked, Runner, System};
use std::{fs, io::ErrorKind};

const STATUS: &str = "/run/mustela-riseup-ipv6";
const TABLE: &str = "mustela_ipv6";
const OWNER: &str = "Mustela VPN Riseup IPv6 guard";
fn rules() -> String {
    format!(r#"table ip6 {TABLE} {{
    comment "{OWNER}";
    chain inbound {{ type filter hook input priority filter; policy accept; iifname != "lo" drop; }}
    chain outbound {{ type filter hook output priority filter; policy accept; oifname != "lo" {} }}
    chain transit {{ type filter hook forward priority filter; policy drop; }}
}}"#, crate::nft::REFUSE)
}

fn installed<R: Runner>(r: &R) -> Result<bool, String> {
    let reply = match r.run("nft", &["list", "table", "ip6", TABLE], 5) {
        Err(error) if error == "nft is not installed" => return Ok(false),
        result => result?,
    };
    if reply.success {
        let marker = format!("comment \"{OWNER}\"");
        if reply.out.lines().any(|line| line.trim().trim_end_matches(';') == marker) { return Ok(true); }
        return Err("The IPv6 firewall table exists without Mustela VPN's ownership marker.".into());
    }
    if reply.err.contains("No such file or directory") { return Ok(false); }
    Err(format!("Could not inspect the Mustela VPN IPv6 firewall: {}", reply.err.trim()))
}
#[cfg(unix)]
pub(crate) fn nft_available<R: Runner>(r: &R) -> Result<(), String> {
    checked(r, "nft", &["--version"], 5).map(|_| ())
}
/// Windows blocks IPv6 with filters in the service, which needs no tool.
#[cfg(windows)]
pub(crate) fn nft_available<R: Runner>(_: &R) -> Result<(), String> { Ok(()) }
pub(crate) fn clear_confirmation() -> Result<(), String> {
    match fs::remove_file(crate::sys::path(STATUS)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}
fn confirm(uuids: &[String]) -> Result<(), String> {
    let value = uuids.join("\n");
    if fs::read_to_string(crate::sys::path(STATUS)).as_deref().ok() != Some(value.as_str()) {
        crate::atomic::write(&crate::sys::path(STATUS), value).map_err(|e| e.to_string())?;
    }
    Ok(())
}
/// The Windows form of the nftables table: filters in a dynamic firewall
/// session that drop non-loopback IPv6 and vanish if the service stops.
#[cfg(windows)]
pub(crate) fn sync(_: &System, uuids: &[String]) -> Result<(), String> {
    static GUARD: std::sync::Mutex<Option<crate::sys::wfp::Ipv6Guard>> = std::sync::Mutex::new(None);
    let mut guard = GUARD.lock().map_err(|_| "IPv6 firewall update lock failed")?;
    if uuids.is_empty() && crate::openvpn::ipv6_lease() { return Ok(()); }
    if uuids.is_empty() {
        if guard.take().is_some() { eprintln!("Mustela VPN removed its IPv6 firewall block"); }
        return clear_confirmation();
    }
    if guard.is_none() {
        clear_confirmation()?;
        *guard = Some(crate::sys::wfp::Ipv6Guard::new()?);
        eprintln!("Mustela VPN blocked non-loopback IPv6 for OpenVPN");
    }
    confirm(uuids)
}
#[cfg(unix)]
static UPDATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[cfg(unix)]
pub(crate) fn sync(r: &System, uuids: &[String]) -> Result<(), String> {
    let _update = UPDATE.lock().map_err(|_| "IPv6 firewall update lock failed")?;
    apply(r, uuids)
}
#[cfg(unix)]
fn apply(r: &System, uuids: &[String]) -> Result<(), String> {
    if uuids.is_empty() && crate::openvpn::ipv6_lease() { return Ok(()); }
    let blocked = !uuids.is_empty();
    let present = installed(r)?;
    if blocked && !present {
        clear_confirmation()?;
        crate::nft::apply(r, &rules())?;
        eprintln!("Mustela VPN blocked non-loopback IPv6 for OpenVPN");
    }
    if blocked {
        confirm(uuids)?;
    } else {
        if present {
            checked(r, "nft", &["delete", "table", "ip6", TABLE], 5)?;
            eprintln!("Mustela VPN removed its IPv6 firewall block");
        }
        clear_confirmation()?;
    }
    Ok(())
}
/// Puts the block back if another program removed it while a session needs it.
#[cfg(unix)]
pub(crate) fn repair() -> Result<(), String> {
    // Before reading the sessions: a disconnect may be removing the block, and then none is left.
    let _update = UPDATE.lock().map_err(|_| "IPv6 firewall update lock failed")?;
    let ids = fs::read_to_string(crate::sys::path(STATUS)).unwrap_or_default();
    if ids.is_empty() { return Ok(()); }
    apply(&System, &ids.lines().map(String::from).collect::<Vec<_>>())
}
pub(crate) fn confirmed(uuid: &str) -> bool {
    fs::read_to_string(crate::sys::path(STATUS)).is_ok_and(|data| data.lines().any(|line| line == uuid))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_absent_table_but_refuses_unowned_table() {
        struct Nft(bool);
        impl Runner for Nft {
            fn run(&self, _: &str, _: &[&str], _: u64) -> Result<crate::Reply, String> {
                Ok(crate::Reply { success: self.0, out: String::new(), err: if self.0 {
                    String::new()
                } else { "Error: No such file or directory".into() } })
            }
        }
        assert_eq!(installed(&Nft(false)), Ok(false));
        assert!(installed(&Nft(true)).is_err());
    }
}
