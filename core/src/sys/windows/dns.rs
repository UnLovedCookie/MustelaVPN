//! Name resolution through the tunnel, the Windows form of the `~.` routing
//! domain that Mustela VPN gives the tunnel in systemd-resolved.
//!
//! The tunnel adapter carries the chosen resolvers and a firewall filter
//! keeps queries, and other apps' traffic, from leaving through any other
//! adapter. A catch-all Name Resolution Policy rule would do the same for
//! queries, but every change to that policy
//! makes the DNS client reread the hosts file, and all lookups wait for
//! seconds when it holds a large blocklist. Adapter resolvers do not.
use super::{net, wfp::TunnelGuard};
use crate::{checked, System, TAILNET_TUNNEL, TUNNEL};
use std::{net::IpAddr, sync::Mutex};

static GUARD: Mutex<Option<TunnelGuard>> = Mutex::new(None);

/// Sends all name resolution to `servers` and keeps other traffic in the tunnel too.
pub(crate) fn route_all(servers: &[IpAddr]) -> Result<(), String> {
    if servers.is_empty() { return Err("No DNS servers to apply.".into()); }
    let mut guard = GUARD.lock().map_err(|_| "DNS filter state unavailable")?;
    // Filters name the adapter, which is new for every connection.
    let new = TunnelGuard::new(TUNNEL)?;
    if net::interface_exists(TAILNET_TUNNEL) { new.permit(TAILNET_TUNNEL)?; }
    *guard = Some(new);
    net::set_dns(TUNNEL, servers).inspect_err(|_| *guard = None)
}

/// Lets other apps use `adapter` too while `route_all` keeps them in the tunnel.
pub(crate) fn permit(adapter: &str) -> Result<(), String> {
    GUARD.lock().map_err(|_| "DNS filter state unavailable")?.as_ref().map_or(Ok(()), |guard| guard.permit(adapter))
}

/// The resolvers applied by `route_all`, also when asked by the desktop app.
pub(crate) fn routed_servers() -> Result<Vec<String>, String> { net::dns_servers(TUNNEL) }

/// Returns name resolution to the other adapters.
pub(crate) fn clear() -> Result<(), String> {
    *GUARD.lock().map_err(|_| "DNS filter state unavailable")? = None;
    if net::interface_exists(TUNNEL) { net::set_dns(TUNNEL, &[]) } else { Ok(()) }
}

/// Removes the policy rule that Mustela VPN 0.9.3 and earlier left after a crash.
/// PowerShell takes about a second to start, so it runs only when the
/// registry holds such a rule.
pub(crate) fn remove_old_rule() -> Result<(), String> {
    if !old_rule_present() { return Ok(()); }
    checked(&System, "powershell", &["-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
        "$ErrorActionPreference='Stop'; Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'RustVPN' } | \
         Remove-DnsClientNrptRule -Force"], 20).map(drop)
}

/// Whether an NRPT rule commented 'RustVPN' is stored under DnsPolicyConfig.
fn old_rule_present() -> bool {
    use windows_sys::Win32::System::Registry::{RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_SZ};
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let path = wide(r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig");
    let mut root: HKEY = std::ptr::null_mut();
    // Unreadable means unknown: let PowerShell decide.
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut root) } != 0 { return false; }
    let comment = wide("Comment");
    let mut found = false;
    for index in 0.. {
        let mut name = [0u16; 256];
        let mut len = name.len() as u32;
        let code = unsafe { RegEnumKeyExW(root, index, name.as_mut_ptr(), &mut len, std::ptr::null(),
            std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
        if code != 0 { break; }
        let mut value = [0u16; 64];
        let mut size = std::mem::size_of_val(&value) as u32;
        let read = unsafe { RegGetValueW(root, name.as_ptr(), comment.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(),
            value.as_mut_ptr().cast(), &mut size) };
        if read == 0 && String::from_utf16_lossy(&value[..(size as usize / 2).saturating_sub(1)]) == "RustVPN" {
            found = true;
            break;
        }
    }
    unsafe { RegCloseKey(root) };
    found
}
