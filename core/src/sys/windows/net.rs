//! Tunnel addresses, routes and resolvers through the IP Helper API.
//!
//! Linux steers unmarked traffic into the tunnel with a policy rule. Windows
//! has no socket marks, so the tunnel receives the two half-default routes in
//! each family and the VPN endpoint keeps a host route through the physical
//! network that carried it before the tunnel came up.
use ipnetwork::{IpNetwork, Ipv4Network};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::*;

pub(crate) fn wide(text: &str) -> Vec<u16> { text.encode_utf16().chain(Some(0)).collect() }

pub(crate) fn luid(alias: &str) -> Option<NET_LUID_LH> {
    let mut luid = NET_LUID_LH::default();
    (unsafe { ConvertInterfaceAliasToLuid(wide(alias).as_ptr(), &mut luid) } == NO_ERROR).then_some(luid)
}

pub(crate) fn interface_exists(alias: &str) -> bool { luid(alias).is_some() }

pub(crate) fn interface_index(alias: &str) -> Option<u32> {
    let luid = luid(alias)?;
    let mut index = 0;
    (unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) } == NO_ERROR).then_some(index)
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    let mut address = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(ip) => {
            address.Ipv4.sin_family = AF_INET;
            address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        }
        IpAddr::V6(ip) => {
            address.Ipv6.sin6_family = AF_INET6;
            address.Ipv6.sin6_addr.u.Byte = ip.octets();
        }
    }
    address
}

fn ip_of(address: &SOCKADDR_INET) -> Option<IpAddr> {
    unsafe {
        match address.si_family {
            AF_INET => Some(Ipv4Addr::from(address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Some(Ipv6Addr::from(address.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

fn check(code: u32, action: &str) -> Result<(), String> {
    if code == NO_ERROR { Ok(()) } else { Err(format!("{action} failed (Windows error {code}).")) }
}

/// The interface and next hop Windows would use for a destination now.
fn best_route(destination: IpAddr) -> Option<MIB_IPFORWARD_ROW2> {
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let target = sockaddr(destination);
    let code = unsafe { GetBestRoute2(std::ptr::null(), 0, std::ptr::null(), &target, 0, &mut route, &mut source) };
    (code == NO_ERROR).then_some(route)
}

/// The alias of the interface Windows would use for a destination now.
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn route_alias(destination: IpAddr) -> Option<String> {
    let route = best_route(destination)?;
    let mut alias = [0u16; 257];
    (unsafe { ConvertInterfaceLuidToAlias(&route.InterfaceLuid, alias.as_mut_ptr(), alias.len()) } == NO_ERROR).then(|| {
        let length = alias.iter().position(|c| *c == 0).unwrap_or(alias.len());
        String::from_utf16_lossy(&alias[..length])
    })
}

/// True when the system route to `destination` leaves through `alias`.
pub(crate) fn routes_via(alias: &str, destination: IpAddr) -> bool {
    let (Some(tunnel), Some(route)) = (luid(alias), best_route(destination)) else { return false; };
    unsafe { route.InterfaceLuid.Value == tunnel.Value }
}

/// One log line on the tunnel adapter's state, counters and the route a
/// probe to `destination` takes, for when traffic does not flow.
pub(crate) fn diagnose(alias: &str, destination: IpAddr) -> String {
    let Some(tunnel) = luid(alias) else { return format!("{alias}: adapter missing"); };
    let mut entry = MIB_IF_ROW2::default();
    entry.InterfaceLuid = tunnel;
    let interface = if unsafe { GetIfEntry2(&mut entry) } == NO_ERROR {
        format!("oper {} media {} in {} B/{} pkts (discards {}, errors {}), out {} B/{} pkts (discards {}, errors {})",
            entry.OperStatus, entry.MediaConnectState, entry.InOctets, entry.InUcastPkts, entry.InDiscards, entry.InErrors,
            entry.OutOctets, entry.OutUcastPkts, entry.OutDiscards, entry.OutErrors)
    } else { "no interface counters".into() };
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let target = sockaddr(destination);
    let route = if unsafe { GetBestRoute2(std::ptr::null(), 0, std::ptr::null(), &target, 0, &mut route, &mut source) } == NO_ERROR {
        format!("route to {destination}: {} interface, source {:?}, prefix {:?}/{}, metric {}",
            if unsafe { route.InterfaceLuid.Value == tunnel.Value } { "tunnel" } else { "other" },
            ip_of(&source), ip_of(&route.DestinationPrefix.Prefix), route.DestinationPrefix.PrefixLength, route.Metric)
    } else { format!("no route to {destination}") };
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    let mut addresses = Vec::new();
    if unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) } == NO_ERROR {
        let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize) };
        for row in rows.iter().filter(|row| unsafe { row.InterfaceLuid.Value == tunnel.Value }) {
            addresses.push(format!("{:?}/{} dad {}", ip_of(&row.Address), row.OnLinkPrefixLength, row.DadState));
        }
        unsafe { FreeMibTable(table.cast()) };
    }
    format!("{alias}: {interface}; {route}; addresses [{}]", addresses.join(", "))
}

pub(crate) fn interface_ipv4(alias: &str) -> Option<Ipv4Addr> {
    let tunnel = luid(alias)?;
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    if unsafe { GetUnicastIpAddressTable(AF_INET, &mut table) } != NO_ERROR { return None; }
    let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize) };
    let found = rows.iter().find(|row| unsafe { row.InterfaceLuid.Value == tunnel.Value })
        .and_then(|row| match ip_of(&row.Address) { Some(IpAddr::V4(ip)) => Some(ip), _ => None });
    unsafe { FreeMibTable(table.cast()) };
    found
}

/// Turns off duplicate address detection on a tunnel adapter, which nothing
/// else shares. OpenVPN 3 adds its address through netsh, and Windows would
/// otherwise hold that address as tentative for about three seconds.
pub(crate) fn skip_duplicate_address_detection(alias: &str) -> Result<(), String> {
    let tunnel = luid(alias).ok_or_else(|| format!("Tunnel adapter {alias} is missing."))?;
    for family in [AF_INET, AF_INET6] {
        let mut row = MIB_IPINTERFACE_ROW::default();
        unsafe { InitializeIpInterfaceEntry(&mut row) };
        row.Family = family;
        row.InterfaceLuid = tunnel;
        check(unsafe { GetIpInterfaceEntry(&mut row) }, "Reading the tunnel interface")?;
        row.DadTransmits = 0;
        if family == AF_INET { row.SitePrefixLength = 0; }
        check(unsafe { SetIpInterfaceEntry(&mut row) }, "Configuring the tunnel interface")?;
    }
    Ok(())
}

fn address_row(interface: NET_LUID_LH, address: IpAddr) -> MIB_UNICASTIPADDRESS_ROW {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = interface;
    row.Address = sockaddr(address);
    row
}

pub(crate) fn remove_address(alias: &str, address: Ipv4Addr) -> Result<(), String> {
    let tunnel = luid(alias).ok_or_else(|| format!("Tunnel adapter {alias} is missing."))?;
    let code = unsafe { DeleteUnicastIpAddressEntry(&address_row(tunnel, address.into())) };
    if code == ERROR_NOT_FOUND { Ok(()) } else { check(code, "Removing a tunnel address") }
}

/// Sets the MTU and a preferred metric, then adds the tunnel addresses.
pub(crate) fn configure(alias: &str, mtu: u16, addresses: &[IpNetwork]) -> Result<(), String> {
    let tunnel = luid(alias).ok_or_else(|| format!("Tunnel adapter {alias} is missing."))?;
    for family in [AF_INET, AF_INET6] {
        let mut row = MIB_IPINTERFACE_ROW::default();
        unsafe { InitializeIpInterfaceEntry(&mut row) };
        row.Family = family;
        row.InterfaceLuid = tunnel;
        check(unsafe { GetIpInterfaceEntry(&mut row) }, "Reading the tunnel interface")?;
        // Windows refuses less for IPv6.
        row.NlMtu = if family == AF_INET6 { mtu.max(1280) } else { mtu }.into();
        row.UseAutomaticMetric = 0;
        row.Metric = 0;
        // Windows rejects SetIpInterfaceEntry for IPv4 with a site prefix.
        if family == AF_INET { row.SitePrefixLength = 0; }
        check(unsafe { SetIpInterfaceEntry(&mut row) }, "Configuring the tunnel interface")?;
    }
    for network in addresses {
        let mut row = address_row(tunnel, network.ip());
        row.OnLinkPrefixLength = network.prefix();
        row.DadState = IpDadStatePreferred;
        let code = unsafe { CreateUnicastIpAddressEntry(&row) };
        if code != NO_ERROR && code != ERROR_OBJECT_ALREADY_EXISTS {
            check(code, &format!("Adding tunnel address {network}"))?;
        }
    }
    Ok(())
}

fn route_row(interface: NET_LUID_LH, destination: IpAddr, prefix: u8, next_hop: Option<SOCKADDR_INET>) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = interface;
    row.DestinationPrefix.Prefix = sockaddr(destination);
    row.DestinationPrefix.PrefixLength = prefix;
    row.NextHop = next_hop.unwrap_or_else(|| {
        let mut on_link = SOCKADDR_INET::default();
        on_link.si_family = if destination.is_ipv4() { AF_INET } else { AF_INET6 };
        on_link
    });
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

/// Routes added for one tunnel. Dropping the value removes them.
#[derive(Default)]
pub(crate) struct Routes { rows: Vec<MIB_IPFORWARD_ROW2> }

impl Routes {
    fn add(&mut self, row: MIB_IPFORWARD_ROW2) -> Result<(), String> {
        let code = unsafe { CreateIpForwardEntry2(&row) };
        if code == ERROR_OBJECT_ALREADY_EXISTS { return Ok(()); }
        check(code, "Adding a tunnel route")?;
        self.rows.push(row);
        Ok(())
    }

    /// Keeps each endpoint on its current physical route, then sends every
    /// other destination through the tunnel. Half-default routes win over the
    /// physical default route without replacing it.
    pub(crate) fn tunnel_all(&mut self, alias: &str, endpoints: &[IpAddr]) -> Result<(), String> {
        let tunnel = luid(alias).ok_or_else(|| format!("Tunnel adapter {alias} is missing."))?;
        for endpoint in endpoints {
            let route = best_route(*endpoint).ok_or("No physical route reaches the VPN endpoint.")?;
            if unsafe { route.InterfaceLuid.Value == tunnel.Value } {
                return Err("The VPN endpoint already routes through the tunnel.".into());
            }
            // Inside an entry layer the endpoint already routes through the
            // layer's adapter, which must keep carrying it.
            if luid(crate::LAYER_TUNNEL).is_some_and(|layer| unsafe { route.InterfaceLuid.Value == layer.Value }) { continue; }
            let host = if endpoint.is_ipv4() { 32 } else { 128 };
            self.add(route_row(route.InterfaceLuid, *endpoint, host, Some(route.NextHop)))?;
        }
        for (network, prefix) in [("0.0.0.0", 1), ("128.0.0.0", 1), ("::", 1), ("8000::", 1)] {
            self.add(route_row(tunnel, network.parse().unwrap(), prefix, None))?;
        }
        Ok(())
    }

    /// Sends only `addresses` through the tunnel, for an entry layer that
    /// carries another VPN. With metric 0 on a metric-0 adapter these host
    /// routes win over the ones the next VPN adds through the physical network.
    pub(crate) fn tunnel_only(&mut self, alias: &str, addresses: &[Ipv4Addr]) -> Result<(), String> {
        let hosts: Vec<_> = addresses.iter().map(|address| (*address).into()).collect();
        self.networks(alias, &hosts)
    }

    /// Sends `networks` through the adapter.
    pub(crate) fn networks(&mut self, alias: &str, networks: &[Ipv4Network]) -> Result<(), String> {
        let tunnel = luid(alias).ok_or_else(|| format!("Tunnel adapter {alias} is missing."))?;
        networks.iter().try_for_each(|network| self.add(route_row(tunnel, network.ip().into(), network.prefix(), None)))
    }

    /// Stops routing `addresses` into the entry layer.
    pub(crate) fn remove_layer(&mut self, addresses: &[Ipv4Addr]) -> Result<(), String> {
        let (removed, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.rows).into_iter().partition(|row|
            matches!(ip_of(&row.DestinationPrefix.Prefix), Some(IpAddr::V4(ip)) if addresses.contains(&ip)));
        self.rows = kept;
        drop(Routes { rows: removed });
        Ok(())
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        for row in self.rows.drain(..).rev() {
            let code = unsafe { DeleteIpForwardEntry2(&row) };
            if code != NO_ERROR && code != ERROR_NOT_FOUND {
                eprintln!("Mustela VPN route cleanup failed (Windows error {code}).");
            }
        }
    }
}

/// While Windows removes an adapter its name still resolves for a moment, but
/// its settings are already gone.
fn leaving(code: u32) -> bool { matches!(code, ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND) }

/// The resolvers published on an adapter by `set_dns`.
pub(crate) fn dns_servers(alias: &str) -> Result<Vec<String>, String> {
    let Some(adapter) = luid(alias) else { return Ok(Vec::new()); };
    let mut guid = GUID::default();
    check(unsafe { ConvertInterfaceLuidToGuid(&adapter, &mut guid) }, "Reading the tunnel adapter GUID")?;
    let mut servers = family_servers(&guid, false)?;
    servers.extend(family_servers(&guid, true)?);
    Ok(servers)
}

fn family_servers(guid: &GUID, ipv6: bool) -> Result<Vec<String>, String> {
    let flags = if ipv6 { DNS_SETTING_IPV6 } else { 0 };
    let mut settings = DNS_INTERFACE_SETTINGS { Version: DNS_INTERFACE_SETTINGS_VERSION1, Flags: flags as u64, ..Default::default() };
    let code = unsafe { GetInterfaceDnsSettings(*guid, &mut settings) };
    if leaving(code) { return Ok(Vec::new()); }
    check(code, "Reading tunnel DNS servers")?;
    let mut servers = Vec::new();
    if !settings.NameServer.is_null() {
        servers.extend(super::from_wide(settings.NameServer).split([',', ' ']).filter(|name| !name.is_empty()).map(str::to_owned));
    }
    unsafe { FreeInterfaceDnsSettings(&mut settings) };
    Ok(servers)
}

/// Publishes resolvers on the tunnel adapter; an empty list removes them.
pub(crate) fn set_dns(alias: &str, servers: &[IpAddr]) -> Result<(), String> {
    let tunnel = luid(alias).ok_or_else(|| format!("Tunnel adapter {alias} is missing."))?;
    let mut guid = GUID::default();
    check(unsafe { ConvertInterfaceLuidToGuid(&tunnel, &mut guid) }, "Reading the tunnel adapter GUID")?;
    for ipv6 in [false, true] {
        let list: Vec<String> = servers.iter().filter(|ip| ip.is_ipv6() == ipv6).map(ToString::to_string).collect();
        // Every change makes the DNS client reread the hosts file, which
        // stalls all lookups for seconds when it is large: skip no-op changes.
        if family_servers(&guid, ipv6).is_ok_and(|current| current == list) { continue; }
        let mut names = wide(&list.join(","));
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: (DNS_SETTING_NAMESERVER | if ipv6 { DNS_SETTING_IPV6 } else { 0 }) as u64,
            NameServer: names.as_mut_ptr(),
            ..Default::default()
        };
        let code = unsafe { SetInterfaceDnsSettings(guid, &settings) };
        if servers.is_empty() && leaving(code) { return Ok(()); }
        check(code, "Setting tunnel DNS servers")?;
    }
    Ok(())
}

/// What Windows adds to a name without a dot when it looks it up on the adapter.
pub(crate) fn set_search_domain(alias: &str, domain: Option<&str>) -> Result<(), String> {
    let tunnel = luid(alias).ok_or_else(|| format!("Tunnel adapter {alias} is missing."))?;
    let mut guid = GUID::default();
    check(unsafe { ConvertInterfaceLuidToGuid(&tunnel, &mut guid) }, "Reading the tunnel adapter GUID")?;
    let mut domain = wide(domain.unwrap_or_default());
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1, Flags: DNS_SETTING_DOMAIN as u64, Domain: domain.as_mut_ptr(), ..Default::default()
    };
    check(unsafe { SetInterfaceDnsSettings(guid, &settings) }, "Setting the tunnel's DNS domain")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Changes the route table for a moment, so run it as administrator.
    #[test]
    #[ignore]
    fn an_entry_layer_stops_carrying_removed_addresses() {
        const LOOPBACK: &str = "Loopback Pseudo-Interface 1";
        let [kept, removed] = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];
        let layer = luid(LOOPBACK).unwrap();
        let layered = |ip: Ipv4Addr| best_route(ip.into()).is_some_and(|route| unsafe { route.InterfaceLuid.Value == layer.Value });
        let mut routes = Routes::default();
        routes.tunnel_only(LOOPBACK, &[kept, removed]).unwrap();
        assert!(layered(kept) && layered(removed));
        routes.remove_layer(&[removed]).unwrap();
        assert!(layered(kept) && !layered(removed));
        drop(routes);
        assert!(!layered(kept));
    }
}
