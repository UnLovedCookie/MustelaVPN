//! Kill switch on the Windows Filtering Platform.
//!
//! The Linux kill switch is one nftables table with a drop policy and scoped
//! accept rules. Here the same rules are WFP filters in a Mustela VPN sublayer:
//! a low-weight block for every connection, and higher-weight permits for
//! loopback, DHCP, the tunnel adapter, the VPN endpoints and, while offline,
//! the service's own setup connections. Filters are replaced in one
//! transaction, so there is never a moment without a block.
//!
//! While the kill switch is on, the block and its loopback and DHCP permits
//! also hold across a reboot, before the service runs. Boot-time copies apply
//! from the moment the TCP/IP driver starts, and Windows swaps them for the
//! persistent copies without a gap. The service's own permits outweigh the
//! persistent block, so a connect works as usual. Windows skips the persistent
//! copies if the service is disabled or gone, so they cannot outlive it.
use super::net::{luid, wide};
use ipnetwork::IpNetwork;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

const PROVIDER: GUID = GUID::from_u128(0x6f1e1a4e_5b0c_4c2e_9a51_52757374564e);
const SUBLAYER: GUID = GUID::from_u128(0x6f1e1a4f_5b0c_4c2e_9a51_52757374564e);
/// Filters that keep traffic inside the tunnel, separate from the kill switch.
const TUNNEL: Scope = Scope { provider: GUID::from_u128(0x6f1e1a50_5b0c_4c2e_9a51_52757374564e),
    sublayer: GUID::from_u128(0x6f1e1a51_5b0c_4c2e_9a51_52757374564e), persistent: false };
const KILL_SWITCH: Scope = Scope { provider: PROVIDER, sublayer: SUBLAYER, persistent: true };
/// A provider and sublayer. Persistent filters need both to be persistent too.
#[derive(Clone, Copy)]
struct Scope { provider: GUID, sublayer: GUID, persistent: bool }
/// Filter flags: gone after a reboot, or when the session that added them ends.
const UNTIL_REBOOT: u32 = 0;
const ALREADY_EXISTS: u32 = 0x8032_0009;
const PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
const SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
const LAYERS: [(GUID, bool); 4] = [
    (FWPM_LAYER_ALE_AUTH_CONNECT_V4, false), (FWPM_LAYER_ALE_AUTH_CONNECT_V6, true),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, false), (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, true),
];
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;

/// A VPN endpoint the service may reach outside the tunnel.
pub(crate) struct Endpoint { pub(crate) address: SocketAddr, pub(crate) tcp: bool }

fn check(code: u32, action: &str) -> Result<(), String> {
    if code == 0 { Ok(()) } else { Err(format!("{action} failed (WFP error {code:#x}).")) }
}

struct Engine(HANDLE);
impl Engine {
    fn open() -> Result<Self, String> { Self::open_session(0) }
    fn open_session(flags: u32) -> Result<Self, String> {
        let session = FWPM_SESSION0 { flags, ..Default::default() };
        let mut handle = std::ptr::null_mut();
        check(unsafe { FwpmEngineOpen0(std::ptr::null(), 10, std::ptr::null(), &session, &mut handle) },
            "Opening the Windows Filtering Platform")?;
        Ok(Self(handle))
    }
}
impl Drop for Engine { fn drop(&mut self) { unsafe { FwpmEngineClose0(self.0) }; } }

/// The service executable's WFP application identifier.
struct AppId(*mut FWP_BYTE_BLOB);
impl AppId {
    fn current() -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut blob = std::ptr::null_mut();
        check(unsafe { FwpmGetAppIdFromFileName0(wide(&exe.to_string_lossy()).as_ptr(), &mut blob) },
            "Reading the service application identity")?;
        Ok(Self(blob))
    }
}
impl Drop for AppId { fn drop(&mut self) { unsafe { FwpmFreeMemory0((&mut self.0 as *mut *mut FWP_BYTE_BLOB).cast()) }; } }

/// One condition, with owned storage for values passed by pointer.
enum Condition { Loopback, Interface(u64), Protocol(u8), RemotePort(u16), LocalPort(u16), Remote(IpNetwork), App }

struct Rule { permit: bool, weight: u8, conditions: Vec<Condition> }

fn permit(weight: u8, conditions: Vec<Condition>) -> Rule { Rule { permit: true, weight, conditions } }

fn block(weight: u8, conditions: Vec<Condition>) -> Rule { Rule { permit: false, weight, conditions } }

fn add(engine: &Engine, scope: Scope, lifetime: u32, layer: GUID, rule: &Rule, app: &AppId) -> Result<(), String> {
    let mut wide_values: Vec<Box<u64>> = Vec::new();
    let mut v4: Vec<Box<FWP_V4_ADDR_AND_MASK>> = Vec::new();
    let mut v6: Vec<Box<FWP_V6_ADDR_AND_MASK>> = Vec::new();
    let mut conditions = Vec::new();
    for condition in &rule.conditions {
        let mut value = FWP_CONDITION_VALUE0::default();
        let (field, matching) = match condition {
            Condition::Loopback => {
                value.r#type = FWP_UINT32; value.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                (FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET)
            }
            Condition::Interface(id) => {
                wide_values.push(Box::new(*id));
                value.r#type = FWP_UINT64; value.Anonymous.uint64 = &mut **wide_values.last_mut().unwrap();
                (FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_MATCH_EQUAL)
            }
            Condition::Protocol(protocol) => {
                value.r#type = FWP_UINT8; value.Anonymous.uint8 = *protocol;
                (FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL)
            }
            Condition::RemotePort(port) => {
                value.r#type = FWP_UINT16; value.Anonymous.uint16 = *port;
                (FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL)
            }
            // For ICMP, WFP reports the message type as the local port.
            Condition::LocalPort(port) => {
                value.r#type = FWP_UINT16; value.Anonymous.uint16 = *port;
                (FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL)
            }
            Condition::Remote(IpNetwork::V4(network)) => {
                v4.push(Box::new(FWP_V4_ADDR_AND_MASK { addr: u32::from(network.ip()), mask: u32::from(network.mask()) }));
                value.r#type = FWP_V4_ADDR_MASK; value.Anonymous.v4AddrMask = &mut **v4.last_mut().unwrap();
                (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL)
            }
            Condition::Remote(IpNetwork::V6(network)) => {
                v6.push(Box::new(FWP_V6_ADDR_AND_MASK { addr: network.ip().octets(), prefixLength: network.prefix() }));
                value.r#type = FWP_V6_ADDR_MASK; value.Anonymous.v6AddrMask = &mut **v6.last_mut().unwrap();
                (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL)
            }
            Condition::App => {
                value.r#type = FWP_BYTE_BLOB_TYPE; value.Anonymous.byteBlob = app.0;
                (FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL)
            }
        };
        conditions.push(FWPM_FILTER_CONDITION0 { fieldKey: field, matchType: matching, conditionValue: value });
    }
    let mut name = wide(if rule.permit { "Mustela VPN permit" } else { "Mustela VPN block" });
    let mut provider = scope.provider;
    let mut filter = FWPM_FILTER0::default();
    filter.displayData.name = name.as_mut_ptr();
    filter.flags = lifetime;
    filter.providerKey = &mut provider;
    filter.layerKey = layer;
    filter.subLayerKey = scope.sublayer;
    filter.weight.r#type = FWP_UINT8;
    filter.weight.Anonymous.uint8 = rule.weight;
    filter.numFilterConditions = conditions.len() as u32;
    filter.filterCondition = if conditions.is_empty() { std::ptr::null_mut() } else { conditions.as_mut_ptr() };
    filter.action.r#type = if rule.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
    check(unsafe { FwpmFilterAdd0(engine.0, &filter, std::ptr::null_mut(), std::ptr::null_mut()) }, "Adding a firewall filter")
}

/// Adds every rule to the `layers` of its address family.
fn add_all(engine: &Engine, scope: Scope, lifetime: u32, layers: &[(GUID, bool)], rules: &[Rule], app: &AppId) -> Result<(), String> {
    for rule in rules {
        for (layer, ipv6) in layers {
            let family_matches = rule.conditions.iter().all(|condition| match condition {
                Condition::Remote(network) => network.is_ipv6() == *ipv6,
                Condition::Protocol(ICMPV6) => *ipv6,
                _ => true,
            });
            if family_matches { add(engine, scope, lifetime, *layer, rule, app)?; }
        }
    }
    Ok(())
}

fn ensure_sublayer(engine: &Engine, scope: Scope) -> Result<(), String> {
    let mut name = wide("MustelaVPN");
    let mut provider = FWPM_PROVIDER0::default();
    provider.providerKey = scope.provider;
    provider.displayData.name = name.as_mut_ptr();
    // Windows loads persistent filters at boot only while this service is set to start automatically.
    let mut service = wide(super::service::NAME);
    if scope.persistent {
        provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        provider.serviceName = service.as_mut_ptr();
    }
    let code = unsafe { FwpmProviderAdd0(engine.0, &provider, std::ptr::null_mut()) };
    if code != ALREADY_EXISTS { check(code, "Registering the Mustela VPN filter provider")?; }
    let mut key = scope.provider;
    let mut sublayer = FWPM_SUBLAYER0::default();
    sublayer.subLayerKey = scope.sublayer;
    sublayer.displayData.name = name.as_mut_ptr();
    sublayer.providerKey = &mut key;
    sublayer.weight = u16::MAX;
    if scope.persistent { sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT; }
    let code = unsafe { FwpmSubLayerAdd0(engine.0, &sublayer, std::ptr::null_mut()) };
    if code != ALREADY_EXISTS { check(code, "Registering the Mustela VPN filter sublayer")?; }
    Ok(())
}

/// The kill switch's filters, as id and flags, in every layer it uses.
fn owned(engine: &Engine) -> Result<Vec<(u64, u32)>, String> {
    let mut filters = Vec::new();
    for (layer, _) in LAYERS {
        let mut provider = PROVIDER;
        let mut template = FWPM_FILTER_ENUM_TEMPLATE0::default();
        template.providerKey = &mut provider;
        template.layerKey = layer;
        template.enumType = FWP_FILTER_ENUM_OVERLAPPING;
        template.actionMask = u32::MAX;
        // Windows leaves these out unless asked, and a filter missed here could never be removed.
        template.flags = FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED;
        let mut handle = std::ptr::null_mut();
        check(unsafe { FwpmFilterCreateEnumHandle0(engine.0, &template, &mut handle) }, "Listing kill switch filters")?;
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut count = 0;
            let code = unsafe { FwpmFilterEnum0(engine.0, handle, 64, &mut entries, &mut count) };
            if code != 0 { unsafe { FwpmFilterDestroyEnumHandle0(engine.0, handle) }; return check(code, "Listing kill switch filters").map(|_| filters); }
            for index in 0..count as usize { let filter = unsafe { &**entries.add(index) }; filters.push((filter.filterId, filter.flags)); }
            if !entries.is_null() { unsafe { FwpmFreeMemory0((&mut entries as *mut *mut *mut FWPM_FILTER0).cast()) }; }
            if count < 64 { break; }
        }
        unsafe { FwpmFilterDestroyEnumHandle0(engine.0, handle) };
    }
    Ok(filters)
}

/// Whether this process wrote the filters that hold across a reboot.
static STORED: AtomicBool = AtomicBool::new(false);

/// Replaces the kill switch's filters in one transaction: nothing for `None`, otherwise the base
/// rules and `permits`. With the kill switch on, the base rules also apply from the next boot on.
/// Windows takes about 80 ms to store those, so they are written once per run of the service
/// (an update may have changed them) and kept while only the permits change.
fn replace(permits: Option<&[Rule]>) -> Result<(), String> {
    let engine = Engine::open()?;
    let app = AppId::current()?;
    check(unsafe { FwpmTransactionBegin0(engine.0, 0) }, "Starting a firewall transaction")?;
    let across_reboots = permits.is_some() && crate::kill_switch::locked();
    let result = (|| {
        let filters = owned(&engine)?;
        let stored = |flags: u32| flags & (FWPM_FILTER_FLAG_BOOTTIME | FWPM_FILTER_FLAG_PERSISTENT) != 0;
        let keep = across_reboots && STORED.load(Ordering::Relaxed) && filters.iter().any(|(_, flags)| stored(*flags));
        for (id, _) in filters.iter().filter(|(_, flags)| !(keep && stored(*flags))) {
            check(unsafe { FwpmFilterDeleteById0(engine.0, *id) }, "Removing a kill switch filter")?;
        }
        if !keep { remove_sublayer(&engine)?; }
        let Some(permits) = permits else { return Ok(()); };
        if !keep {
            ensure_sublayer(&engine, KILL_SWITCH)?;
            let lifetimes: &[u32] = if across_reboots { &[FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT] } else { &[UNTIL_REBOOT] };
            for lifetime in lifetimes { add_all(&engine, KILL_SWITCH, *lifetime, &LAYERS, &base_rules(), &app)?; }
        }
        add_all(&engine, KILL_SWITCH, UNTIL_REBOOT, &LAYERS, permits, &app)
    })();
    match result {
        Ok(()) => {
            check(unsafe { FwpmTransactionCommit0(engine.0) }, "Applying the kill switch")?;
            STORED.store(across_reboots, Ordering::Relaxed);
            Ok(())
        }
        Err(error) => { unsafe { FwpmTransactionAbort0(engine.0) }; Err(error) }
    }
}

/// Removes the kill switch's sublayer and provider. Versions before 1.15 made them
/// non-persistent, and persistent filters cannot use those.
fn remove_sublayer(engine: &Engine) -> Result<(), String> {
    let code = unsafe { FwpmSubLayerDeleteByKey0(engine.0, &SUBLAYER) };
    if code != SUBLAYER_NOT_FOUND { check(code, "Removing the kill switch sublayer")?; }
    let code = unsafe { FwpmProviderDeleteByKey0(engine.0, &PROVIDER) };
    if code != PROVIDER_NOT_FOUND { check(code, "Removing the kill switch provider")?; }
    Ok(())
}

/// Blocks every connection but the loopback's and DHCP's.
fn base_rules() -> Vec<Rule> {
    vec![
        block(0, Vec::new()),
        permit(15, vec![Condition::Loopback]),
        // DHCP and DHCPv6, so the physical network stays configured.
        permit(14, vec![Condition::Protocol(UDP), Condition::LocalPort(68), Condition::RemotePort(67)]),
        permit(14, vec![Condition::Protocol(UDP), Condition::LocalPort(546), Condition::RemotePort(547)]),
    ]
}

/// True while Mustela VPN filters are installed.
pub(crate) fn installed() -> Result<bool, String> { Ok(!owned(&Engine::open()?)?.is_empty()) }

/// Blocks everything except loopback, DHCP and the open setup routes: the
/// service's Tor relay connections, its direct HTTPS requests and, for Automatic's comparison, anything it sends.
pub(crate) fn block_offline(tor: bool, direct: bool, probe: bool) -> Result<(), String> {
    let mut permits = Vec::new();
    // Automatic's comparison runs in the service, which may send anything for its moment.
    if probe { permits.push(permit(13, vec![Condition::App])); }
    if tor { permits.push(permit(13, vec![Condition::App, Condition::Protocol(TCP)])); }
    // Tor's rule already admits every TCP port of the service.
    if direct && !tor { permits.push(permit(13, vec![Condition::App, Condition::Protocol(TCP), Condition::RemotePort(443)])); }
    replace(Some(&permits))
}

/// Blocks everything except the tunnel adapter and its endpoints.
pub(crate) fn block_except_tunnel(tunnels: &[&str], endpoints: &[Endpoint]) -> Result<(), String> {
    let mut permits = Vec::new();
    // An adapter may not exist yet while a guarded connection starts; the
    // service re-applies the rules once it has created the adapter.
    for tunnel in tunnels {
        if let Some(id) = luid(tunnel) { permits.push(permit(15, vec![Condition::Interface(unsafe { id.Value })])); }
    }
    if endpoints.iter().any(|endpoint| endpoint.address.is_ipv6()) {
        // IPv6 neighbor discovery: router solicitation, neighbor solicitation and advertisement.
        for kind in [133, 135, 136] { permits.push(permit(14, vec![Condition::Protocol(ICMPV6), Condition::LocalPort(kind)])); }
    }
    for endpoint in endpoints {
        // Every transport, OpenVPN's included, runs in the service process.
        permits.push(permit(13, vec![Condition::App, Condition::Remote(endpoint.address.ip().into()),
            Condition::Protocol(if endpoint.tcp { TCP } else { UDP }), Condition::RemotePort(endpoint.address.port())]));
    }
    replace(Some(&permits))
}

/// Removes every Mustela VPN filter.
pub(crate) fn clear() -> Result<(), String> { replace(None) }

/// Networks that stay reachable beside a tunnel: private, link-local, multicast and broadcast addresses.
const LOCAL: [&str; 9] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4",
    "255.255.255.255/32", "fc00::/7", "fe80::/10", "ff00::/8"];

/// Keeps other apps' connections in the tunnel while one is up, also with the
/// kill switch off. A DHCP server can push routes more specific than the
/// tunnel's (TunnelVision, CVE-2024-3661), and Windows asks the resolvers of
/// every adapter, local ones included. Only the service, which carries the
/// tunnel, and local addresses other than DNS servers are reached outside it.
/// The filters belong to a dynamic session: they disappear when this value is
/// dropped or the service exits for any reason.
pub(crate) struct TunnelGuard(Engine);
// The engine handle is not tied to a thread.
unsafe impl Send for TunnelGuard {}

impl TunnelGuard {
    pub(crate) fn new(tunnel: &str) -> Result<Self, String> {
        let id = luid(tunnel).ok_or_else(|| format!("Tunnel adapter {tunnel} is missing."))?;
        let mut rules = base_rules();
        rules.extend([
            permit(15, vec![Condition::Interface(unsafe { id.Value })]),
            block(14, vec![Condition::Protocol(UDP), Condition::RemotePort(53)]),
            block(14, vec![Condition::Protocol(TCP), Condition::RemotePort(53)]),
            permit(13, vec![Condition::App]),
        ]);
        rules.extend(LOCAL.map(|network| permit(13, vec![Condition::Remote(network.parse().expect("fixed network"))])));
        let engine = Engine::open_session(FWPM_SESSION_FLAG_DYNAMIC)?;
        let app = AppId::current()?;
        ensure_sublayer(&engine, TUNNEL)?;
        add_all(&engine, TUNNEL, UNTIL_REBOOT, &LAYERS[..2], &rules, &app)?;
        Ok(Self(engine))
    }

    /// Lets other apps use another adapter too.
    pub(crate) fn permit(&self, adapter: &str) -> Result<(), String> {
        let id = luid(adapter).ok_or_else(|| format!("Tunnel adapter {adapter} is missing."))?;
        add_all(&self.0, TUNNEL, UNTIL_REBOOT, &LAYERS[..2], &[permit(15, vec![Condition::Interface(unsafe { id.Value })])], &AppId::current()?)
    }
}

/// Filters that drop IPv6 while Riseup, which is IPv4-only, connects and runs.
const IPV6: Scope = Scope { provider: GUID::from_u128(0x6f1e1a52_5b0c_4c2e_9a51_52757374564e),
    sublayer: GUID::from_u128(0x6f1e1a53_5b0c_4c2e_9a51_52757374564e), persistent: false };

/// Blocks every IPv6 connection except loopback, the Windows form of the
/// Linux `mustela_ipv6` nftables table. Like `TunnelGuard`, the filters belong
/// to a dynamic session and disappear with this value or the service.
pub(crate) struct Ipv6Guard(#[allow(dead_code)] Engine);
// The engine handle is not tied to a thread.
unsafe impl Send for Ipv6Guard {}

impl Ipv6Guard {
    pub(crate) fn new() -> Result<Self, String> {
        let rules = [permit(15, vec![Condition::Loopback]), block(0, Vec::new())];
        let engine = Engine::open_session(FWPM_SESSION_FLAG_DYNAMIC)?;
        let app = AppId::current()?;
        ensure_sublayer(&engine, IPV6)?;
        for rule in &rules {
            for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6] { add(&engine, IPV6, UNTIL_REBOOT, layer, rule, &app)?; }
        }
        Ok(Self(engine))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn other_app() -> bool {
        std::process::Command::new("curl.exe").args(["-s", "-o", "NUL", "-m", "5", "https://1.1.1.1/"]).status().unwrap().success()
    }
    fn service() -> bool {
        std::net::TcpStream::connect_timeout(&"1.1.1.1:443".parse().unwrap(), std::time::Duration::from_secs(5)).is_ok()
    }

    /// Like the test below. Run the two one at a time.
    #[test]
    #[ignore]
    fn service_connects_through_the_persistent_block_and_removes_it() {
        let lock = crate::sys::path("/usr/local/mustela/state/block-offline");
        std::fs::create_dir_all(lock.parent().unwrap()).unwrap();
        std::fs::write(&lock, "1").unwrap();
        block_offline(false, false, false).unwrap();
        assert!(!other_app() && !service(), "the kill switch let traffic out");
        block_offline(false, true, false).unwrap();
        assert!(!other_app() && service(), "only the service may connect");
        std::fs::remove_file(&lock).unwrap();
        clear().unwrap();
        assert!(!installed().unwrap() && other_app(), "the kill switch left filters behind");
    }

    /// Changes the firewall for a few seconds, so run it as administrator, with Internet access.
    #[test]
    #[ignore]
    fn other_apps_stay_in_the_tunnel() {
        assert!(other_app() && service());
        // Any adapter other than the one that carries traffic stands in for the tunnel.
        let guard = TunnelGuard::new("Loopback Pseudo-Interface 1").unwrap();
        assert!(!other_app(), "another app left the tunnel");
        assert!(service(), "the service could not reach its server");
        drop(guard);
        assert!(other_app(), "the filters outlived the guard");
    }
}
