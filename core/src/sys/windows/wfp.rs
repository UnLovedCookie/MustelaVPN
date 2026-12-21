//! Kill switch on the Windows Filtering Platform.
//!
//! The Linux kill switch is one nftables table with a drop policy and scoped
//! accept rules. Here the same rules are WFP filters in a Mustela VPN sublayer:
//! a low-weight block for every connection, and higher-weight permits for
//! loopback, DHCP, the tunnel adapter, the VPN endpoints and, while offline,
//! the service's own setup connections. Filters are replaced in one
//! transaction, so there is never a moment without a block.
//!
//! Filters are not persistent: after a reboot the service re-applies the
//! saved kill switch state when it starts.
use super::net::{luid, wide};
use std::net::{IpAddr, SocketAddr};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

const PROVIDER: GUID = GUID::from_u128(0x6f1e1a4e_5b0c_4c2e_9a51_52757374564e);
const SUBLAYER: GUID = GUID::from_u128(0x6f1e1a4f_5b0c_4c2e_9a51_52757374564e);
/// Filters that keep DNS inside the tunnel, separate from the kill switch.
const DNS: Scope = Scope { provider: GUID::from_u128(0x6f1e1a50_5b0c_4c2e_9a51_52757374564e),
    sublayer: GUID::from_u128(0x6f1e1a51_5b0c_4c2e_9a51_52757374564e) };
const KILL_SWITCH: Scope = Scope { provider: PROVIDER, sublayer: SUBLAYER };
#[derive(Clone, Copy)]
struct Scope { provider: GUID, sublayer: GUID }
const ALREADY_EXISTS: u32 = 0x8032_0009;
const LAYERS: [(GUID, bool); 4] = [
    (FWPM_LAYER_ALE_AUTH_CONNECT_V4, false), (FWPM_LAYER_ALE_AUTH_CONNECT_V6, true),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, false), (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, true),
];
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;

/// A VPN endpoint allowed outside the tunnel.
pub(crate) struct Endpoint { pub(crate) address: SocketAddr, pub(crate) tcp: bool, pub(crate) service_only: bool }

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
enum Condition { Loopback, Interface(u64), Protocol(u8), RemotePort(u16), LocalPort(u16), Remote(IpAddr), App }

struct Rule { permit: bool, weight: u8, conditions: Vec<Condition> }

fn permit(weight: u8, conditions: Vec<Condition>) -> Rule { Rule { permit: true, weight, conditions } }

fn add(engine: &Engine, scope: Scope, layer: GUID, rule: &Rule, app: &AppId) -> Result<(), String> {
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
            Condition::Remote(IpAddr::V4(ip)) => {
                v4.push(Box::new(FWP_V4_ADDR_AND_MASK { addr: u32::from(*ip), mask: u32::MAX }));
                value.r#type = FWP_V4_ADDR_MASK; value.Anonymous.v4AddrMask = &mut **v4.last_mut().unwrap();
                (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL)
            }
            Condition::Remote(IpAddr::V6(ip)) => {
                v6.push(Box::new(FWP_V6_ADDR_AND_MASK { addr: ip.octets(), prefixLength: 128 }));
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

fn ensure_sublayer(engine: &Engine, scope: Scope) -> Result<(), String> {
    let mut name = wide("MustelaVPN");
    let mut provider = FWPM_PROVIDER0::default();
    provider.providerKey = scope.provider;
    provider.displayData.name = name.as_mut_ptr();
    let code = unsafe { FwpmProviderAdd0(engine.0, &provider, std::ptr::null_mut()) };
    if code != ALREADY_EXISTS { check(code, "Registering the Mustela VPN filter provider")?; }
    let mut key = scope.provider;
    let mut sublayer = FWPM_SUBLAYER0::default();
    sublayer.subLayerKey = scope.sublayer;
    sublayer.displayData.name = name.as_mut_ptr();
    sublayer.providerKey = &mut key;
    sublayer.weight = u16::MAX;
    let code = unsafe { FwpmSubLayerAdd0(engine.0, &sublayer, std::ptr::null_mut()) };
    if code != ALREADY_EXISTS { check(code, "Registering the Mustela VPN filter sublayer")?; }
    Ok(())
}

/// Filter ids that Mustela VPN owns, in every layer it uses.
fn owned(engine: &Engine) -> Result<Vec<u64>, String> {
    let mut ids = Vec::new();
    for (layer, _) in LAYERS {
        let mut provider = PROVIDER;
        let mut template = FWPM_FILTER_ENUM_TEMPLATE0::default();
        template.providerKey = &mut provider;
        template.layerKey = layer;
        template.enumType = FWP_FILTER_ENUM_OVERLAPPING;
        template.actionMask = u32::MAX;
        let mut handle = std::ptr::null_mut();
        check(unsafe { FwpmFilterCreateEnumHandle0(engine.0, &template, &mut handle) }, "Listing kill switch filters")?;
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut count = 0;
            let code = unsafe { FwpmFilterEnum0(engine.0, handle, 64, &mut entries, &mut count) };
            if code != 0 { unsafe { FwpmFilterDestroyEnumHandle0(engine.0, handle) }; return check(code, "Listing kill switch filters").map(|_| ids); }
            for index in 0..count as usize { ids.push(unsafe { (**entries.add(index)).filterId }); }
            if !entries.is_null() { unsafe { FwpmFreeMemory0((&mut entries as *mut *mut *mut FWPM_FILTER0).cast()) }; }
            if count < 64 { break; }
        }
        unsafe { FwpmFilterDestroyEnumHandle0(engine.0, handle) };
    }
    Ok(ids)
}

/// Replaces Mustela VPN's filters with `rules` in one transaction.
fn replace(rules: &[Rule]) -> Result<(), String> {
    let engine = Engine::open()?;
    let app = AppId::current()?;
    check(unsafe { FwpmTransactionBegin0(engine.0, 0) }, "Starting a firewall transaction")?;
    let result = (|| {
        ensure_sublayer(&engine, KILL_SWITCH)?;
        for id in owned(&engine)? {
            check(unsafe { FwpmFilterDeleteById0(engine.0, id) }, "Removing a kill switch filter")?;
        }
        for rule in rules {
            for (layer, ipv6) in LAYERS {
                let family_matches = rule.conditions.iter().all(|condition| match condition {
                    Condition::Remote(ip) => ip.is_ipv6() == ipv6,
                    Condition::Protocol(ICMPV6) => ipv6,
                    _ => true,
                });
                if family_matches { add(&engine, KILL_SWITCH, layer, rule, &app)?; }
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => check(unsafe { FwpmTransactionCommit0(engine.0) }, "Applying the kill switch"),
        Err(error) => { unsafe { FwpmTransactionAbort0(engine.0) }; Err(error) }
    }
}

fn base_rules() -> Vec<Rule> {
    vec![
        Rule { permit: false, weight: 0, conditions: Vec::new() },
        permit(15, vec![Condition::Loopback]),
        // DHCP and DHCPv6, so the physical network stays configured.
        permit(14, vec![Condition::Protocol(UDP), Condition::LocalPort(68), Condition::RemotePort(67)]),
        permit(14, vec![Condition::Protocol(UDP), Condition::LocalPort(546), Condition::RemotePort(547)]),
    ]
}

/// True while Mustela VPN filters are installed.
pub(crate) fn installed() -> Result<bool, String> { Ok(!owned(&Engine::open()?)?.is_empty()) }

/// Blocks everything except loopback, DHCP and the open setup routes: the
/// service's Tor relay connections, its direct HTTPS (or HTTP) requests and, for Automatic's comparison, anything it sends.
pub(crate) fn block_offline(tor: bool, direct: bool, probe: bool) -> Result<(), String> {
    let mut rules = base_rules();
    // Automatic's comparison runs in the service, which may send anything for its moment.
    if probe { rules.push(permit(13, vec![Condition::App])); }
    if tor { rules.push(permit(13, vec![Condition::App, Condition::Protocol(TCP)])); }
    // Port 80 is for VPN Gate's list, which its HTTPS server cannot serve to rustls.
    // Tor's rule already admits every TCP port of the service.
    if direct && !tor {
        for port in [443, 80] {
            rules.push(permit(13, vec![Condition::App, Condition::Protocol(TCP), Condition::RemotePort(port)]));
        }
    }
    replace(&rules)
}

/// Blocks everything except the tunnel adapter and its endpoints.
pub(crate) fn block_except_tunnel(tunnels: &[&str], endpoints: &[Endpoint]) -> Result<(), String> {
    let mut rules = base_rules();
    // An adapter may not exist yet while a guarded connection starts; the
    // service re-applies the rules once it has created the adapter.
    for tunnel in tunnels {
        if let Some(id) = luid(tunnel) { rules.push(permit(15, vec![Condition::Interface(unsafe { id.Value })])); }
    }
    if endpoints.iter().any(|endpoint| endpoint.address.is_ipv6()) {
        // IPv6 neighbor discovery: router solicitation, neighbor solicitation and advertisement.
        for kind in [133, 135, 136] { rules.push(permit(14, vec![Condition::Protocol(ICMPV6), Condition::LocalPort(kind)])); }
    }
    for endpoint in endpoints {
        let mut conditions = vec![Condition::Remote(endpoint.address.ip()),
            Condition::Protocol(if endpoint.tcp { TCP } else { UDP }), Condition::RemotePort(endpoint.address.port())];
        if endpoint.service_only { conditions.push(Condition::App); }
        rules.push(permit(13, conditions));
    }
    replace(&rules)
}

/// Removes every Mustela VPN filter.
pub(crate) fn clear() -> Result<(), String> { replace(&[]) }

/// Blocks DNS queries that would leave outside the tunnel. Windows asks the
/// resolvers of every adapter, so the tunnel's own must be the only reachable
/// ones. The filters belong to a dynamic session: they disappear when this
/// value is dropped or the service exits for any reason.
pub(crate) struct DnsGuard(#[allow(dead_code)] Engine);
// The engine handle is not tied to a thread.
unsafe impl Send for DnsGuard {}

impl DnsGuard {
    pub(crate) fn new(tunnel: &str) -> Result<Self, String> {
        let id = luid(tunnel).ok_or_else(|| format!("Tunnel adapter {tunnel} is missing."))?;
        let rules = [
            permit(15, vec![Condition::Loopback]),
            permit(15, vec![Condition::Interface(unsafe { id.Value })]),
            Rule { permit: false, weight: 0, conditions: vec![Condition::Protocol(UDP), Condition::RemotePort(53)] },
            Rule { permit: false, weight: 0, conditions: vec![Condition::Protocol(TCP), Condition::RemotePort(53)] },
        ];
        let engine = Engine::open_session(FWPM_SESSION_FLAG_DYNAMIC)?;
        let app = AppId::current()?;
        ensure_sublayer(&engine, DNS)?;
        for rule in &rules {
            for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] { add(&engine, DNS, layer, rule, &app)?; }
        }
        Ok(Self(engine))
    }
}

/// Filters that drop IPv6 while Riseup, which is IPv4-only, connects and runs.
const IPV6: Scope = Scope { provider: GUID::from_u128(0x6f1e1a52_5b0c_4c2e_9a51_52757374564e),
    sublayer: GUID::from_u128(0x6f1e1a53_5b0c_4c2e_9a51_52757374564e) };

/// Blocks every IPv6 connection except loopback, the Windows form of the
/// Linux `mustela_ipv6` nftables table. Like `DnsGuard`, the filters belong
/// to a dynamic session and disappear with this value or the service.
pub(crate) struct Ipv6Guard(#[allow(dead_code)] Engine);
// The engine handle is not tied to a thread.
unsafe impl Send for Ipv6Guard {}

impl Ipv6Guard {
    pub(crate) fn new() -> Result<Self, String> {
        let rules = [permit(15, vec![Condition::Loopback]), Rule { permit: false, weight: 0, conditions: Vec::new() }];
        let engine = Engine::open_session(FWPM_SESSION_FLAG_DYNAMIC)?;
        let app = AppId::current()?;
        ensure_sublayer(&engine, IPV6)?;
        for rule in &rules {
            for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6] { add(&engine, IPV6, layer, rule, &app)?; }
        }
        Ok(Self(engine))
    }
}
