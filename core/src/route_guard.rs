//! Keeps traffic in an OpenVPN or MASQUE tunnel whatever the network adds to
//! the main routing table. A DHCP server can push routes more specific than a
//! full tunnel's half-default ones and so draw traffic out of it (TunnelVision,
//! CVE-2024-3661). A policy rule ahead of the main table prevents that, as
//! `gota.rs` does for WireGuard. Two things still follow the main table: private
//! addresses, so the local network stays reachable, and the VPN's own servers.
use crate::{checked, System};
use std::{io::Write, net::Ipv4Addr, process::{Command, Stdio}, sync::atomic::{AtomicBool, Ordering}};

const TABLE: &str = "42425";
/// After both entry layers' rules, which carry the next VPN's servers.
const PRIORITY: &str = "11028";
static HELD: AtomicBool = AtomicBool::new(false);

/// Runs one `ip` process for several commands.
fn batch(family: &str, commands: &str) -> Result<(), String> {
    let mut child = Command::new("ip").args([family, "-batch", "-"]).stdin(Stdio::piped()).stderr(Stdio::piped())
        .spawn().map_err(|error| error.to_string())?;
    // Dropping standard input ends the batch.
    let written = child.stdin.take().map(|mut input| input.write_all(commands.as_bytes()));
    let output = child.wait_with_output().map_err(|error| error.to_string())?;
    if output.status.success() && matches!(written, Some(Ok(()))) { return Ok(()); }
    Err(format!("Could not protect the tunnel's routes: {}", String::from_utf8_lossy(&output.stderr).trim()))
}

/// Adds the family's rule and its exceptions (`servers` are IPv4). It changes nothing until `carry` gives
/// the table a tunnel, and again once that tunnel is gone.
pub(crate) fn prepare(family: &str, servers: &[Ipv4Addr]) -> Result<(), String> {
    HELD.store(true, Ordering::SeqCst);
    let private: &[&str] = if family == "-6" { &["fc00::/7"] }
        else { &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"] };
    let mut commands = String::new();
    // `throw` sends the lookup on to the main table.
    for network in private { commands += &format!("route replace throw {network} table {TABLE}\n"); }
    for server in servers { commands += &format!("route replace throw {server} table {TABLE}\n"); }
    let mark = crate::gota::MARK;
    // OpenVPN's marked packets never enter its own tunnel, whose link is in the group TABLE (`carry`).
    // When the network goes, the servers' host routes go with it, and the kernel offload would then
    // wrap each packet in the tunnel again until the kernel's stack overflows and the system crashes.
    if !servers.is_empty() {
        commands += &format!("rule add priority {PRIORITY} fwmark {mark} lookup main suppress_ifgroup {TABLE}\n");
        commands += &format!("rule add priority {PRIORITY} fwmark {mark} unreachable\n");
    }
    commands += &format!("rule add priority {PRIORITY} not fwmark {mark} lookup {TABLE}\n");
    batch(family, &commands)
}

/// Sends the family's traffic to `device`, at `mtu` bytes or the device's own.
pub(crate) fn carry(family: &str, device: &str, mtu: Option<&str>) -> Result<(), String> {
    let mtu = mtu.map(|mtu| format!(" mtu {mtu}")).unwrap_or_default();
    batch(family, &format!("link set dev {device} group {TABLE}\nroute replace default dev {device} table {TABLE}{mtu}\n"))
}

pub(crate) fn release() {
    if HELD.swap(false, Ordering::SeqCst) { recover(); }
}

/// Removes the rules and routes, also those a stopped service left behind.
pub(crate) fn recover() {
    for family in ["-4", "-6"] {
        crate::gota::remove_rules(family, PRIORITY);
        let _ = checked(&System, "ip", &[family, "route", "flush", "table", TABLE], 4);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Changes the system's routes, so run it as root in its own network
    /// namespace: `unshare -n <test binary> --ignored pushed_routes`.
    #[test]
    #[ignore]
    fn pushed_routes_do_not_leave_the_tunnel() {
        let ip = |args: &str| checked(&System, "ip", &args.split(' ').collect::<Vec<_>>(), 4).unwrap();
        let through = |address: &str, device: &str| ip(&format!("route get {address}")).contains(&format!("dev {device} "));
        for command in ["tuntap add lan mode tun", "tuntap add vpn mode tun", "link set lan up", "link set vpn up",
            "address add 192.168.1.2/24 dev lan", "address add 10.8.0.2/24 dev vpn", "route add default via 192.168.1.1",
            "route add 0.0.0.0/1 dev vpn", "route add 128.0.0.0/1 dev vpn", "route add 8.8.8.0/24 via 192.168.1.1"] { ip(command); }
        assert!(through("8.8.8.8", "lan"), "the pushed route should win without the guard");
        prepare("-4", &[Ipv4Addr::new(8, 8, 8, 1)]).unwrap();
        assert!(through("8.8.8.8", "lan"), "the guard should wait for its tunnel");
        carry("-4", "vpn", Some("1280")).unwrap();
        for address in ["8.8.8.8", "1.1.1.1", "10.9.0.1"] { assert!(through(address, "vpn"), "{address}"); }
        for address in ["8.8.8.1", "192.168.1.9", "8.8.8.8 mark 42427"] { assert!(through(address, "lan"), "{address}"); }
        let marked = checked(&System, "ip", &["route", "get", "1.1.1.1", "mark", crate::gota::MARK], 4);
        assert!(marked.is_err(), "the VPN's own packets must not enter its tunnel: {marked:?}");
        release();
        assert!(through("8.8.8.8", "lan"));
        assert!(!ip("rule show").contains(PRIORITY));
        prepare("-4", &[]).unwrap();
        release();
    }
}
