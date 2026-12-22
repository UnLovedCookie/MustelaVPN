//! Linux routing questions asked of the kernel directly (rtnetlink), instead
//! of starting `ip` for each one or polling for changes.
use socket2::{Domain, Socket, Type};
use std::{io, net::Ipv4Addr, os::fd::AsRawFd, time::Duration};
use tokio::io::unix::AsyncFd;

const AF_NETLINK: i32 = 16;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
/// RTMGRP_LINK, RTMGRP_IPV4_IFADDR and RTMGRP_IPV4_ROUTE.
const CHANGES: u32 = 0x1 | 0x10 | 0x40;
/// A network change arrives as a burst of messages; wait this long for its end.
const SETTLE: Duration = Duration::from_millis(150);

fn socket() -> io::Result<Socket> { Socket::new(Domain::from(AF_NETLINK), Type::RAW, None) }

/// The interface index that unmarked traffic to `target` leaves through, as `ip route get` reports it.
fn route_index(target: Ipv4Addr) -> io::Result<Option<u32>> {
    let socket = socket()?;
    socket.set_read_timeout(Some(Duration::from_secs(1)))?;
    // nlmsghdr (length, type, NLM_F_REQUEST), rtmsg (AF_INET, /32) and one RTA_DST attribute.
    let mut request = [0u8; 36];
    request[0..4].copy_from_slice(&36u32.to_ne_bytes());
    request[4..6].copy_from_slice(&RTM_GETROUTE.to_ne_bytes());
    request[6..8].copy_from_slice(&1u16.to_ne_bytes());
    (request[16], request[17]) = (2, 32);
    request[28..30].copy_from_slice(&8u16.to_ne_bytes());
    request[30..32].copy_from_slice(&RTA_DST.to_ne_bytes());
    request[32..36].copy_from_slice(&target.octets());
    socket.send(&request)?;
    let mut reply = [0u8; 4096];
    let read = io::Read::read(&mut &socket, &mut reply)?;
    Ok(output_interface(&reply[..read]))
}

/// RTA_OIF of a RTM_NEWROUTE reply; None for an error reply (no route).
fn output_interface(reply: &[u8]) -> Option<u32> {
    let short = |bytes: &[u8]| Some(u16::from_ne_bytes(bytes.get(..2)?.try_into().ok()?));
    if short(reply.get(4..)?)? != RTM_NEWROUTE { return None; }
    let mut attributes = reply.get(28..)?;
    while let (Some(length), Some(kind)) = (short(attributes), attributes.get(2..).and_then(short)) {
        let length = usize::from(length);
        if length < 4 { return None; }
        if kind == RTA_OIF { return Some(u32::from_ne_bytes(attributes.get(4..8)?.try_into().ok()?)); }
        attributes = attributes.get(length.next_multiple_of(4)..)?;
    }
    None
}

/// The interface's index, which a recreated interface of the same name does not keep. 0 when there is none.
pub(crate) fn link_index(interface: &str) -> u32 {
    extern "C" { fn if_nametoindex(name: *const std::ffi::c_char) -> u32; }
    std::ffi::CString::new(interface).map_or(0, |name| unsafe { if_nametoindex(name.as_ptr()) })
}

/// Whether traffic to `target` leaves through `interface`.
pub(crate) fn routes_via(interface: &str, target: Ipv4Addr) -> bool {
    let index = link_index(interface);
    index != 0 && route_index(target).ok().flatten() == Some(index)
}

/// Wakes when a link, an IPv4 address or an IPv4 route changes. Create it inside a Tokio runtime.
/// Without a netlink socket it wakes every second instead.
pub(crate) struct Changes(Option<AsyncFd<Socket>>);

impl Changes {
    pub(crate) fn watch() -> Self { Self(Self::subscribe().ok()) }

    fn subscribe() -> io::Result<AsyncFd<Socket>> {
        extern "C" { fn bind(fd: i32, address: *const std::ffi::c_void, length: u32) -> i32; }
        #[repr(C)]
        struct Address { family: u16, pad: u16, port: u32, groups: u32 }
        let socket = socket()?;
        let address = Address { family: AF_NETLINK as u16, pad: 0, port: 0, groups: CHANGES };
        if unsafe { bind(socket.as_raw_fd(), (&raw const address).cast(), size_of::<Address>() as u32) } != 0 {
            return Err(io::Error::last_os_error());
        }
        socket.set_nonblocking(true)?;
        // SAFETY: the socket is moved in, so its descriptor stays open while it is registered.
        Ok(unsafe { AsyncFd::register(socket) }?)
    }

    /// Returns once a change has happened and settled.
    pub(crate) async fn next(&self) {
        let ready = match &self.0 { Some(socket) => socket.readable().await.ok(), None => None };
        let Some(mut ready) = ready else { return tokio::time::sleep(Duration::from_secs(1)).await };
        tokio::time::sleep(SETTLE).await;
        let mut buffer = [0u8; 8192];
        // An overrun (ENOBUFS) is a change too, and clears itself when read.
        while !matches!(io::Read::read(&mut ready.get_inner(), &mut buffer), Err(error) if error.kind() == io::ErrorKind::WouldBlock) {}
        ready.clear_ready();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_routes_through_lo() {
        assert!(routes_via("lo", Ipv4Addr::LOCALHOST));
        assert!(!routes_via("mustela-none", Ipv4Addr::LOCALHOST));
    }

    #[tokio::test]
    async fn watching_reports_no_change_on_a_quiet_network() {
        let changes = Changes::watch();
        assert!(changes.0.is_some());
        assert!(tokio::time::timeout(Duration::from_millis(100), changes.next()).await.is_err());
    }

    /// `unshare -rn cargo test netlink -- --ignored`
    #[tokio::test]
    #[ignore = "changes the network, so it needs its own namespace"]
    async fn follows_route_changes() {
        let ip = |args: &str| assert!(std::process::Command::new("ip").args(args.split(' ')).status().unwrap().success());
        let target = Ipv4Addr::new(1, 1, 1, 1);
        let changes = Changes::watch();
        for name in ["mustela-a", "mustela-b"] {
            ip(&format!("link add {name} type bridge"));
            ip(&format!("link set {name} up"));
            ip(&format!("route replace default dev {name}"));
            tokio::time::timeout(Duration::from_secs(1), changes.next()).await.expect("no change seen");
            assert!(routes_via(name, target));
        }
        assert!(!routes_via("mustela-a", target));
        ip("link del mustela-b");
        assert!(!routes_via("mustela-b", target));
    }

    #[test]
    fn an_error_reply_names_no_interface() {
        let mut reply = [0u8; 36];
        reply[4..6].copy_from_slice(&2u16.to_ne_bytes());
        assert_eq!(output_interface(&reply), None);
        assert_eq!(output_interface(&[]), None);
    }
}
