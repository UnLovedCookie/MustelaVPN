//! Puts the kill switch and the IPv6 block back when another program removes
//! them, as `nft flush ruleset` or a restart of nftables or a firewall manager
//! does. The kernel announces rule changes, so the thread sleeps until one.
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::{io::{self, Read}, thread, time::Duration};

const AF_NETLINK: i32 = 16;
const NETLINK_NETFILTER: i32 = 12;
/// The multicast group NFNLGRP_NFTABLES (7), as a bit mask.
const TABLE_CHANGES: u32 = 1 << 6;
/// NFNL_SUBSYS_NFTABLES and NFT_MSG_DELTABLE.
const TABLE_REMOVED: u16 = 10 << 8 | 2;

#[repr(C)]
struct NetlinkAddress { family: u16, pad: u16, port: u32, groups: u32 }

fn listen() -> io::Result<Socket> {
    let socket = Socket::new(Domain::from(AF_NETLINK), Type::RAW, Some(Protocol::from(NETLINK_NETFILTER)))?;
    let address = NetlinkAddress { family: AF_NETLINK as u16, pad: 0, port: 0, groups: TABLE_CHANGES };
    // The storage is larger than the address and suits any address type.
    let ((), address) = unsafe {
        SockAddr::try_init(|storage, length| {
            storage.cast::<NetlinkAddress>().write(address);
            *length = size_of::<NetlinkAddress>() as _;
            Ok(())
        })?
    };
    socket.bind(&address)?;
    Ok(socket)
}

/// True when a datagram of netlink messages reports a removed table.
fn removes_table(mut messages: &[u8]) -> bool {
    while let Some(header) = messages.first_chunk::<16>() {
        if u16::from_ne_bytes([header[4], header[5]]) == TABLE_REMOVED { return true; }
        let length = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]) as usize;
        messages = messages.get(length.max(16).next_multiple_of(4)..).unwrap_or_default();
    }
    false
}

/// Watches until the process ends.
pub(crate) fn start() {
    let watch = || -> io::Result<()> {
        let mut socket = listen()?;
        let mut buffer = vec![0; 16 * 1024];
        loop {
            match socket.read(&mut buffer) {
                Ok(length) if !removes_table(&buffer[..length]) => continue,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                // Changes that came too fast were dropped (ENOBUFS), so check too.
                Ok(_) => {}
                Err(error) if error.raw_os_error() == Some(105) => {}
                Err(error) => return Err(error),
            }
            if let Err(error) = crate::kill_switch::repair().and(crate::ipv6::repair()) {
                eprintln!("Mustela VPN could not restore its firewall: {error}");
                thread::sleep(Duration::from_secs(1));
            }
        }
    };
    thread::spawn(move || if let Err(error) = watch() { eprintln!("Mustela VPN firewall watch stopped: {error}"); });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_a_removed_table_after_other_messages() {
        let message = |kind: u16| [&20u32.to_ne_bytes()[..], &kind.to_ne_bytes(), &[0; 14]].concat();
        assert!(removes_table(&[message(10 << 8 | 7), message(TABLE_REMOVED)].concat()));
        assert!(!removes_table(&message(10 << 8)));
        assert!(!removes_table(&[]));
        assert!(!removes_table(&[0; 40]));
    }

    /// Run as root in its own namespaces, with an empty /run:
    /// `unshare -nm sh -c 'mount -t tmpfs tmpfs /run; <test binary> --ignored return_after_a_flush'`.
    #[test]
    #[ignore]
    fn both_blocks_return_after_a_flush() {
        let nft = |args: &[&str]| crate::checked(&crate::System, "nft", args, 5).unwrap();
        crate::nft::load_modules(&crate::System);
        start();
        thread::sleep(Duration::from_millis(100));
        crate::kill_switch::apply(&crate::System, &format!("arm {} udp 192.0.2.1:443", crate::TUNNEL)).unwrap();
        crate::ipv6::sync(&crate::System, &["test".into()]).unwrap();
        let armed = nft(&["list", "ruleset"]);
        assert!(armed.contains("192.0.2.1") && armed.contains("table ip6 mustela_ipv6"));
        nft(&["flush", "ruleset"]);
        thread::sleep(Duration::from_millis(500));
        assert_eq!(nft(&["list", "ruleset"]), armed);
        // Mustela's own removal must not count as another program's.
        for _ in 0..10 {
            crate::ipv6::sync(&crate::System, &[]).unwrap();
            thread::sleep(Duration::from_millis(100));
            assert!(!nft(&["list", "ruleset"]).contains("mustela_ipv6"));
            crate::ipv6::sync(&crate::System, &["test".into()]).unwrap();
        }
        crate::ipv6::sync(&crate::System, &[]).unwrap();
        crate::kill_switch::apply(&crate::System, "release").unwrap();
        thread::sleep(Duration::from_millis(500));
        assert_eq!(nft(&["list", "ruleset"]), "");
    }
}
