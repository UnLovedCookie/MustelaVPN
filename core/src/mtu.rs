//! Larger tunnel packets where the path carries them (Linux).
//!
//! Windows tunnels keep 1280 bytes: an adapter there has no per-route MTU
//! to hold traffic at 1280 while a larger probe runs.
//!
//! WARP tunnels start at 1280 bytes, the IPv6 minimum, which fits any path.
//! Most paths carry more, and a 1280-byte packet holds about 10% less data
//! than a 1420-byte one. So a tunnel can start with its device at the larger
//! size and its routes limited to 1280: everything still sends 1280-byte
//! packets and advertises the matching TCP segment size. Only the probe, an
//! ICMP echo with IP_PMTUDISC_PROBE (DF set, the route's limit ignored), uses
//! the larger size. When an echo of that full size comes back through the
//! tunnel, the routes drop their limit. Otherwise the device goes back to
//! 1280, and no connection ever saw the larger size.
use std::net::Ipv4Addr;
use std::time::Duration;

/// The largest size tried, the usual WireGuard MTU on a 1500-byte path.
pub(crate) const MAX: u16 = 1420;
/// Below this a larger size is not worth the probe.
#[cfg_attr(test, allow(dead_code))]
pub(crate) const WORTHWHILE: u16 = 1320;
/// Cloudflare's resolvers answer echoes through WARP.
const TARGETS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)];
const ECHO_WAIT: Duration = Duration::from_millis(900);

/// Whether a `size`-byte packet crosses the tunnel on `device` and a reply
/// of the same size comes back. Lost probes count as no: the tunnel then
/// keeps the size that always works.
pub(crate) fn fits(device: &str, size: u16) -> bool { fits_to(device, size, &TARGETS) }

pub(crate) fn fits_to(device: &str, size: u16, targets: &[Ipv4Addr]) -> bool {
    for attempt in 0..2u16 {
        for (index, target) in targets.iter().enumerate() {
            match echo(device, *target, size, attempt * 8 + index as u16) {
                Ok(true) => return true,
                Ok(false) => {}
                Err(error) => {
                    eprintln!("Mustela VPN MTU: probe of {size} bytes on {device} failed: {error}");
                    return false;
                }
            }
        }
    }
    false
}

/// An ICMP echo, for the IPv4 checksum rules (RFC 1071).
fn echo_request(size: u16, id: u16, sequence: u16) -> Vec<u8> {
    let mut packet = vec![0u8; usize::from(size) - 20];
    packet[0] = 8;
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    packet[6..8].copy_from_slice(&sequence.to_be_bytes());
    for (index, byte) in packet.iter_mut().enumerate().skip(8) { *byte = index as u8; }
    let checksum = checksum(&packet);
    packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    packet
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data.chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]))).sum();
    while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16); }
    !(sum as u16)
}

/// Whether `reply` (an IPv4 packet from a raw socket) is the full-size echo
/// reply to our request.
fn is_reply(reply: &[u8], target: Ipv4Addr, size: u16, id: u16, sequence: u16) -> bool {
    let Some(&first) = reply.first() else { return false };
    let header = usize::from(first & 0x0f) * 4;
    reply.len() == usize::from(size) && first >> 4 == 4 && reply.len() > header + 8
        && reply[12..16] == target.octets()
        && reply[header] == 0
        && reply[header + 4..header + 6] == id.to_be_bytes()
        && reply[header + 6..header + 8] == sequence.to_be_bytes()
}

fn echo(device: &str, target: Ipv4Addr, size: u16, sequence: u16) -> std::io::Result<bool> {
    let id = (std::process::id() as u16) ^ 0x4d56;
    crate::sys::echo_unfragmented(device, target, &echo_request(size, id, sequence), ECHO_WAIT,
        |reply| is_reply(reply, target, size, id, sequence))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_request_has_valid_checksum_and_size() {
        let packet = echo_request(1420, 0x1234, 7);
        assert_eq!(packet.len(), 1400);
        assert_eq!(checksum(&packet), 0);
        assert_eq!(&packet[..2], &[8, 0]);
    }

    #[test]
    fn only_the_full_size_reply_counts() {
        let target = Ipv4Addr::new(1, 1, 1, 1);
        let mut reply = vec![0u8; 1420];
        reply[0] = 0x45;
        reply[12..16].copy_from_slice(&target.octets());
        reply[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
        reply[26..28].copy_from_slice(&7u16.to_be_bytes());
        assert!(is_reply(&reply, target, 1420, 0x1234, 7));
        assert!(!is_reply(&reply[..1300], target, 1420, 0x1234, 7));
        assert!(!is_reply(&reply, target, 1420, 0x1234, 8));
        assert!(!is_reply(&reply, Ipv4Addr::new(1, 0, 0, 1), 1420, 0x1234, 7));
        reply[20] = 8;
        assert!(!is_reply(&reply, target, 1420, 0x1234, 7));
    }
}

#[cfg(test)]
mod namespace_tests {
    /// Run as root inside a prepared network namespace (see the PR):
    /// MUSTELA_MTU_DEVICE, MUSTELA_MTU_TARGET, MUSTELA_MTU_SIZE and
    /// MUSTELA_MTU_EXPECT=1 or 0.
    #[test]
    #[ignore]
    fn probe_in_namespace() {
        let device = std::env::var("MUSTELA_MTU_DEVICE").unwrap();
        let target = std::env::var("MUSTELA_MTU_TARGET").unwrap().parse().unwrap();
        let size = std::env::var("MUSTELA_MTU_SIZE").unwrap().parse().unwrap();
        let expect = std::env::var("MUSTELA_MTU_EXPECT").unwrap() == "1";
        assert_eq!(super::fits_to(&device, size, &[target]), expect);
    }
}
