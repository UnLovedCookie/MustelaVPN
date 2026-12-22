//! The tunnel's own DNS address, inside the VPN.
//!
//! With encrypted DNS selected, Android is told to use [`DNS_V4`], an address
//! in the benchmarking range that no network uses. Every tunnel engine hands
//! each packet it reads from the VPN interface to [`classify`] first.
//! Packets for that address are answered here and never leave the device,
//! so a lookup cannot reach the provider or the local network in clear
//! text. All other packets cost one length and four byte comparisons.
use std::net::{Ipv4Addr, SocketAddrV4};

/// Android's resolver sends its queries here.
pub(crate) const DNS_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 53, 53);

pub(crate) enum Hit<'a> {
    /// A DNS query over UDP from `client`.
    Query { client: SocketAddrV4, query: &'a [u8] },
    /// A TCP segment for port 53, for DNS over TCP (tcp_dns.rs).
    Tcp { client: SocketAddrV4, segment: &'a [u8] },
    /// A TCP reset that refuses a connection at once, so the resolver falls
    /// back without waiting (Android probes port 853 for DNS over TLS).
    Reset(Vec<u8>),
    /// Anything else sent to the DNS address. It is dropped.
    Drop,
}

fn u16_at(data: &[u8], at: usize) -> u16 { u16::from_be_bytes([data[at], data[at + 1]]) }
fn u32_at(data: &[u8], at: usize) -> u32 { u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]) }

/// True for a packet addressed to the tunnel's DNS address. This is the only
/// check that runs on ordinary traffic.
#[inline]
pub(crate) fn for_resolver(packet: &[u8]) -> bool {
    packet.len() >= 20 && packet[0] >> 4 == 4 && packet[16..20] == DNS_V4.octets()
}

/// Sorts a packet read from the VPN interface. None means it is ordinary
/// traffic for the tunnel.
pub(crate) fn classify(packet: &[u8]) -> Option<Hit<'_>> {
    if !for_resolver(packet) { return None; }
    let header = usize::from(packet[0] & 15) * 4;
    let total = usize::from(u16_at(packet, 2));
    if header < 20 || total < header || total > packet.len() { return Some(Hit::Drop); }
    let packet = &packet[..total];
    // DNS clients never fragment queries; a fragment cannot be answered.
    if u16_at(packet, 6) & 0x3fff != 0 { return Some(Hit::Drop); }
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    match packet[9] {
        17 if total >= header + 8 => {
            let length = usize::from(u16_at(packet, header + 4));
            if u16_at(packet, header + 2) != 53 || length < 8 || header + length > total { return Some(Hit::Drop); }
            let client = SocketAddrV4::new(source, u16_at(packet, header));
            Some(Hit::Query { client, query: &packet[header + 8..header + length] })
        }
        6 if total >= header + 20 => {
            let segment = &packet[header..];
            let offset = usize::from(segment[12] >> 4) * 4;
            if offset < 20 || offset > segment.len() { return Some(Hit::Drop); }
            if u16_at(segment, 2) == 53 {
                return Some(Hit::Tcp { client: SocketAddrV4::new(source, u16_at(segment, 0)), segment });
            }
            Some(tcp_reset(segment, source).map_or(Hit::Drop, Hit::Reset))
        }
        _ => Some(Hit::Drop),
    }
}

fn sum(data: &[u8], mut total: u32) -> u32 {
    let (pairs, rest) = data.as_chunks::<2>();
    for pair in pairs { total += u32::from(u16::from_be_bytes(*pair)); }
    if let [last] = rest { total += u32::from(*last) << 8; }
    total
}
fn fold(mut total: u32) -> u16 {
    while total > 0xffff { total = (total & 0xffff) + (total >> 16); }
    !(total as u16)
}
fn pseudo_header(source: Ipv4Addr, destination: Ipv4Addr, protocol: u8, length: usize) -> u32 {
    let total = sum(&source.octets(), 0);
    let total = sum(&destination.octets(), total);
    total + u32::from(protocol) + length as u32
}

fn ipv4_header(source: Ipv4Addr, destination: Ipv4Addr, protocol: u8, length: usize, id: u16, fragment: u16) -> [u8; 20] {
    let mut header = [0u8; 20];
    header[0] = 0x45;
    header[2..4].copy_from_slice(&(length as u16).to_be_bytes());
    header[4..6].copy_from_slice(&id.to_be_bytes());
    header[6..8].copy_from_slice(&fragment.to_be_bytes());
    header[8] = 64;
    header[9] = protocol;
    header[12..16].copy_from_slice(&source.octets());
    header[16..20].copy_from_slice(&destination.octets());
    let checksum = fold(sum(&header, 0));
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
    header
}

/// The largest DNS reply sent over UDP, as on the desktop (EDNS caps at 4096).
pub(crate) const MAX_REPLY: usize = 4096;

/// IPv4 packets that carry `payload` from port 53 to `client`. A reply larger
/// than the interface MTU is split into IP fragments, which the kernel
/// reassembles before Android's resolver reads it.
pub(crate) fn udp_reply(client: SocketAddrV4, payload: &[u8], mtu: usize, id: u16) -> Vec<Vec<u8>> {
    if payload.len() > MAX_REPLY { return Vec::new(); }
    udp_packets(SocketAddrV4::new(DNS_V4, 53), client, payload, mtu, id)
}

/// The IPv4 packets of one UDP datagram, in fragments when it is larger than `mtu`.
pub(crate) fn udp_packets(source: SocketAddrV4, destination: SocketAddrV4, payload: &[u8], mtu: usize, id: u16) -> Vec<Vec<u8>> {
    let length = 8 + payload.len();
    let mut datagram = Vec::with_capacity(length);
    datagram.extend_from_slice(&source.port().to_be_bytes());
    datagram.extend_from_slice(&destination.port().to_be_bytes());
    datagram.extend_from_slice(&(length as u16).to_be_bytes());
    datagram.extend_from_slice(&[0, 0]);
    datagram.extend_from_slice(payload);
    let checksum = match fold(sum(&datagram, pseudo_header(*source.ip(), *destination.ip(), 17, length))) { 0 => 0xffff, value => value };
    datagram[6..8].copy_from_slice(&checksum.to_be_bytes());
    // 576 is the smallest MTU every IPv4 host must accept.
    let room = (mtu.clamp(576, 65535) - 20) / 8 * 8;
    let mut packets = Vec::with_capacity(length.div_ceil(room));
    let mut offset = 0;
    while offset < length {
        let end = (offset + room).min(length);
        let more = if end < length { 0x2000 } else { 0 };
        let mut packet = Vec::with_capacity(20 + end - offset);
        packet.extend_from_slice(&ipv4_header(*source.ip(), *destination.ip(), 17, 20 + end - offset, id, more | (offset / 8) as u16));
        packet.extend_from_slice(&datagram[offset..end]);
        packets.push(packet);
        offset = end;
    }
    packets
}

/// The payload of an unfragmented UDP packet from `source` to `destination`.
pub(crate) fn udp_payload(packet: &[u8], source: SocketAddrV4, destination: SocketAddrV4) -> Option<&[u8]> {
    if packet.len() < 28 || packet[0] >> 4 != 4 || packet[9] != 17 || u16_at(packet, 6) & 0x3fff != 0
        || packet[12..16] != source.ip().octets() || packet[16..20] != destination.ip().octets() { return None; }
    let datagram = packet.get(usize::from(packet[0] & 15) * 4..).filter(|datagram| datagram.len() >= 8)?;
    if (u16_at(datagram, 0), u16_at(datagram, 2)) != (source.port(), destination.port()) { return None; }
    datagram.get(8..usize::from(u16_at(datagram, 4)))
}

pub(crate) const SYN: u8 = 0x02;
pub(crate) const RST: u8 = 0x04;
pub(crate) const FIN: u8 = 0x01;
pub(crate) const PSH: u8 = 0x08;
pub(crate) const ACK: u8 = 0x10;

/// The parts of a TCP segment the resolver reads.
pub(crate) struct Segment<'a> { pub(crate) sequence: u32, pub(crate) acknowledgment: u32, pub(crate) flags: u8,
    pub(crate) mss: Option<u16>, pub(crate) payload: &'a [u8] }

/// Reads a segment that [`classify`] checked.
pub(crate) fn segment(tcp: &[u8]) -> Segment<'_> {
    let offset = usize::from(tcp[12] >> 4) * 4;
    let mut mss = None;
    let mut options = &tcp[20..offset];
    while let [kind, rest @ ..] = options {
        match kind {
            0 => break,
            1 => options = rest,
            _ => {
                let Some(&length) = rest.first() else { break };
                let length = usize::from(length);
                if length < 2 || length > options.len() { break; }
                if *kind == 2 && length == 4 { mss = Some(u16_at(options, 2)); }
                options = &options[length..];
            }
        }
    }
    Segment { sequence: u32_at(tcp, 4), acknowledgment: u32_at(tcp, 8), flags: tcp[13], mss, payload: &tcp[offset..] }
}

/// An IPv4 packet with a TCP segment from the resolver's `port` to `client`.
pub(crate) fn tcp_packet(client: SocketAddrV4, port: u16, sequence: u32, acknowledgment: u32, flags: u8,
                         mss: Option<u16>, payload: &[u8]) -> Vec<u8> {
    let header = if mss.is_some() { 24 } else { 20 };
    let length = header + payload.len();
    let mut packet = Vec::with_capacity(20 + length);
    packet.extend_from_slice(&ipv4_header(DNS_V4, *client.ip(), 6, 20 + length, 0, 0x4000));
    packet.extend_from_slice(&port.to_be_bytes());
    packet.extend_from_slice(&client.port().to_be_bytes());
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&acknowledgment.to_be_bytes());
    packet.push((header as u8 / 4) << 4);
    packet.push(flags);
    packet.extend_from_slice(&u16::MAX.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0, 0]);
    if let Some(mss) = mss { packet.extend_from_slice(&[2, 4]); packet.extend_from_slice(&mss.to_be_bytes()); }
    packet.extend_from_slice(payload);
    let checksum = fold(sum(&packet[20..], pseudo_header(DNS_V4, *client.ip(), 6, length)));
    packet[36..38].copy_from_slice(&checksum.to_be_bytes());
    packet
}

/// The reset RFC 9293 prescribes for a segment to a closed port.
pub(crate) fn tcp_reset(tcp: &[u8], client: Ipv4Addr) -> Option<Vec<u8>> {
    let segment = segment(tcp);
    if segment.flags & RST != 0 { return None; }
    let length = segment.payload.len() as u32 + u32::from(segment.flags & SYN != 0) + u32::from(segment.flags & FIN != 0);
    let (sequence, acknowledgment, flags) = if segment.flags & ACK != 0 {
        (segment.acknowledgment, 0, RST)
    } else {
        (0, segment.sequence.wrapping_add(length), RST | ACK)
    };
    let client = SocketAddrV4::new(client, u16_at(tcp, 0));
    Some(tcp_packet(client, u16_at(tcp, 2), sequence, acknowledgment, flags, None, &[]))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn tcp_query(client: SocketAddrV4, port: u16, sequence: u32, acknowledgment: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        // Built as a reply, then turned around: from the client to the resolver.
        let mut packet = tcp_packet(client, port, sequence, acknowledgment, flags, None, payload);
        packet[12..16].copy_from_slice(&client.ip().octets());
        packet[16..20].copy_from_slice(&DNS_V4.octets());
        packet[20..22].copy_from_slice(&client.port().to_be_bytes());
        packet[22..24].copy_from_slice(&port.to_be_bytes());
        packet
    }

    pub(crate) fn udp_query(client: SocketAddrV4, port: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = ipv4_header(DNS_V4, DNS_V4, 17, 28 + payload.len(), 7, 0).to_vec();
        // Swap addresses: the query travels from the client to the resolver.
        packet[12..16].copy_from_slice(&client.ip().octets());
        packet[16..20].copy_from_slice(&DNS_V4.octets());
        packet.extend_from_slice(&client.port().to_be_bytes());
        packet.extend_from_slice(&port.to_be_bytes());
        packet.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        packet.extend_from_slice(payload);
        packet
    }

    fn valid_ipv4(packet: &[u8]) -> bool { fold(sum(&packet[..20], 0)) == 0 }

    #[test]
    fn ordinary_traffic_passes_untouched() {
        let mut packet = udp_query("10.0.0.2:5000".parse().unwrap(), 53, b"x");
        packet[19] = 54;
        assert!(classify(&packet).is_none());
        assert!(classify(&[0x60; 40]).is_none());
        assert!(classify(&[0x45; 10]).is_none());
    }

    #[test]
    fn finds_queries_and_drops_other_traffic_for_the_resolver() {
        let client: SocketAddrV4 = "10.0.0.2:40000".parse().unwrap();
        let query = crate::dns::example_query();
        match classify(&udp_query(client, 53, &query)) {
            Some(Hit::Query { client: from, query: body }) => { assert_eq!(from, client); assert_eq!(body, &query[..]); }
            _ => panic!("expected a query"),
        }
        assert!(matches!(classify(&udp_query(client, 853, &query)), Some(Hit::Drop)));
        let mut truncated = udp_query(client, 53, &query);
        truncated[25] = 200;
        assert!(matches!(classify(&truncated), Some(Hit::Drop)));
        let mut fragment = udp_query(client, 53, &query);
        fragment[6] = 0x20;
        assert!(matches!(classify(&fragment), Some(Hit::Drop)));
    }

    #[test]
    fn replies_have_valid_checksums_and_fragment_at_the_mtu() {
        let client: SocketAddrV4 = "10.0.0.2:40000".parse().unwrap();
        let small = udp_reply(client, &[1; 100], 1280, 1);
        assert_eq!(small.len(), 1);
        let packet = &small[0];
        assert!(valid_ipv4(packet));
        assert_eq!(packet.len(), 128);
        assert_eq!(&packet[12..16], &DNS_V4.octets());
        assert_eq!(u16_at(packet, 22), 40000);
        let udp = &packet[20..];
        assert_eq!(fold(sum(udp, pseudo_header(DNS_V4, *client.ip(), 17, udp.len()))), 0);

        let large = udp_reply(client, &[2; 3000], 1280, 9);
        assert_eq!(large.len(), 3);
        let mut reassembled = vec![0u8; 3008];
        for (index, fragment) in large.iter().enumerate() {
            assert!(valid_ipv4(fragment));
            assert!(fragment.len() <= 1280);
            let field = u16_at(fragment, 6);
            assert_eq!(field & 0x2000 != 0, index < 2);
            let offset = usize::from(field & 0x1fff) * 8;
            reassembled[offset..offset + fragment.len() - 20].copy_from_slice(&fragment[20..]);
        }
        assert_eq!(fold(sum(&reassembled, pseudo_header(DNS_V4, *client.ip(), 17, 3008))), 0);
        assert!(reassembled[8..].iter().all(|byte| *byte == 2));
        assert!(udp_reply(client, &[0; MAX_REPLY + 1], 1280, 1).is_empty());
    }

    #[test]
    fn refuses_tcp_connections_with_a_valid_reset() {
        let mut syn = ipv4_header(DNS_V4, DNS_V4, 6, 40, 3, 0).to_vec();
        syn[12..16].copy_from_slice(&[10, 0, 0, 2]);
        syn[16..20].copy_from_slice(&DNS_V4.octets());
        let mut segment = [0u8; 20];
        segment[0..2].copy_from_slice(&41000u16.to_be_bytes());
        segment[2..4].copy_from_slice(&853u16.to_be_bytes());
        segment[4..8].copy_from_slice(&1000u32.to_be_bytes());
        segment[12] = 5 << 4;
        segment[13] = 0x02;
        syn.extend_from_slice(&segment);
        let Some(Hit::Reset(reset)) = classify(&syn) else { panic!("expected a reset") };
        assert!(valid_ipv4(&reset));
        let tcp = &reset[20..];
        assert_eq!(u16_at(tcp, 0), 853);
        assert_eq!(u16_at(tcp, 2), 41000);
        assert_eq!(u32_at(tcp, 8), 1001);
        assert_eq!(tcp[13], 0x14);
        assert_eq!(fold(sum(tcp, pseudo_header(DNS_V4, Ipv4Addr::new(10, 0, 0, 2), 6, 20))), 0);
        // A reset is never answered.
        let mut rst = syn.clone();
        rst[33] = 0x04;
        assert!(matches!(classify(&rst), Some(Hit::Drop)));
    }
}
