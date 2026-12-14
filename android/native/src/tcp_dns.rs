//! DNS over TCP to the tunnel's resolver (RFC 7766).
//!
//! A client retries over TCP when a UDP answer comes back truncated, as
//! large answers do. The desktop's loopback resolver accepts TCP; here the
//! tunnel's address must, too, or those lookups would fail. This is the
//! smallest TCP that serves it: the peer is the device's own kernel over
//! the VPN interface, which loses no packets, so nothing is retransmitted
//! from this side; the kernel retransmits its own segments if a reply is
//! dropped, and a lost answer is retried by the client.
use crate::packet::{self, Segment, ACK, FIN, PSH, RST, SYN};
use std::collections::HashMap;
use std::net::SocketAddrV4;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Open connections at once; Android's resolver uses one per lookup.
const LIMIT: usize = 64;
/// A connection without traffic for this long is forgotten.
const IDLE: Duration = Duration::from_secs(30);
/// One DNS message with its two-byte length.
const MESSAGE: usize = 2 + 65535;

struct Connection {
    /// The initial sequence number, to answer a repeated SYN the same way.
    initial: u32,
    /// The client's sequence number for its SYN.
    client_initial: u32,
    next_send: u32,
    next_receive: u32,
    buffer: Vec<u8>,
    mss: usize,
    /// Queries handed to the resolver and not yet answered.
    pending: usize,
    /// The client finished sending; close once every answer is out.
    finished: bool,
    last: Instant,
}

#[derive(Default)]
pub(crate) struct Connections(Mutex<HashMap<SocketAddrV4, Connection>>);

/// What a segment produced: packets for the interface and queries for the resolver.
#[derive(Default)]
pub(crate) struct Output { pub(crate) packets: Vec<Vec<u8>>, pub(crate) queries: Vec<Vec<u8>> }

fn initial_sequence() -> u32 {
    let mut bytes = [0u8; 4];
    if crate::sys::random(&mut bytes).is_err() {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
        bytes = nanos.to_be_bytes();
    }
    u32::from_be_bytes(bytes)
}

impl Connections {
    /// Handles a segment from `client` to port 53. `mtu` sizes the segments sent back.
    pub(crate) fn segment(&self, client: SocketAddrV4, tcp: &[u8], mtu: usize) -> Output {
        let segment = packet::segment(tcp);
        let mut output = Output::default();
        let Ok(mut table) = self.0.lock() else { return output };
        if segment.flags & RST != 0 {
            table.remove(&client);
            return output;
        }
        if segment.flags & SYN != 0 && segment.flags & ACK == 0 {
            self.open(&mut table, client, &segment, mtu, &mut output);
            return output;
        }
        let Some(connection) = table.get_mut(&client) else {
            // A bare ACK for a connection already closed needs no answer.
            if !segment.payload.is_empty() || segment.flags & (SYN | FIN) != 0 {
                output.packets.extend(packet::tcp_reset(tcp, *client.ip()));
            }
            return output;
        };
        connection.last = Instant::now();
        if segment.flags & ACK == 0 { return output; }
        let mut acknowledge = false;
        if !segment.payload.is_empty() {
            acknowledge = true;
            if segment.sequence == connection.next_receive && !connection.finished {
                if connection.buffer.len() + segment.payload.len() > MESSAGE {
                    output.packets.extend(packet::tcp_reset(tcp, *client.ip()));
                    table.remove(&client);
                    return output;
                }
                connection.buffer.extend_from_slice(segment.payload);
                connection.next_receive = connection.next_receive.wrapping_add(segment.payload.len() as u32);
                // Every complete message is a query.
                while connection.buffer.len() >= 2 {
                    let length = usize::from(u16::from_be_bytes([connection.buffer[0], connection.buffer[1]]));
                    if connection.buffer.len() < 2 + length { break; }
                    let query: Vec<u8> = connection.buffer.drain(..2 + length).skip(2).collect();
                    connection.pending += 1;
                    output.queries.push(query);
                }
            }
        }
        let fin_sequence = segment.sequence.wrapping_add(segment.payload.len() as u32);
        if segment.flags & FIN != 0 && fin_sequence == connection.next_receive && !connection.finished {
            connection.next_receive = connection.next_receive.wrapping_add(1);
            connection.finished = true;
            acknowledge = true;
        }
        if connection.finished && connection.pending == 0 {
            output.packets.push(packet::tcp_packet(client, 53, connection.next_send, connection.next_receive, FIN | ACK, None, &[]));
            table.remove(&client);
        } else if acknowledge {
            output.packets.push(packet::tcp_packet(client, 53, connection.next_send, connection.next_receive, ACK, None, &[]));
        }
        output
    }

    fn open(&self, table: &mut HashMap<SocketAddrV4, Connection>, client: SocketAddrV4, segment: &Segment, mtu: usize,
            output: &mut Output) {
        // A repeated SYN gets the same answer.
        if let Some(existing) = table.get(&client) {
            if existing.client_initial == segment.sequence {
                output.packets.push(packet::tcp_packet(client, 53, existing.initial, existing.next_receive, SYN | ACK,
                    Some(existing.mss as u16), &[]));
                return;
            }
        }
        if table.len() >= LIMIT && !table.contains_key(&client) {
            table.retain(|_, connection| connection.last.elapsed() < IDLE);
            if table.len() >= LIMIT {
                output.packets.push(packet::tcp_packet(client, 53, 0, segment.sequence.wrapping_add(1), RST | ACK, None, &[]));
                return;
            }
        }
        let initial = initial_sequence();
        let mss = mtu.clamp(576, 65535) - 40;
        let mss = segment.mss.map_or(mss, |theirs| mss.min(usize::from(theirs).max(64)));
        let connection = Connection {
            initial, client_initial: segment.sequence, next_send: initial.wrapping_add(1),
            next_receive: segment.sequence.wrapping_add(1), buffer: Vec::new(), mss, pending: 0, finished: false,
            last: Instant::now(),
        };
        output.packets.push(packet::tcp_packet(client, 53, initial, connection.next_receive, SYN | ACK, Some(mss as u16), &[]));
        table.insert(client, connection);
    }

    /// Packets that carry `reply` to `client`, framed with its length. An
    /// empty reply sends nothing but still counts as the query's answer.
    pub(crate) fn respond(&self, client: SocketAddrV4, reply: &[u8]) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        let Ok(mut table) = self.0.lock() else { return packets };
        let Some(connection) = table.get_mut(&client) else { return packets };
        connection.pending = connection.pending.saturating_sub(1);
        if let Ok(length) = u16::try_from(reply.len()).map_err(drop).and_then(|length| if length == 0 { Err(()) } else { Ok(length) }) {
            let mut framed = Vec::with_capacity(2 + reply.len());
            framed.extend_from_slice(&length.to_be_bytes());
            framed.extend_from_slice(reply);
            for chunk in framed.chunks(connection.mss) {
                packets.push(packet::tcp_packet(client, 53, connection.next_send, connection.next_receive, PSH | ACK, None, chunk));
                connection.next_send = connection.next_send.wrapping_add(chunk.len() as u32);
            }
        }
        if connection.finished && connection.pending == 0 {
            packets.push(packet::tcp_packet(client, 53, connection.next_send, connection.next_receive, FIN | ACK, None, &[]));
            table.remove(&client);
        }
        packets
    }

    /// Forgets every connection, when the resolver stops.
    pub(crate) fn clear(&self) { if let Ok(mut table) = self.0.lock() { table.clear(); } }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::tests::tcp_query;
    use crate::packet::{classify, Hit};

    fn feed(connections: &Connections, packet: &[u8]) -> Output {
        let Some(Hit::Tcp { client, segment }) = classify(packet) else { panic!("expected TCP for port 53") };
        connections.segment(client, segment, 1280)
    }
    fn fields(packet: &[u8]) -> (u32, u32, u8, &[u8]) {
        let tcp = &packet[20..];
        let segment = packet::segment(tcp);
        (segment.sequence, segment.acknowledgment, segment.flags, segment.payload)
    }

    #[test]
    fn answers_a_query_split_across_segments() {
        let connections = Connections::default();
        let client: SocketAddrV4 = "10.0.0.2:41000".parse().unwrap();
        let syn = feed(&connections, &tcp_query(client, 53, 500, 0, SYN, &[]));
        let (initial, acknowledged, flags, _) = fields(&syn.packets[0]);
        assert_eq!((acknowledged, flags), (501, SYN | ACK));
        // The same SYN again gets the same answer.
        assert_eq!(fields(&feed(&connections, &tcp_query(client, 53, 500, 0, SYN, &[])).packets[0]).0, initial);

        let query = crate::dns_wire::example_query();
        let mut framed = (query.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&query);
        let first = feed(&connections, &tcp_query(client, 53, 501, initial + 1, ACK, &framed[..5]));
        assert!(first.queries.is_empty());
        assert_eq!(fields(&first.packets[0]).1, 506);
        // A retransmission is acknowledged, not read twice.
        let again = feed(&connections, &tcp_query(client, 53, 501, initial + 1, ACK, &framed[..5]));
        assert!(again.queries.is_empty());
        let rest = feed(&connections, &tcp_query(client, 53, 506, initial + 1, ACK | PSH | FIN, &framed[5..]));
        assert_eq!(rest.queries, vec![query.clone()]);
        // Half-closed: the answer still goes out, then the FIN.
        let mut reply = query.clone();
        reply.resize(3000, 7);
        let packets = connections.respond(client, &reply);
        let mut received = Vec::new();
        let mut expected = initial + 1;
        for packet in &packets[..packets.len() - 1] {
            assert!(packet.len() <= 1280);
            let (sequence, acknowledged, _, payload) = fields(packet);
            assert_eq!((sequence, acknowledged), (expected, 501 + framed.len() as u32 + 1));
            expected += payload.len() as u32;
            received.extend_from_slice(payload);
        }
        assert_eq!(&received[..2], &3000u16.to_be_bytes());
        assert_eq!(&received[2..], &reply[..]);
        assert_eq!(fields(packets.last().unwrap()).2, FIN | ACK);
        // The connection is gone: a late ACK is ignored, data is reset.
        assert!(feed(&connections, &tcp_query(client, 53, 507 + framed.len() as u32, expected + 1, ACK, &[])).packets.is_empty());
        assert_eq!(fields(&feed(&connections, &tcp_query(client, 53, 9, 9, ACK, b"xx")).packets[0]).2, RST);
    }
}
