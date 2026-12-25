//! Keeps a waiting download from taking the line. A speed test asks for its file as soon as its
//! tunnel is ready, but until its turn the server is told of a small receive window, so it sends
//! its answer's first bytes and stops. When the turn comes, one packet opens the window and the file
//! flows at once, without waiting for the server to answer.
//!
//! smoltcp cannot limit a socket's window below its buffer, so the outgoing packets are changed.
use smoltcp::wire::{Ipv4Packet, TcpPacket, TcpSeqNumber};

/// What a server may send before the turn: TLS's handshake, the answer's header and little more.
/// With 96 KB, TCP's slow start ran while another test filled the line and ended early, and the
/// download then read far too low in one test of six (laptop, 2026-12-25).
pub(super) const ROOM: usize = 16 << 10;

/// One held connection: how far its server may send, and its last packet as smoltcp made it.
struct Stream { port: u16, limit: TcpSeqNumber, last: Vec<u8> }

/// The held connections of one stack. `shift` is the window scale its sockets announce.
pub(crate) struct Hold { shift: u8, streams: Vec<Stream> }

impl Hold {
    /// For sockets with a receive buffer of `buffer` bytes, whose scale smoltcp derives like this.
    pub(super) fn new(buffer: usize) -> Self {
        Self { shift: (usize::BITS - buffer.leading_zeros()).saturating_sub(16) as u8, streams: Vec::new() }
    }

    /// Limits the window in an outgoing IPv4 TCP packet. The first one, a SYN, only opens the connection.
    pub(super) fn limit(&mut self, packet: &mut [u8]) {
        let original = packet.to_vec();
        let Ok(mut ip) = Ipv4Packet::new_checked(packet) else { return };
        let (from, to) = (ip.src_addr().into(), ip.dst_addr().into());
        let Ok(mut tcp) = TcpPacket::new_checked(ip.payload_mut()) else { return };
        if tcp.syn() || !tcp.ack() { return; }
        let (port, reached) = (tcp.src_port(), tcp.ack_number());
        let at = self.streams.iter().position(|stream| stream.port == port).unwrap_or_else(|| {
            self.streams.push(Stream { port, limit: reached + ROOM, last: Vec::new() });
            self.streams.len() - 1
        });
        let stream = &mut self.streams[at];
        stream.last = original;
        let left = if stream.limit > reached { stream.limit - reached } else { 0 };
        let window = u16::try_from(left >> self.shift).unwrap_or(u16::MAX).min(tcp.window_len());
        tcp.set_window_len(window);
        tcp.fill_checksum(&from, &to);
    }

    /// Ends the hold: the packet that opens the window of the connection from `port`.
    pub(super) fn release(self, port: u16) -> Option<Vec<u8>> {
        self.streams.into_iter().find(|stream| stream.port == port).map(|stream| stream.last)
    }
}
