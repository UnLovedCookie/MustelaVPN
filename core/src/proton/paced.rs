//! Keeps an upload's backlog in front of WireGuard while it runs over Stealth.
//!
//! Stealth is one TCP connection, which sends in order, and once encrypted a
//! game's packet looks like any other. So the packets wait here, still in the
//! clear, where flows take turns (`fair_queue`), and WireGuard only gets what the
//! connection can take soon. Over UDP nothing waits, and packets pass straight through.
use crate::fair_queue::{self, UNSENT};
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, MtuWatcher};
use std::{io, sync::{Arc, Mutex}, time::Duration};
use tokio::sync::{mpsc, Notify};

/// A packet WireGuard has kept this long was dropped, or waits for a handshake.
const LOST: Duration = Duration::from_millis(20);
const BUFFERS: usize = 1024;

/// How much WireGuard may be given: what it was given and has not sent yet,
/// plus what waits for the Stealth connection, stays under `UNSENT`.
#[derive(Default)]
pub(crate) struct Gate { bytes: Mutex<Bytes>, room: Notify }
#[derive(Default)]
struct Bytes { given: usize, waiting: usize }

impl Gate {
    fn bytes(&self) -> std::sync::MutexGuard<'_, Bytes> { self.bytes.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) }

    /// A new connection starts empty; what waited for the last one is gone.
    pub(super) fn reset(&self) {
        *self.bytes() = Bytes::default();
        self.room.notify_one();
    }

    fn given(&self, size: usize) { self.bytes().given += size; }

    /// WireGuard sent a packet, which waits for the connection.
    pub(super) fn queued(&self, size: usize) {
        let mut bytes = self.bytes();
        bytes.given = bytes.given.saturating_sub(size);
        bytes.waiting += size;
    }

    /// The connection took a packet.
    pub(super) fn taken(&self, size: usize) {
        let mut bytes = self.bytes();
        bytes.waiting = bytes.waiting.saturating_sub(size);
        drop(bytes);
        self.room.notify_one();
    }

    pub(super) async fn open(&self) {
        loop {
            { let bytes = self.bytes(); if bytes.given + bytes.waiting < UNSENT as usize { return; } }
            if tokio::time::timeout(LOST, self.room.notified()).await.is_err() { self.bytes().given = 0; }
        }
    }
}

/// A tunnel device's packets on their way to WireGuard.
pub(crate) enum Paced<T> { Direct(T), Queued(Queued) }

pub(crate) struct Queued {
    gate: Arc<Gate>,
    packets: fair_queue::Receiver<Packet<Ip>>,
    errors: mpsc::Receiver<io::Error>,
    mtu: MtuWatcher,
    reader: tokio::task::JoinHandle<()>,
}

impl Drop for Queued { fn drop(&mut self) { self.reader.abort(); } }

impl<T: IpRecv> Paced<T> {
    /// `device`, held back by `gate` if there is one. Needs a Tokio runtime.
    pub(crate) fn new(mut device: T, gate: Option<Arc<Gate>>) -> Self {
        let Some(gate) = gate else { return Self::Direct(device) };
        let (sender, packets) = fair_queue::channel();
        // Room for one, so the device is not read again until its error was seen.
        let (failed, errors) = mpsc::channel(1);
        let mtu = device.mtu();
        let reader = tokio::spawn(async move {
            let mut pool = PacketBufPool::new_lazy(BUFFERS);
            loop {
                let error = match device.recv(&mut pool).await {
                    Ok(received) => {
                        for packet in received {
                            let packet = packet.into_bytes();
                            let (flow, size) = (fair_queue::flow(&packet), packet.len());
                            let Ok(packet) = packet.try_into_ip() else { continue };
                            if !sender.send(flow, size, packet) { return; }
                        }
                        continue;
                    }
                    Err(error) => error,
                };
                if failed.send(error).await.is_err() { return; }
            }
        });
        Self::Queued(Queued { gate, packets, errors, mtu, reader })
    }
}

impl Queued {
    async fn next(&mut self) -> io::Result<Packet<Ip>> {
        let packet = async { self.gate.open().await; self.packets.recv().await };
        tokio::select! {
            biased;
            Some(error) = self.errors.recv() => Err(error),
            packet = packet => {
                let (size, packet) = packet.ok_or(io::ErrorKind::UnexpectedEof)?;
                self.gate.given(size);
                Ok(packet)
            }
        }
    }
}

impl<T: IpRecv> IpRecv for Paced<T> {
    async fn recv<'a>(&'a mut self, pool: &mut PacketBufPool) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        let (direct, queued) = match self {
            Self::Direct(device) => (Some(device.recv(pool).await?), None),
            Self::Queued(queued) => (None, Some(queued.next().await?)),
        };
        Ok(direct.into_iter().flatten().chain(queued))
    }

    fn mtu(&self) -> MtuWatcher {
        match self { Self::Direct(device) => device.mtu(), Self::Queued(queued) => queued.mtu.clone() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads packets from a channel, and fails once it closes.
    struct Device(mpsc::UnboundedReceiver<Vec<u8>>);
    impl IpRecv for Device {
        async fn recv<'a>(&'a mut self, _: &mut PacketBufPool) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
            let packet = self.0.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
            Ok(std::iter::once(Packet::from_bytes(packet[..].into()).try_into_ip().unwrap()))
        }
        fn mtu(&self) -> MtuWatcher { MtuWatcher::new(1280) }
    }

    /// A UDP packet from `port`.
    fn packet(port: u8, size: usize) -> Vec<u8> {
        let mut packet = vec![0x45, 0, (size >> 8) as u8, size as u8, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1, 0, port, 0, 53];
        packet.resize(size, 0);
        packet
    }

    async fn port<T: IpRecv>(paced: &mut Paced<T>) -> io::Result<u8> {
        let mut pool = PacketBufPool::new_lazy(1);
        let packet = paced.recv(&mut pool).await?.next().unwrap();
        Ok(packet.into_bytes()[21])
    }

    #[tokio::test]
    async fn a_small_flow_passes_what_an_upload_left_waiting() {
        let (device, packets) = mpsc::unbounded_channel();
        let gate = Arc::new(Gate::default());
        let mut paced = Paced::new(Device(packets), Some(gate.clone()));
        for _ in 0..40 { device.send(packet(1, 1200)).unwrap(); }
        // WireGuard takes what the connection has room for, and no more.
        let mut taken = 0;
        while let Ok(Ok(from)) = tokio::time::timeout(LOST / 4, port(&mut paced)).await {
            assert_eq!(from, 1);
            gate.queued(1232);
            taken += 1;
        }
        assert!((13..=15).contains(&taken), "{taken}");
        device.send(packet(2, 60)).unwrap();
        tokio::time::sleep(LOST / 4).await;
        gate.taken(1232 * 2);
        assert_eq!(port(&mut paced).await.unwrap(), 2);
        assert_eq!(port(&mut paced).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn packets_wireguard_dropped_do_not_close_the_gate_and_errors_pass() {
        let (device, packets) = mpsc::unbounded_channel();
        let mut paced = Paced::new(Device(packets), Some(Arc::default()));
        for _ in 0..40 { device.send(packet(1, 1200)).unwrap(); }
        for _ in 0..40 { assert_eq!(tokio::time::timeout(LOST * 10, port(&mut paced)).await.unwrap().unwrap(), 1); }
        drop(device);
        assert_eq!(port(&mut paced).await.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }
}
