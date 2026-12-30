//! The packets waiting for a tunnel that runs over TCP (Proton Stealth, in
//! `proton/paced.rs`, and MASQUE over HTTP/2), where an upload otherwise holds up everything behind it.
//!
//! Flows take turns, as in the kernel's fq_codel, and one that just started
//! goes first, so a game's or a call's small packets pass an upload's backlog.
//! A flow whose packets keep waiting loses one now and then, which tells its
//! sender to slow down before the backlog grows long.
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// Bytes a flow may send each turn: about one full packet.
const TURN: isize = 1600;
/// The most bytes that wait. Past this the longest flow loses its oldest packet.
const LIMIT: usize = 1024 * 1024;
/// Counted for each packet on top of its bytes, so many tiny ones cannot use far more memory.
const OVERHEAD: usize = 128;
/// How long a packet may wait before its flow counts as too fast, and how
/// often such a flow loses a packet: about once per round trip.
const PATIENCE: Duration = Duration::from_millis(50);
const DROP_EVERY: Duration = Duration::from_millis(100);

/// What a tunnel's socket may hold unsent. The rest waits in the queue, where flows take turns.
pub(crate) const UNSENT: u32 = 16 * 1024;

struct Waiting<T> { since: Instant, size: usize, packet: T }

struct Flow<T> { packets: VecDeque<Waiting<T>>, bytes: usize, credit: isize, slow_since: Option<Instant> }

struct State<T> {
    flows: HashMap<u64, Flow<T>>,
    /// Flows that just started, then the others, each in the order of their turns.
    fresh: VecDeque<u64>,
    rest: VecDeque<u64>,
    bytes: usize,
    closed: bool,
}

struct Shared<T> { state: Mutex<State<T>>, ready: Notify }

/// Where packets are added. The queue ends once every sender is gone.
pub(crate) struct Sender<T>(Arc<Shared<T>>, Arc<Closes<T>>);
/// Where they are taken in turn.
pub(crate) struct Receiver<T>(Arc<Shared<T>>);

struct Closes<T>(Arc<Shared<T>>);
impl<T> Drop for Closes<T> { fn drop(&mut self) { self.0.close(); } }
impl<T> Drop for Receiver<T> { fn drop(&mut self) { self.0.close(); } }
impl<T> Clone for Sender<T> { fn clone(&self) -> Self { Self(self.0.clone(), self.1.clone()) } }

pub(crate) fn channel<T>() -> (Sender<T>, Receiver<T>) {
    let state = State { flows: HashMap::new(), fresh: VecDeque::new(), rest: VecDeque::new(), bytes: 0, closed: false };
    let shared = Arc::new(Shared { state: Mutex::new(state), ready: Notify::new() });
    (Sender(shared.clone(), Arc::new(Closes(shared.clone()))), Receiver(shared))
}

impl<T> Shared<T> {
    fn state(&self) -> MutexGuard<'_, State<T>> { self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) }
    fn close(&self) { self.state().closed = true; self.ready.notify_one(); }
}

impl<T> Sender<T> {
    /// Adds a packet of `flow` with its size. False once the receiver is gone.
    pub(crate) fn send(&self, flow: u64, size: usize, packet: T) -> bool {
        let mut state = self.0.state();
        if state.closed { return false; }
        state.push(flow, size, packet, Instant::now());
        drop(state);
        self.0.ready.notify_one();
        true
    }
}

impl<T> Receiver<T> {
    /// The next packet and its size, or `None` once every sender is gone and nothing waits.
    pub(crate) async fn recv(&mut self) -> Option<(usize, T)> {
        loop {
            {
                let mut state = self.0.state();
                if let Some(packet) = state.pop(Instant::now()) { return Some(packet); }
                if state.closed { return None; }
            }
            self.0.ready.notified().await;
        }
    }

    /// The next packet, if one waits.
    pub(crate) fn try_recv(&mut self) -> Option<(usize, T)> { self.0.state().pop(Instant::now()) }
}

impl<T> State<T> {
    fn push(&mut self, id: u64, size: usize, packet: T, now: Instant) {
        let flow = self.flows.entry(id).or_insert_with(|| {
            self.fresh.push_back(id);
            Flow { packets: VecDeque::new(), bytes: 0, credit: TURN, slow_since: None }
        });
        flow.packets.push_back(Waiting { since: now, size, packet });
        flow.bytes += size + OVERHEAD;
        self.bytes += size + OVERHEAD;
        while self.bytes > LIMIT {
            let Some(longest) = self.flows.values_mut().max_by_key(|flow| flow.bytes) else { break };
            let Some(dropped) = longest.take() else { break };
            self.bytes -= dropped.size + OVERHEAD;
        }
    }

    fn pop(&mut self, now: Instant) -> Option<(usize, T)> {
        loop {
            let fresh = !self.fresh.is_empty();
            let id = *if fresh { self.fresh.front() } else { self.rest.front() }?;
            let flow = self.flows.get_mut(&id).expect("a flow with a turn exists");
            if flow.credit > 0 {
                if let Some(Waiting { since, size, packet }) = flow.take() {
                    self.bytes -= size + OVERHEAD;
                    if flow.too_slow(since, now) { continue; }
                    flow.credit -= (size + OVERHEAD) as isize;
                    return Some((size, packet));
                }
            }
            // Its turn is over. An empty flow waits one more round before it is
            // forgotten, so it cannot be new, and first, again right away.
            if fresh { self.fresh.pop_front(); } else { self.rest.pop_front(); }
            if flow.packets.is_empty() && !fresh { self.flows.remove(&id); continue; }
            if flow.credit <= 0 { flow.credit += TURN; }
            self.rest.push_back(id);
        }
    }
}

impl<T> Flow<T> {
    fn take(&mut self) -> Option<Waiting<T>> {
        let taken = self.packets.pop_front()?;
        self.bytes -= taken.size + OVERHEAD;
        Some(taken)
    }

    /// Whether to drop the packet just taken, which waited since `since`.
    fn too_slow(&mut self, since: Instant, now: Instant) -> bool {
        if now - since < PATIENCE || self.packets.is_empty() { self.slow_since = None; return false; }
        let start = *self.slow_since.get_or_insert(now);
        if now - start < DROP_EVERY { return false; }
        self.slow_since = Some(now);
        true
    }
}

/// The flow an IP packet belongs to: its addresses, protocol and ports.
pub(crate) fn flow(packet: &[u8]) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let (addresses, protocol, header) = match packet.first().map(|byte| byte >> 4) {
        Some(4) => (12..20, 9, usize::from(packet[0] & 15) * 4),
        Some(6) => (8..40, 6, 40),
        _ => return 0,
    };
    let mut hasher = DefaultHasher::new();
    packet.get(addresses).hash(&mut hasher);
    let protocol = packet.get(protocol);
    protocol.hash(&mut hasher);
    // TCP and UDP start with their ports.
    if matches!(protocol, Some(6 | 17)) { packet.get(header..header + 4).hash(&mut hasher); }
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain(receiver: &mut Receiver<u8>) -> Vec<u8> { std::iter::from_fn(|| receiver.try_recv()).map(|(_, mark)| mark).collect() }

    #[test]
    fn small_flows_pass_an_upload_and_keep_their_order() {
        let (sender, mut receiver) = channel();
        for _ in 0..100 { sender.send(1, 1200, 0); }
        for _ in 0..4 { receiver.try_recv(); }
        for mark in 1..=3 { sender.send(2, 60, mark); }
        let order = drain(&mut receiver);
        assert_eq!(order.len(), 99);
        assert_eq!(order[..3], [1, 2, 3]);
        // Two uploads share the line.
        for _ in 0..20 { sender.send(3, 1200, 3); sender.send(4, 1200, 4); }
        let half = drain(&mut receiver)[..20].iter().filter(|mark| **mark == 3).count();
        assert!((8..=12).contains(&half), "{half} of 20");
        assert!(receiver.0.state().flows.is_empty() && receiver.0.state().bytes == 0);
    }

    #[test]
    fn only_the_flow_that_waits_too_long_loses_packets() {
        let (sender, mut receiver) = channel();
        let (mut upload, mut game) = (0, 0);
        let mut now = Instant::now();
        for _ in 0..200 {
            let mut state = receiver.0.state();
            for _ in 0..2 { state.push(1, 1200, 1, now); }
            state.push(2, 60, 2, now);
            now += Duration::from_millis(5);
            for _ in 0..2 { match state.pop(now).unwrap().1 { 1 => upload += 1, _ => game += 1 } }
        }
        let left = drain(&mut receiver);
        upload += left.iter().filter(|mark| **mark == 1).count();
        game += left.iter().filter(|mark| **mark == 2).count();
        assert_eq!(game, 200);
        assert!((380..400).contains(&upload), "{upload} of 400");
        // A full queue drops from the longest flow.
        for _ in 0..2000 { sender.send(1, 1200, 1); }
        sender.send(2, 60, 2);
        assert!(receiver.0.state().bytes <= LIMIT);
        assert!((0..3).any(|_| receiver.try_recv().unwrap().1 == 2));
    }

    #[tokio::test]
    async fn it_ends_with_its_senders_or_its_receiver() {
        let (sender, mut receiver) = channel();
        let waiting = tokio::spawn(async move { (receiver.recv().await, receiver.recv().await) });
        tokio::task::yield_now().await;
        let other = sender.clone();
        drop(sender);
        assert!(other.send(1, 60, 1));
        drop(other);
        assert_eq!(waiting.await.unwrap(), (Some((60, 1)), None));
        let (sender, receiver) = channel();
        drop(receiver);
        assert!(!sender.send(1, 60, 1));
    }

    #[test]
    fn a_flow_is_its_addresses_protocol_and_ports() {
        let packet = |port: u8, id: u8| {
            let mut packet = vec![0x45, 0, 0, 40, 0, id, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1, 0, port, 1, 187];
            packet.resize(40, id);
            packet
        };
        assert_eq!(flow(&packet(1, 1)), flow(&packet(1, 2)));
        assert_ne!(flow(&packet(1, 1)), flow(&packet(2, 1)));
        // Short or strange packets are a flow too.
        for size in 0..40 { flow(&packet(1, 1)[..size]); flow(&vec![0x60; size]); }
    }
}
