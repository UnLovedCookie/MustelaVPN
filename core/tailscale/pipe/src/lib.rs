//! Hands Tailscale's IP packets to the app as they are.
//!
//! ts_runtime ends in a TCP/IP stack of its own. The system already has one, so the app
//! needs only the packets; the original's raw sockets do give them out, but hold 4 KB,
//! which drops most of a fast download. This crate has the few items ts_runtime uses
//! (its netstack_actor.rs), with two queues in place of the stack.
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};

type Packet = Vec<u8>;
/// Packets each queue holds. More are dropped, as on any link.
const QUEUE: usize = 1024;

pub mod netcore {
    pub use super::Channel;

    /// The settings ts_runtime gives. Queues need none of them.
    #[derive(Clone, Default)]
    pub struct Config { pub tcp_buffer_size: usize, pub command_channel_capacity: Option<usize>, pub mtu: usize }

    pub trait NetstackControl {
        /// The app rewrites addresses itself.
        fn set_ips(&self, _: [std::net::IpAddr; 2]) -> impl std::future::Future<Output = Result<(), std::convert::Infallible>> + Send { async { Ok(()) } }
    }
    impl NetstackControl for Channel {}
}

pub trait HasChannel { fn command_channel(&self) -> Channel; }

/// The app's end.
#[derive(Clone)]
pub struct Channel { to_tailnet: mpsc::Sender<Packet>, from_tailnet: Arc<Mutex<mpsc::Receiver<Packet>>> }

impl Channel {
    /// Sends an IP packet to the tailnet. False once the client has stopped.
    pub async fn send(&self, packet: Packet) -> bool { self.to_tailnet.send(packet).await.is_ok() }
    /// The next IP packet from the tailnet. None once the client has stopped.
    pub async fn receive(&self) -> Option<Packet> { self.from_tailnet.lock().await.recv().await }
}

/// ts_runtime's end.
pub struct WakingPipe { pub rx: Outgoing, pub tx: Incoming }
pub struct Outgoing(mpsc::Receiver<Packet>);
pub struct Incoming(mpsc::Sender<Packet>);

impl Outgoing { pub async fn recv_async(&mut self) -> Option<Packet> { self.0.recv().await } }
impl Incoming { pub async fn send_async(&self, packet: &[u8]) { let _ = self.0.try_send(packet.to_vec()); } }

pub struct Netstack(Channel);

impl HasChannel for Netstack { fn command_channel(&self) -> Channel { self.0.clone() } }
impl Netstack { pub async fn run_tokio(&mut self) { std::future::pending().await } }

pub fn piped(_: netcore::Config) -> (Netstack, WakingPipe) {
    let (to_tailnet, outgoing) = mpsc::channel(QUEUE);
    let (incoming, from_tailnet) = mpsc::channel(QUEUE);
    (Netstack(Channel { to_tailnet, from_tailnet: Arc::new(Mutex::new(from_tailnet)) }), WakingPipe { rx: Outgoing(outgoing), tx: Incoming(incoming) })
}
