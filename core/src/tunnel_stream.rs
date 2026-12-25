//! TCP connections through an in-process tunnel, as async streams: a userspace TCP/IP
//! stack (smoltcp, as in `tunnel_speed`) sits where the TUN adapter would, so an HTTPS
//! request can ride a tunnel without touching the system's routes. The Android app uses
//! it to send Windscribe's account calls through WARP MASQUE or Proton Stealth.
//!
//! One thread runs the stack for every connection of a tunnel. Each connection is a
//! `DuplexStream` for the caller and a task that moves its bytes to and from the stack.
use crate::auto::tunnel_speed::{stack_time, Link, Port, BUFFER};
use smoltcp::{iface::{Config, Interface, SocketHandle, SocketSet}, socket::tcp, wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address}};
use std::{collections::VecDeque, net::Ipv4Addr, sync::mpsc, time::{Duration, Instant}};
use tokio::{io::{AsyncReadExt, AsyncWriteExt, DuplexStream}, sync::{mpsc as async_mpsc, oneshot}};

/// How long a connection gets to open.
const CONNECT: Duration = Duration::from_secs(4);
/// The most one read or write moves.
const CHUNK: usize = 16 * 1024;

/// A new connection for the stack thread: where to, and the channels to its stream.
struct Request {
    target: (Ipv4Addr, u16),
    from_app: mpsc::Receiver<Vec<u8>>,
    to_app: async_mpsc::UnboundedSender<Vec<u8>>,
    opened: oneshot::Sender<Result<(), &'static str>>,
}

/// Opens connections through one tunnel. The stack stops when this is dropped and its
/// connections have closed.
pub(crate) struct Dialer(mpsc::Sender<Request>);

/// The same tunnel, not just the same settings.
impl PartialEq for Dialer {
    fn eq(&self, other: &Self) -> bool { std::ptr::eq(self, other) }
}

impl Dialer {
    /// Starts the stack for a tunnel whose own address is `local`.
    pub(crate) fn spawn(link: Link, local: Ipv4Addr) -> Result<Self, String> { Ok(Self::borrow(link, local)?.0) }

    /// As `spawn`, for a tunnel with another use afterwards: the thread gives the link back once it stops.
    pub(crate) fn borrow(link: Link, local: Ipv4Addr) -> Result<(Self, std::thread::JoinHandle<Link>), String> {
        let (requests, incoming) = mpsc::channel();
        let thread = std::thread::Builder::new().name("mustela-stack".into()).spawn(move || { stack(&link, local, &incoming); link })
            .map_err(|error| error.to_string())?;
        Ok((Self(requests), thread))
    }

    /// A connection to `address:port` through the tunnel. Must run inside a tokio runtime.
    pub(crate) async fn dial(&self, address: Ipv4Addr, port: u16) -> Result<DuplexStream, String> {
        let (from_app, to_stack) = mpsc::channel::<Vec<u8>>();
        let (to_app, mut from_stack) = async_mpsc::unbounded_channel::<Vec<u8>>();
        let (opened, ready) = oneshot::channel();
        self.0.send(Request { target: (address, port), from_app: to_stack, to_app, opened }).map_err(|_| "the tunnel closed")?;
        match tokio::time::timeout(CONNECT, ready).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(why))) => return Err(why.into()),
            Ok(Err(_)) => return Err("the tunnel closed".into()),
            Err(_) => return Err("timed out".into()),
        }
        let (app, peer) = tokio::io::duplex(4 * CHUNK);
        tokio::spawn(async move {
            let (mut read, mut write) = tokio::io::split(peer);
            let mut buffer = vec![0u8; CHUNK];
            loop {
                tokio::select! {
                    got = read.read(&mut buffer) => match got {
                        Ok(0) | Err(_) => break,
                        Ok(size) => if from_app.send(buffer[..size].to_vec()).is_err() { break },
                    },
                    data = from_stack.recv() => match data {
                        Some(data) => if write.write_all(&data).await.is_err() { break },
                        None => { let _ = write.shutdown().await; break; }
                    },
                }
            }
        });
        Ok(app)
    }
}

/// Moves packets between a MASQUE tunnel and a stack's wire (`tunnel_speed::wire`): what the stack
/// sends goes up the tunnel, what the tunnel delivers goes to the stack. Runs until the tunnel
/// closes, on the runtime this is spawned from.
pub(crate) fn pump_masque(tunnel: &std::sync::Arc<crate::connect_ip::Tunnel>, deliver: crate::auto::tunnel_speed::Deliver, mut collect: crate::auto::tunnel_speed::Collect) {
    let up = tunnel.clone();
    tokio::spawn(async move {
        while let Some(mut packet) = collect.next().await {
            if let crate::connect_ip::Sent::Closed(_) = up.send(&mut packet) { break; }
        }
    });
    let down = tunnel.clone();
    tokio::spawn(async move {
        while let Ok(packet) = down.receive().await {
            if !deliver.push(packet.to_vec()) { break; }
        }
    });
}

/// One connection in the stack.
struct Connection {
    handle: SocketHandle,
    from_app: mpsc::Receiver<Vec<u8>>,
    to_app: async_mpsc::UnboundedSender<Vec<u8>>,
    opened: Option<oneshot::Sender<Result<(), &'static str>>>,
    /// Bytes from the app waiting for room in the socket.
    pending: VecDeque<u8>,
    /// Whether the app has finished writing (its stream closed).
    app_done: bool,
    began: Instant,
}

fn stack(link: &Link, local: Ipv4Addr, requests: &mpsc::Receiver<Request>) {
    let start = Instant::now();
    let mut port = Port::new(link.to_tunnel.clone());
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut port, stack_time(start));
    let [a, b, c, d] = local.octets();
    iface.update_ip_addrs(|addrs| { let _ = addrs.push(IpCidr::new(IpAddress::v4(a, b, c, d), 32)); });
    // A gateway is not resolved on an IP medium, any address does.
    if iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(a, b, c, d)).is_err() { return; }
    let mut sockets = SocketSet::new(Vec::new());
    let mut connections: Vec<Connection> = Vec::new();
    let mut next_port = 0u16;
    let mut buffer = vec![0u8; CHUNK];
    loop {
        // New connections.
        loop {
            match requests.try_recv() {
                Ok(request) => {
                    let handle = sockets.add(tcp::Socket::new(tcp::SocketBuffer::new(vec![0; BUFFER / 4]), tcp::SocketBuffer::new(vec![0; BUFFER / 16])));
                    let mut random = [0u8; 2];
                    let _ = crate::sys::random(&mut random);
                    next_port = next_port.wrapping_add(1);
                    let local_port = 49152 + (u16::from_le_bytes(random).wrapping_add(next_port)) % 16000;
                    let [a, b, c, d] = request.target.0.octets();
                    let result = sockets.get_mut::<tcp::Socket>(handle)
                        .connect(iface.context(), IpEndpoint::new(IpAddress::v4(a, b, c, d), request.target.1), local_port);
                    if result.is_err() {
                        let _ = request.opened.send(Err("connection refused by the stack"));
                        sockets.remove(handle);
                        continue;
                    }
                    connections.push(Connection { handle, from_app: request.from_app, to_app: request.to_app, opened: Some(request.opened),
                        pending: VecDeque::new(), app_done: false, began: Instant::now() });
                }
                Err(mpsc::TryRecvError::Empty) => break,
                // No dialer is left: finish what is open, then stop.
                Err(mpsc::TryRecvError::Disconnected) => if connections.is_empty() { return } else { break },
            }
        }
        while let Ok(packet) = link.from_tunnel.try_recv() { port.incoming.push_back(packet); }
        iface.poll(stack_time(start), &mut port, &mut sockets);
        connections.retain_mut(|connection| {
            let socket = sockets.get_mut::<tcp::Socket>(connection.handle);
            if let Some(opened) = connection.opened.take() {
                if socket.may_send() { let _ = opened.send(Ok(())); }
                else if !socket.is_active() && connection.began.elapsed() > Duration::from_millis(50) { let _ = opened.send(Err("connection refused")); }
                else if connection.began.elapsed() > CONNECT { let _ = opened.send(Err("timed out")); socket.abort(); }
                else { connection.opened = Some(opened); }
            }
            // From the app into the socket.
            if !connection.app_done {
                loop {
                    match connection.from_app.try_recv() {
                        Ok(data) => connection.pending.extend(data),
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => { connection.app_done = true; break; }
                    }
                }
            }
            while !connection.pending.is_empty() && socket.can_send() {
                let (front, _) = connection.pending.as_slices();
                match socket.send_slice(front) { Ok(0) | Err(_) => break, Ok(sent) => { connection.pending.drain(..sent); } }
            }
            if connection.app_done && connection.pending.is_empty() && socket.may_send() { socket.close(); }
            // From the socket to the app.
            while socket.can_recv() {
                let Ok(size) = socket.recv_slice(&mut buffer) else { break };
                if size == 0 { break }
                if connection.to_app.send(buffer[..size].to_vec()).is_err() { socket.abort(); break; }
            }
            // The server ended its side: end ours, then drop the connection once closed.
            if !socket.may_recv() && socket.may_send() && connection.pending.is_empty() { socket.close(); }
            let finished = connection.opened.is_none() && !socket.is_active();
            if finished || connection.to_app.is_closed() { socket.abort(); sockets.remove(connection.handle); }
            !(finished || connection.to_app.is_closed())
        });
        let wait = iface.poll_delay(stack_time(start), &sockets).map_or(Duration::from_millis(5), |delay| Duration::from_micros(delay.total_micros()));
        match link.from_tunnel.recv_timeout(wait.min(Duration::from_millis(5))) {
            Ok(packet) => port.incoming.push_back(packet),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            // The tunnel was dropped: nothing more can arrive.
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto::tunnel_speed::{wire, Collect, Deliver};

    /// An echo server on a stack of its own at 10.0.0.2:443: it reads the packets the client
    /// sends into the "tunnel" (`collect`) and answers through `deliver`.
    fn echo_server(mut collect: Collect, deliver: Deliver) {
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
            let (out, mut replies) = async_mpsc::unbounded_channel::<Vec<u8>>();
            let start = Instant::now();
            let mut port = Port::new(out);
            let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut port, stack_time(start));
            iface.update_ip_addrs(|addrs| { let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 0, 0, 2), 32)); });
            let mut sockets = SocketSet::new(Vec::new());
            let handle = sockets.add(tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 8192]), tcp::SocketBuffer::new(vec![0; 8192])));
            sockets.get_mut::<tcp::Socket>(handle).listen(443).unwrap();
            loop {
                if let Ok(Some(packet)) = runtime.block_on(async { tokio::time::timeout(Duration::from_millis(1), collect.next()).await }) { port.incoming.push_back(packet); }
                iface.poll(stack_time(start), &mut port, &mut sockets);
                while let Ok(packet) = replies.try_recv() { if !deliver.push(packet) { return; } }
                let socket = sockets.get_mut::<tcp::Socket>(handle);
                let mut data = [0u8; 2048];
                if socket.can_recv() && socket.can_send() {
                    if let Ok(size) = socket.recv_slice(&mut data) { let _ = socket.send_slice(&data[..size]); }
                }
                if !socket.may_recv() && socket.may_send() { socket.close(); }
            }
        });
    }

    #[test]
    fn a_stream_through_the_stack_reaches_a_peer_and_back_and_a_silent_address_fails() {
        let (link, deliver, collect) = wire();
        echo_server(collect, deliver);
        let (dialer, stack) = Dialer::borrow(link, Ipv4Addr::new(10, 0, 0, 1)).unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        runtime.block_on(async {
            let mut stream = dialer.dial(Ipv4Addr::new(10, 0, 0, 2), 443).await.unwrap();
            stream.write_all(b"hello through the tunnel").await.unwrap();
            let mut echoed = vec![0u8; 24];
            tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut echoed)).await.unwrap().unwrap();
            assert_eq!(echoed, b"hello through the tunnel");
            // A closed port answers with a reset, which the stack reports as a refusal.
            assert!(dialer.dial(Ipv4Addr::new(10, 0, 0, 2), 80).await.is_err());
        });
        // With the dialer and the stream gone, the tunnel is free for another use.
        drop(dialer);
        assert!(stack.join().unwrap().to_tunnel.send(Vec::new()).is_ok());
    }
}
