//! Running WARP's CONNECT-IP tunnel, shared by the desktop service
//! (masque.rs) and the Android app (android/native/src/masque.rs).
//!
//! `connect` opens the tunnel, then `Session::start` moves packets between it
//! and the VPN device until `end`. When the connection is lost the device
//! stays, so traffic waits inside the VPN while it is opened again. `Host` is
//! what differs: the device, how sockets avoid the tunnel, and how a network
//! change is noticed.
use crate::connect_ip::{self, Sent, Tunnel};
use std::future::Future;
use std::io;
use std::sync::mpsc;
use std::time::Duration;
use tokio::runtime::Runtime;

pub(crate) trait Host: Send + Sync + 'static {
    /// Opens a connection to WARP that does not go through the tunnel.
    fn open(&self) -> impl Future<Output = Result<Tunnel, String>> + Send;
    /// The next packet from the device, and one to it.
    fn read(&self, packet: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
    fn write(&self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
    /// Whether the app answers this packet itself (encrypted DNS on Android).
    fn intercept(&self, _packet: &[u8]) -> bool { false }
    /// Waits for a network change that ends the connection, and describes it.
    ///
    /// The tunnel reconnects rather than move its QUIC connection to the new
    /// network: Cloudflare sends a new address to any of its servers, and one
    /// without the connection never answers (2 of 36 moves worked in the Android
    /// emulator, and each failure cost 2 s). Reconnecting takes about 0.1 s, and the device stays.
    fn roam(&self) -> impl Future<Output = String> + Send;
    /// The tunnel is up, at first and after each reconnect.
    fn connected(&self, _tunnel: &Tunnel) {}
    /// The connection was lost; reconnecting starts once this returns.
    fn lost(&self) -> impl Future<Output = ()> + Send { async {} }
    /// Resolves when a failed reconnect is worth repeating at once.
    fn network_returned(&self) -> impl Future<Output = ()> + Send { std::future::pending() }
}

/// Runs `open` on a new runtime. Whoever asked for the connection can abandon it.
pub(crate) fn connect(open: impl Future<Output = Result<Tunnel, String>>) -> Result<(Runtime, Tunnel), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("mustela-masque")
        .enable_all().build().map_err(|error| error.to_string())?;
    let tunnel = runtime.block_on(async {
        let cancelled = async {
            while !crate::attempt::cancelled() { tokio::time::sleep(Duration::from_millis(80)).await; }
        };
        tokio::select! {
            result = open => result,
            () = cancelled => Err(crate::attempt::CANCELLED.to_owned()),
        }
    })?;
    crate::diagnostic("INFO", &format!("MASQUE connected over {}.", tunnel.transport()));
    Ok((runtime, tunnel))
}

pub(crate) struct Session {
    runtime: Runtime,
    stop: tokio::sync::oneshot::Sender<()>,
    done: mpsc::Receiver<()>,
}

impl Session {
    pub(crate) fn start(runtime: Runtime, tunnel: Tunnel, host: impl Host) -> Self {
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let (finished, done) = mpsc::channel();
        runtime.spawn(async move {
            let _finished = finished;
            tokio::select! {
                () = run(tunnel, &host) => {}
                _ = stopped => {}
            }
        });
        Self { runtime, stop, done }
    }

    /// Closes the connection and the device.
    pub(crate) fn end(self) {
        let _ = self.stop.send(());
        let _ = self.done.recv_timeout(Duration::from_secs(5));
        self.runtime.shutdown_timeout(Duration::from_secs(1));
    }
}

/// Carries packets, and reconnects whenever WARP closes the connection, or a
/// sleep or network change ends it.
async fn run(mut tunnel: Tunnel, host: &impl Host) {
    loop {
        host.connected(&tunnel);
        let error = tokio::select! {
            error = upload(&tunnel, host) => error,
            error = download(&tunnel, host) => error,
            error = host.roam() => error,
        };
        crate::diagnostic("WARN", &format!("The MASQUE tunnel ended: {error}; reconnecting."));
        host.lost().await;
        tunnel = reopen(host).await;
    }
}

async fn reopen(host: &impl Host) -> Tunnel {
    let mut delay = Duration::from_millis(500);
    loop {
        match host.open().await {
            Ok(tunnel) => {
                crate::diagnostic("INFO", &format!("MASQUE reconnected over {}.", tunnel.transport()));
                return tunnel;
            }
            Err(error) => crate::diagnostic("WARN", &format!("MASQUE reconnect failed: {error}")),
        }
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = host.network_returned() => {}
        }
        delay = (delay * 2).min(Duration::from_secs(10));
    }
}

/// Packets from the device to WARP, until one side fails. A packet too big for
/// the path gets an ICMP reply so its sender lowers its size.
async fn upload(tunnel: &Tunnel, host: &impl Host) -> String {
    let mut packet = vec![0u8; 65535];
    loop {
        let size = match host.read(&mut packet).await { Ok(size) => size, Err(error) => return error.to_string() };
        if host.intercept(&packet[..size]) { continue; }
        match tunnel.send(&mut packet[..size]) {
            Sent::Ok => {}
            Sent::TooLarge => if let Some(reply) = connect_ip::too_big(&packet[..size], tunnel.largest_packet()) {
                if let Err(error) = host.write(&reply).await { return error.to_string(); }
            },
            Sent::Closed(error) => return error,
        }
    }
}

/// Packets from WARP to the device, until one side fails.
async fn download(tunnel: &Tunnel, host: &impl Host) -> String {
    loop {
        let packet = match tunnel.receive().await { Ok(packet) => packet, Err(error) => return error };
        if let Err(error) = host.write(&packet).await { return error.to_string(); }
    }
}
