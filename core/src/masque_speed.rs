//! Times WARP MASQUE in process: the CONNECT-IP tunnel opens on its own sockets
//! (its own identity, never WireGuard's), and a userspace TCP/IP stack
//! downloads through it for a moment (see `crate::tunnel_speed`). The service
//! runs it, since it holds the identity.
use crate::{connect_ip::{Identity, Sent}, masque_open, tunnel_speed};
use std::{sync::Arc, time::{Duration, Instant}};

/// How long the tunnel gets to open.
const OPEN: Duration = Duration::from_millis(1500);
const BURST: Duration = Duration::from_millis(400);
const DEADLINE: Duration = Duration::from_millis(3000);
/// The whole request, which includes waiting for other tunnels' bursts.
const TOTAL: Duration = Duration::from_secs(9);

/// The service's answer to `crate::auto::MASQUE_REQUEST`: the tunnel's open time
/// and its burst speed, or `{"none":true}`.
pub(crate) fn service() -> Result<String, String> {
    let none = || crate::object(&[("none", "true".into())]);
    let Ok(identity) = Identity::load() else { return Ok(none()) };
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|error| error.to_string())?;
    let found = runtime.block_on(async { tokio::time::timeout(TOTAL, run(&identity)).await.ok().flatten() });
    runtime.shutdown_timeout(Duration::from_millis(300));
    crate::sys::release_memory();
    Ok(match found {
        Some((open, mbps)) => {
            let mut fields = vec![("ms", format!("{:.1}", open.as_secs_f64() * 1000.0))];
            if let Some(mbps) = mbps { fields.push(("mbps", format!("{mbps:.1}"))); }
            crate::object(&fields)
        }
        None => none(),
    })
}

async fn run(identity: &Identity) -> Option<(Duration, Option<f64>)> {
    let servers = tokio::task::spawn_blocking(tunnel_speed::servers);
    let started = Instant::now();
    // No uplink to bind to: nothing is connected while Automatic compares. The
    // service's mark keeps the sockets off any VPN's routes.
    let exempt = |socket: socket2::SockRef<'_>, _: masque_open::Transport| -> Result<(), String> {
        #[cfg(unix)]
        crate::sys::mark_socket(socket, crate::gota::MARK.parse().expect("numeric mark")).map_err(|error| error.to_string())?;
        #[cfg(not(unix))]
        let _ = socket;
        Ok(())
    };
    let tunnel = Arc::new(tokio::time::timeout(OPEN, masque_open::open(identity, true, &exempt)).await.ok()?.ok()?);
    let open = started.elapsed();
    let (link, deliver, mut collect) = tunnel_speed::wire();
    let up = tunnel.clone();
    let uplink = tokio::spawn(async move {
        while let Some(mut packet) = collect.next().await {
            if let Sent::Closed(_) = up.send(&mut packet) { break; }
        }
    });
    let down = tunnel.clone();
    let downlink = tokio::spawn(async move {
        while let Ok(packet) = down.receive().await {
            if !deliver.push(packet.to_vec()) { break; }
        }
    });
    let local = identity.ipv4;
    let mbps = match servers.await.ok().filter(|servers| !servers.is_empty()) {
        Some(servers) => tokio::task::spawn_blocking(move || tunnel_speed::download(link, local, &servers, BURST, DEADLINE)).await.ok().flatten(),
        None => None,
    };
    uplink.abort();
    downlink.abort();
    Some((open, mbps))
}
