//! A setup exchange carried by a tunnel inside this process: a userspace TCP/IP stack
//! (`tunnel_stream`) takes the HTTPS connection, so no adapter, route or VPN is touched
//! and it can run beside a connect. The Android app's entry layers are such tunnels
//! (`android/native/src/setup_route.rs`); both apps use `alone` in the background.
use crate::{auto::tunnel_speed::{wire, Link}, connect_ip::Identity, setup_hops::{run, Entry, Hop}, tunnel_stream::{pump_masque, Dialer}};
use std::{future::Future, net::Ipv4Addr, pin::Pin, sync::Arc, time::Duration};

/// How long a tunnel gets to open.
pub(crate) const OPEN: Duration = Duration::from_millis(4000);

/// Stops a tunnel's device.
pub(crate) type Stop = Pin<Box<dyn Future<Output = ()> + Send>>;

/// An open tunnel, which carries this thread's pinned setup requests until dropped.
pub(crate) struct Tunnel { runtime: Option<tokio::runtime::Runtime>, stop: Option<Stop> }

impl Tunnel {
    /// Sends this thread's pinned requests through `link`. `stop` ends a WireGuard device; a MASQUE
    /// tunnel ends with its `runtime`.
    pub(crate) fn carry(runtime: tokio::runtime::Runtime, link: Link, local: Ipv4Addr, stop: Option<Stop>) -> Result<Self, String> {
        let tunnel = Self { runtime: Some(runtime), stop };
        crate::control_http::set_tunnel(Some(Arc::new(Dialer::spawn(link, local)?)));
        Ok(tunnel)
    }

    /// Cloudflare WARP over MASQUE, as the device `identity`.
    pub(crate) fn masque(identity: &Identity) -> Result<Self, String> {
        let runtime = runtime()?;
        let (link, deliver, collect) = wire();
        let tunnel = runtime.block_on(async { tokio::time::timeout(OPEN, crate::connect_ip::open::open(identity, true, &crate::auto::masque_speed::exempt)).await })
            .map_err(|_| "the MASQUE tunnel did not open in time".to_owned())??;
        {
            let _enter = runtime.enter();
            pump_masque(&Arc::new(tunnel), deliver, collect);
        }
        Self::carry(runtime, link, identity.ipv4, None)
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        crate::control_http::set_tunnel(None);
        let Some(runtime) = self.runtime.take() else { return };
        if let Some(stop) = self.stop.take() { runtime.block_on(async { let _ = tokio::time::timeout(Duration::from_secs(2), stop).await; }); }
        runtime.shutdown_timeout(Duration::from_millis(300));
    }
}

pub(crate) fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|error| error.to_string())
}

/// WARP MASQUE as a device registered for one exchange and then forgotten.
struct Fresh { identity: Identity, open: Option<Tunnel> }

impl Entry for Fresh {
    // It has its own way out, whether or not a VPN is up.
    fn busy(&self) -> bool { false }
    fn open(&mut self, hop: Hop, _: &[Ipv4Addr]) -> Result<(), String> {
        if hop != Hop::Masque { return Err("only WARP MASQUE runs in the background".into()); }
        self.open = Some(Tunnel::masque(&self.identity)?);
        Ok(())
    }
    fn close(&mut self) { self.open = None; }
}

/// Runs `exchange` with `host` through a WARP MASQUE tunnel of its own, never straight from the
/// user's address. It shares no key, server or adapter with a comparison or connect running
/// meanwhile, so it cannot disturb one.
pub(crate) fn alone<T>(host: &str, unreachable: fn(&str) -> bool, exchange: impl FnMut() -> Result<T, String>) -> Result<T, String> {
    let identity = Identity::parse(&crate::warp::enroll_masque()?)?;
    let mut entry = Fresh { identity, open: None };
    crate::kill_switch::with_probe_window(|| run(&mut entry, &[Hop::Masque], host, || crate::control_http::resolve_ipv4(host), unreachable, exchange))?
}
