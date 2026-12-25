//! A setup exchange carried by a tunnel inside this process: a userspace TCP/IP stack
//! (`tunnel_stream`) takes the HTTPS connection, so no adapter, route or VPN is touched
//! and it can run beside a connect. Most of `setup_hops` are such tunnels, and both apps
//! use `alone` in the background.
use crate::{auto::tunnel_speed::{wire, Link}, connect_ip::Identity, tunnel_stream::{pump_masque, Dialer}};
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

    /// Runs `exchange` with `host` through this tunnel, then closes it. The host is looked up through
    /// the tunnel too: that takes one round trip instead of seconds over Tor, and Cloudflare, which
    /// answers, sees the tunnel's address and not the user's. The outer error is a failed lookup.
    pub(crate) fn carry_to<T>(self, host: &str, exchange: impl FnOnce() -> Result<T, String>) -> Result<Result<T, String>, String> {
        let addresses = crate::control_http::pinned("cloudflare-dns.com", &[Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)],
            || crate::control_http::resolve_ipv4(host))?;
        Ok(crate::control_http::pinned(host, &addresses, exchange))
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

/// Runs `exchange` with `host` through a WARP MASQUE tunnel of its own, never straight from the
/// user's address. It shares no key, server or adapter with a comparison or connect running
/// meanwhile, so it cannot disturb one. Its device is the one registered ahead (over Tor that
/// takes many seconds), else a new one, and is forgotten afterwards.
pub(crate) fn alone<T>(host: &str, exchange: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    let identity = match crate::warp::take_spare(&crate::sys::path(crate::connect_ip::IDENTITY))? {
        Some(ahead) => ahead,
        None => crate::warp::enroll_masque()?,
    };
    let identity = Identity::parse(&identity)?;
    crate::kill_switch::with_probe_window(|| Tunnel::masque(&identity)?.carry_to(host, exchange)?)?
}
