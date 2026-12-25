//! The desktop service's side of `setup_hops`. WARP MASQUE runs inside the service
//! (`setup_tunnel`), which takes a fraction of a second. Proton Stealth uses the same entry
//! layer as a layered VPN connection (see `layer`), routing only the API host's addresses.
//! A VPN that is already up carries the exchange as it is.
use crate::{setup_tunnel::Tunnel, wireguard::Provider};
use std::net::Ipv4Addr;
pub(crate) use crate::setup_hops::{run, Entry, Hop, PLAN};

/// The real hops, in the privileged service.
pub(crate) struct Service { armed: bool }

impl Service {
    pub(crate) fn new() -> Self { Self { armed: false } }

    /// Admits the layer's server and adapter when the kill switch is on.
    fn arm(&mut self, endpoints: &[std::net::SocketAddr]) -> Result<(), String> {
        if !crate::kill_switch::locked() { return Ok(()); }
        let mut message = format!("arm {} layer", crate::TUNNEL);
        for endpoint in endpoints { message.push_str(&format!(" {endpoint}")); }
        crate::kill_switch::apply(&crate::System, &message)?;
        self.armed = true;
        Ok(())
    }

    fn open_stealth(&mut self, another: bool, addresses: &[Ipv4Addr]) -> Result<(), String> {
        let list = addresses.iter().map(Ipv4Addr::to_string).collect::<Vec<_>>().join(",");
        crate::wireguard::service_enroll_proton(if another { "auto stealth another" } else { "auto stealth" })?;
        let (_, endpoint) = crate::wireguard::pinned_profile(Provider::Proton, false)?;
        self.arm(&crate::wireguard::endpoints(Provider::Proton, endpoint))?;
        crate::gota::start_layer(&format!("{} {list}", Provider::Proton.id()))
    }

    fn close_stealth(&mut self) {
        let stopped = crate::layer::stop_service();
        let firewall = if std::mem::take(&mut self.armed) { crate::kill_switch::after_disconnect_service() } else { Ok(()) };
        let cleanup = crate::routing_service::cleanup();
        for result in [stopped, firewall, cleanup] {
            if let Err(error) = result { eprintln!("Mustela VPN setup route cleanup: {error}"); }
        }
    }
}

impl Entry for Service {
    fn busy(&self) -> bool {
        crate::gota::active().is_some() || crate::openvpn::active().is_some() || crate::masque::active().is_some()
            || crate::masque::layered() || crate::gota::layered()
            || crate::sys::interface_exists(crate::TUNNEL) || crate::sys::interface_exists(crate::LAYER_TUNNEL)
    }

    fn carry<T>(&mut self, hop: Hop, host: &str, exchange: &mut impl FnMut() -> Result<T, String>) -> Result<Result<T, String>, String> {
        match hop {
            Hop::Masque => {
                crate::warp::prepare_masque()?;
                let identity = crate::connect_ip::Identity::load()?;
                crate::kill_switch::with_probe_window(|| Tunnel::masque(&identity)?.carry_to(host, exchange))?
            }
            Hop::Stealth { another } => {
                let addresses = crate::control_http::resolve_ipv4(host)?;
                let result = self.open_stealth(another, &addresses).map(|()| crate::control_http::pinned(host, &addresses, exchange));
                self.close_stealth();
                result
            }
        }
    }
}
