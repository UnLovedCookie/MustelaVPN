//! The desktop service's entry layers for `setup_hops`: the same layers a layered VPN
//! connection uses (see `layer`), routing only the API host's addresses, closed again
//! when the exchange ends. A VPN that is already up carries the exchange as it is.
use crate::wireguard::Provider;
use std::net::Ipv4Addr;
pub(crate) use crate::setup_hops::{run, Entry, Hop, PLAN};

/// The real layers, in the privileged service.
pub(crate) struct Service { armed: bool, opened: bool }

impl Service {
    pub(crate) fn new() -> Self { Self { armed: false, opened: false } }

    /// Admits the layer's server and adapter when the kill switch is on.
    fn arm(&mut self, endpoints: &[std::net::SocketAddr]) -> Result<(), String> {
        if !crate::kill_switch::locked() { return Ok(()); }
        let mut message = format!("arm {} layer", crate::TUNNEL);
        for endpoint in endpoints { message.push_str(&format!(" {endpoint}")); }
        crate::kill_switch::apply(&crate::System, &message)?;
        self.armed = true;
        Ok(())
    }
}

impl Entry for Service {
    fn busy(&self) -> bool {
        crate::gota::active().is_some() || crate::openvpn::active().is_some() || crate::masque::active().is_some()
            || crate::masque::layered() || crate::gota::layered()
            || crate::sys::interface_exists(crate::TUNNEL) || crate::sys::interface_exists(crate::LAYER_TUNNEL)
    }

    fn open(&mut self, hop: Hop, addresses: &[Ipv4Addr]) -> Result<(), String> {
        let list = addresses.iter().map(Ipv4Addr::to_string).collect::<Vec<_>>().join(",");
        self.opened = true;
        match hop {
            Hop::Masque => {
                let endpoint = crate::masque::endpoint()?;
                self.arm(&[endpoint])?;
                crate::masque::start_layer(&list)
            }
            Hop::Stealth { another } => {
                crate::wireguard::service_enroll_proton(if another { "auto stealth another" } else { "auto stealth" })?;
                let (_, endpoint) = crate::wireguard::pinned_profile(Provider::Proton, false)?;
                self.arm(&crate::wireguard::endpoints(Provider::Proton, endpoint))?;
                crate::gota::start_layer(&format!("{} {list}", Provider::Proton.id()))
            }
        }
    }

    fn close(&mut self) {
        if !std::mem::take(&mut self.opened) { return; }
        let stopped = crate::layer::stop_service();
        let firewall = if std::mem::take(&mut self.armed) { crate::kill_switch::after_disconnect_service() } else { Ok(()) };
        let cleanup = crate::routing_service::cleanup();
        for result in [stopped, firewall, cleanup] {
            if let Err(error) = result { eprintln!("Mustela VPN setup route cleanup: {error}"); }
        }
    }
}

