//! Carries a privileged setup exchange through an entry layer, never straight
//! from the user's address.
//!
//! Windscribe's API refuses Tor exits, so its account calls cannot use Tor.
//! Instead of reaching it directly, they go through Cloudflare WARP over
//! MASQUE first; if that fails, through a Proton Stealth guest server, and then
//! through other Proton Stealth servers in turn. Only when every one of those
//! fails does the exchange fail. It never falls back to a plain direct
//! connection: the error names what was tried.
//!
//! The entry layer is the one a layered VPN connection uses (see `layer`),
//! routing only the API host's addresses, and it is closed again when the
//! exchange ends. A VPN that is already up carries the exchange as it is.
use crate::wireguard::Provider;
use std::net::Ipv4Addr;

/// One way of carrying the exchange.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Hop {
    /// Cloudflare WARP over MASQUE.
    Masque,
    /// A Proton Stealth guest server; `another` asks for a different server
    /// than the last guest used.
    Stealth { another: bool },
}

impl Hop {
    fn title(self) -> &'static str {
        match self {
            Self::Masque => crate::layer::Entry::Masque.title(),
            Self::Stealth { .. } => crate::layer::Entry::Stealth.title(),
        }
    }
}

/// The order tried: WARP MASQUE, then three Proton Stealth servers.
pub(crate) const PLAN: [Hop; 4] = [
    Hop::Masque, Hop::Stealth { another: false }, Hop::Stealth { another: true }, Hop::Stealth { another: true },
];

/// The entry layers, as the exchange sees them.
pub(crate) trait Entry {
    /// Whether a VPN is already up, whose routes then carry the exchange.
    fn busy(&self) -> bool;
    fn open(&mut self, hop: Hop, addresses: &[Ipv4Addr]) -> Result<(), String>;
    fn close(&mut self);
}

/// Runs `exchange` through the first hop of `plan` that opens and delivers.
///
/// `unreachable` says whether an exchange's error means the host could not be
/// reached through this hop (the next hop may do better) rather than a reply
/// from the host itself (which another route would not change).
pub(crate) fn run<T>(
    entry: &mut impl Entry, plan: &[Hop], host: &str,
    resolve: impl FnOnce() -> Result<Vec<Ipv4Addr>, String>,
    unreachable: fn(&str) -> bool,
    mut exchange: impl FnMut() -> Result<T, String>,
) -> Result<T, String> {
    if entry.busy() { return exchange(); }
    let addresses = resolve()?;
    let mut tried: Vec<String> = Vec::new();
    for hop in plan {
        crate::attempt::check()?;
        let error = match entry.open(*hop, &addresses) {
            Err(error) => { entry.close(); error }
            Ok(()) => {
                let result = crate::control_http::pinned(host, &addresses, &mut exchange);
                entry.close();
                match result {
                    Err(error) if unreachable(&error) => error,
                    other => return other,
                }
            }
        };
        if error == crate::attempt::CANCELLED { return Err(error); }
        eprintln!("Mustela VPN setup route: {host} through {} failed: {error}", hop.title());
        tried.push(format!("{}: {error}", hop.title()));
    }
    Err(format!("Could not reach {host} through Cloudflare WARP or Proton Stealth, and Mustela VPN never sends it \
        straight from your address. Tried {}.", tried.join("; ")))
}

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

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake { busy: bool, fail_open: Vec<Hop>, log: Vec<String> }
    impl Fake {
        fn new(fail_open: &[Hop]) -> Self { Self { busy: false, fail_open: fail_open.to_vec(), log: Vec::new() } }
    }
    impl Entry for Fake {
        fn busy(&self) -> bool { self.busy }
        fn open(&mut self, hop: Hop, _: &[Ipv4Addr]) -> Result<(), String> {
            self.log.push(format!("open {hop:?}"));
            if self.fail_open.contains(&hop) { Err("no layer".into()) } else { Ok(()) }
        }
        fn close(&mut self) { self.log.push("close".into()); }
    }

    fn address() -> Result<Vec<Ipv4Addr>, String> { Ok(vec![Ipv4Addr::new(104, 18, 1, 1)]) }
    fn lost(error: &str) -> bool { error.starts_with("lost") }
    const STEALTH: Hop = Hop::Stealth { another: false };

    #[test]
    fn warp_masque_is_tried_first_and_a_reply_ends_the_search() {
        let mut fake = Fake::new(&[]);
        let result = run(&mut fake, &PLAN, "h", address, lost, || Ok::<_, String>("ok"));
        assert_eq!(result, Ok("ok"));
        assert_eq!(fake.log, ["open Masque", "close"]);
    }

    #[test]
    fn a_masque_layer_that_will_not_open_falls_to_proton_stealth() {
        let mut fake = Fake::new(&[Hop::Masque]);
        assert_eq!(run(&mut fake, &PLAN, "h", address, lost, || Ok::<_, String>(1)), Ok(1));
        assert_eq!(fake.log, ["open Masque", "close", "open Stealth { another: false }", "close"]);
    }

    #[test]
    fn a_host_unreachable_through_one_hop_moves_on_to_the_next_stealth_servers_in_turn() {
        let mut fake = Fake::new(&[]);
        let mut calls = 0;
        let result = run(&mut fake, &PLAN, "h", address, lost, || { calls += 1; if calls < 4 { Err("lost".into()) } else { Ok(calls) } });
        assert_eq!(result, Ok(4));
        assert_eq!(fake.log, ["open Masque", "close", "open Stealth { another: false }", "close",
            "open Stealth { another: true }", "close", "open Stealth { another: true }", "close"]);
    }

    #[test]
    fn a_reply_from_the_host_is_final_even_an_error() {
        let mut fake = Fake::new(&[]);
        let result: Result<(), String> = run(&mut fake, &PLAN, "h", address, lost, || Err("Windscribe said no".into()));
        assert_eq!(result, Err("Windscribe said no".into()));
        assert_eq!(fake.log, ["open Masque", "close"]);
    }

    #[test]
    fn when_every_hop_fails_it_fails_and_never_goes_direct() {
        let mut fake = Fake::new(&[Hop::Masque, STEALTH]);
        let mut direct = 0;
        let result: Result<(), String> = run(&mut fake, &PLAN, "api.example", address, lost, || { direct += 1; Err("lost".into()) });
        let error = result.unwrap_err();
        assert!(error.contains("never sends it straight from your address") && error.contains("Cloudflare WARP (MASQUE): no layer")
            && error.contains("Proton Stealth: no layer"), "{error}");
        // Only the two Stealth servers that opened carried the exchange; none ran direct.
        assert_eq!(direct, 2);
        assert_eq!(fake.log.iter().filter(|line| line.starts_with("open")).count(), 4);
        assert_eq!(fake.log.iter().filter(|line| *line == "open Stealth { another: true }").count(), 2);
    }

    #[test]
    fn a_vpn_that_is_already_up_carries_the_exchange_without_a_layer() {
        let mut fake = Fake::new(&[]);
        fake.busy = true;
        assert_eq!(run(&mut fake, &PLAN, "h", || Err("never resolved".into()), lost, || Ok::<_, String>(7)), Ok(7));
        assert!(fake.log.is_empty());
    }

    #[test]
    fn a_host_that_cannot_be_resolved_fails_before_any_layer_opens() {
        let mut fake = Fake::new(&[]);
        let result = run(&mut fake, &PLAN, "h", || Err("no address".into()), lost, || Ok::<_, String>(()));
        assert_eq!(result, Err("no address".into()));
        assert!(fake.log.is_empty());
    }
}
