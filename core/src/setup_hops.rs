//! Carries a setup exchange through an entry layer, never straight from the
//! user's address. The hops and the order they are tried in, shared by the
//! desktop service (`setup_route`) and the Android app, whose layers differ.
//!
//! Windscribe's API refuses Tor exits, so its account calls cannot use Tor.
//! Instead of reaching it directly, they go through Cloudflare WARP over
//! MASQUE first; if that fails, through a Proton Stealth guest server, and then
//! through other Proton Stealth servers in turn. Only when every one of those
//! fails does the exchange fail. It never falls back to a plain direct
//! connection: the error names what was tried.
//!
//! A hop is a tunnel inside this process (`setup_tunnel`) or, for Proton Stealth on
//! the desktop, the entry layer of a layered VPN connection (see `layer`). It carries
//! only this exchange and is closed again when it ends. A VPN that is already up
//! carries the exchange as it is.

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
            Self::Masque => "Cloudflare WARP (MASQUE)",
            Self::Stealth { .. } => "Proton Stealth",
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
    /// Runs `exchange` with `host` through `hop`, and closes the hop again. The outer error says
    /// the hop did not open, so nothing was sent to the host.
    fn carry<T>(&mut self, hop: Hop, host: &str, exchange: &mut impl FnMut() -> Result<T, String>) -> Result<Result<T, String>, String>;
}

/// Runs `exchange` through the first hop of `plan` that opens and delivers.
///
/// `unreachable` says whether an exchange's error means the host could not be
/// reached through this hop (the next hop may do better) rather than a reply
/// from the host itself (which another route would not change).
pub(crate) fn run<T>(
    entry: &mut impl Entry, plan: &[Hop], host: &str,
    unreachable: fn(&str) -> bool,
    mut exchange: impl FnMut() -> Result<T, String>,
) -> Result<T, String> {
    if entry.busy() { return exchange(); }
    let mut tried: Vec<String> = Vec::new();
    for hop in plan {
        crate::attempt::check()?;
        let start = std::time::Instant::now();
        let error = match entry.carry(*hop, host, &mut exchange) {
            Err(error) => error,
            Ok(Err(error)) if unreachable(&error) => error,
            Ok(other) => {
                crate::timing(&format!("setup exchange with {host} through {}", hop.title()), start);
                return other;
            }
        };
        if error == crate::attempt::CANCELLED { return Err(error); }
        eprintln!("Mustela VPN setup route: {host} through {} failed: {error}", hop.title());
        tried.push(format!("{}: {error}", hop.title()));
    }
    Err(format!("Could not reach {host} through Cloudflare WARP or Proton Stealth, and Mustela VPN never sends it \
        straight from your address. Tried {}.", tried.join("; ")))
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
        fn carry<T>(&mut self, hop: Hop, _: &str, exchange: &mut impl FnMut() -> Result<T, String>) -> Result<Result<T, String>, String> {
            self.log.push(format!("{hop:?}"));
            if self.fail_open.contains(&hop) { Err("no layer".into()) } else { Ok(exchange()) }
        }
    }

    fn lost(error: &str) -> bool { error.starts_with("lost") }
    const STEALTH: Hop = Hop::Stealth { another: false };

    #[test]
    fn warp_masque_is_tried_first_and_a_reply_ends_the_search() {
        let mut fake = Fake::new(&[]);
        let result = run(&mut fake, &PLAN, "h", lost, || Ok::<_, String>("ok"));
        assert_eq!(result, Ok("ok"));
        assert_eq!(fake.log, ["Masque"]);
    }

    #[test]
    fn a_masque_layer_that_will_not_open_falls_to_proton_stealth() {
        let mut fake = Fake::new(&[Hop::Masque]);
        assert_eq!(run(&mut fake, &PLAN, "h", lost, || Ok::<_, String>(1)), Ok(1));
        assert_eq!(fake.log, ["Masque", "Stealth { another: false }"]);
    }

    #[test]
    fn a_host_unreachable_through_one_hop_moves_on_to_the_next_stealth_servers_in_turn() {
        let mut fake = Fake::new(&[]);
        let mut calls = 0;
        let result = run(&mut fake, &PLAN, "h", lost, || { calls += 1; if calls < 4 { Err("lost".into()) } else { Ok(calls) } });
        assert_eq!(result, Ok(4));
        assert_eq!(fake.log, ["Masque", "Stealth { another: false }", "Stealth { another: true }", "Stealth { another: true }"]);
    }

    #[test]
    fn a_reply_from_the_host_is_final_even_an_error() {
        let mut fake = Fake::new(&[]);
        let result: Result<(), String> = run(&mut fake, &PLAN, "h", lost, || Err("Windscribe said no".into()));
        assert_eq!(result, Err("Windscribe said no".into()));
        assert_eq!(fake.log, ["Masque"]);
    }

    #[test]
    fn when_every_hop_fails_it_fails_and_never_goes_direct() {
        let mut fake = Fake::new(&[Hop::Masque, STEALTH]);
        let mut direct = 0;
        let result: Result<(), String> = run(&mut fake, &PLAN, "api.example", lost, || { direct += 1; Err("lost".into()) });
        let error = result.unwrap_err();
        assert!(error.contains("never sends it straight from your address") && error.contains("Cloudflare WARP (MASQUE): no layer")
            && error.contains("Proton Stealth: no layer"), "{error}");
        // Only the two Stealth servers that opened carried the exchange; none ran direct.
        assert_eq!(direct, 2);
        assert_eq!(fake.log.len(), 4);
        assert_eq!(fake.log.iter().filter(|line| *line == "Stealth { another: true }").count(), 2);
    }

    #[test]
    fn a_vpn_that_is_already_up_carries_the_exchange_without_a_layer() {
        let mut fake = Fake::new(&[]);
        fake.busy = true;
        assert_eq!(run(&mut fake, &PLAN, "h", lost, || Ok::<_, String>(7)), Ok(7));
        assert!(fake.log.is_empty());
    }
}
