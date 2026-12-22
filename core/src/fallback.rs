//! When a failed connect should try something else, and what. The desktop
//! app and the Android app both ask this, so a new rule (or a fix to one)
//! applies to both. The function only decides: the caller counts retries,
//! shows prompts and starts the next attempt.

/// What one failed connect looks like to the rules.
pub struct Failure<'a> {
    pub provider: &'a str,
    /// The connect options' transport field: "udp", "tcp", "wireguard", "masque", "stealth".
    pub transport: &'a str,
    /// The error the connect returned.
    pub message: &'a str,
    /// The user allows falling back (Automatic protocol for this provider).
    pub fallback_allowed: bool,
    /// Automatic picks the provider, which moves to another protocol on its own.
    pub automatic_provider: bool,
    /// Whether Proton Stealth exists on this platform and was not already tried.
    pub stealth_available: bool,
    pub proton_retries: u32,
    pub proton_dns_retried: bool,
    pub windscribe_retries: u32,
}

/// The next attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// Riseup over TCP, after UDP did not get through.
    RiseupTcp,
    /// Proton over Stealth, after WireGuard did not get through.
    ProtonStealth,
    /// Proton on another server (`dns`: encrypted DNS failed on this one).
    ProtonAnotherServer { dns: bool },
    /// Windscribe on another server.
    WindscribeAnotherServer,
    /// WARP over MASQUE, after WireGuard did not get through.
    WarpMasque,
}

pub const PROTON_RETRIES: u32 = 3;
pub const WINDSCRIBE_RETRIES: u32 = 2;
const DNS_PRIVATE: &str = "so your DNS lookups stay private";
/// How `proton::check_dns` starts its error.
pub(crate) const PROTON_DNS: &str = "This Proton server drops DNS lookups";

/// Whether DNS, encrypted or Proton's own, is what failed.
pub fn dns_failed(message: &str) -> bool { message.contains(DNS_PRIVATE) || message.contains(PROTON_DNS) }

fn no_traffic(message: &str) -> bool { message.contains("egress") || message.contains("handshake") }

pub fn next(failure: &Failure) -> Option<Next> {
    let Failure { provider, transport, message, .. } = *failure;
    if provider == "riseup" && transport == "udp" && message.starts_with("OpenVPN") && failure.fallback_allowed {
        return Some(Next::RiseupTcp);
    }
    // Automatic retries Proton over Stealth when WireGuard does not get
    // through this network, once, before trying other servers.
    if provider == "proton" && transport == "wireguard" && failure.stealth_available && failure.fallback_allowed && no_traffic(message) {
        return Some(Next::ProtonStealth);
    }
    // A Proton free server can be up but fail the egress check, or its local
    // agent can stay silent in this tunnel: another server, a few times.
    if provider == "proton" && (no_traffic(message) || message.contains("local agent")) {
        if failure.proton_retries >= PROTON_RETRIES { return None; }
        // Automatic moves on to the next fastest protocol instead, which is
        // what a WireGuard handshake that never answers usually needs.
        if failure.automatic_provider && transport == "wireguard" && message.contains("handshake") { return None; }
        return Some(Next::ProtonAnotherServer { dns: false });
    }
    // DNS can fail on one Proton server and work on the next.
    if provider == "proton" && dns_failed(message) {
        return (!failure.proton_dns_retried).then_some(Next::ProtonAnotherServer { dns: true });
    }
    // A Windscribe server that does not answer: up to two others.
    if provider == "windscribe" && no_traffic(message) {
        if failure.windscribe_retries >= WINDSCRIBE_RETRIES || (failure.automatic_provider && message.contains("handshake")) { return None; }
        return Some(Next::WindscribeAnotherServer);
    }
    if provider == "warp" && transport == "wireguard" && no_traffic(message) && failure.fallback_allowed {
        return Some(Next::WarpMasque);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    fn failure<'a>(provider: &'a str, transport: &'a str, message: &'a str) -> Failure<'a> {
        Failure { provider, transport, message, fallback_allowed: true, automatic_provider: false, stealth_available: true,
            proton_retries: 0, proton_dns_retried: false, windscribe_retries: 0 }
    }
    #[test]
    fn riseup_and_warp_move_to_their_other_transport() {
        assert_eq!(next(&failure("riseup", "udp", "OpenVPN did not connect")), Some(Next::RiseupTcp));
        assert_eq!(next(&Failure { fallback_allowed: false, ..failure("riseup", "udp", "OpenVPN did not connect") }), None);
        assert_eq!(next(&failure("riseup", "tcp", "OpenVPN did not connect")), None);
        assert_eq!(next(&failure("warp", "wireguard", "WireGuard handshake timed out")), Some(Next::WarpMasque));
        assert_eq!(next(&failure("warp", "masque", "egress")), None);
    }
    #[test]
    fn proton_tries_stealth_once_then_other_servers_up_to_three_times() {
        assert_eq!(next(&failure("proton", "wireguard", "no egress")), Some(Next::ProtonStealth));
        let without = |message| Failure { stealth_available: false, ..failure("proton", "wireguard", message) };
        assert_eq!(next(&without("no egress")), Some(Next::ProtonAnotherServer { dns: false }));
        assert_eq!(next(&Failure { proton_retries: 3, ..without("no egress") }), None);
        assert_eq!(next(&without("Proton's local agent did not answer")), Some(Next::ProtonAnotherServer { dns: false }));
        assert_eq!(next(&Failure { automatic_provider: true, ..without("handshake timed out") }), None);
    }
    #[test]
    fn dns_failures_try_one_other_proton_server() {
        let message = "Encrypted DNS failed. Mustela VPN disconnected so your DNS lookups stay private.";
        assert_eq!(next(&failure("proton", "wireguard", message)), Some(Next::ProtonAnotherServer { dns: true }));
        assert_eq!(next(&Failure { proton_dns_retried: true, ..failure("proton", "wireguard", message) }), None);
        assert_eq!(next(&failure("proton", "stealth", PROTON_DNS)), Some(Next::ProtonAnotherServer { dns: true }));
    }
    #[test]
    fn windscribe_tries_two_other_servers() {
        assert_eq!(next(&failure("windscribe", "wireguard", "egress")), Some(Next::WindscribeAnotherServer));
        assert_eq!(next(&Failure { windscribe_retries: 2, ..failure("windscribe", "wireguard", "egress") }), None);
    }
}
