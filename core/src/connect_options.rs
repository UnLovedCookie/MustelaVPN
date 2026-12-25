//! The connect request's value, as the desktop and the Android app both send
//! it: "region/protocol/dns", with "/guard" after the DNS mode when the
//! desktop's kill switch is on. Examples: "auto/udp/default" (Riseup),
//! "endpoint/wireguard/quad9-h3-fallback" (WARP or Proton over WireGuard),
//! "endpoint/masque/default/guard" (WARP over MASQUE).

pub(crate) struct Options<'a> {
    pub region: &'a str,
    pub protocol: &'a str,
    pub mode: &'a str,
    pub guard: bool,
}

impl Options<'_> {
    /// Whether DNS goes through Mustela VPN's encrypted resolvers.
    pub fn custom_dns(&self) -> bool { self.mode != "default" }
}

pub(crate) fn parse(value: &str) -> Result<Options<'_>, String> {
    let (region, transport) = value.split_once('/').unwrap_or((value, "udp"));
    let (protocol, dns) = transport.split_once('/').unwrap_or((transport, "default"));
    let (mode, guard) = match dns.split_once('/') {
        Some((mode, "guard")) => (mode, true),
        Some(_) => return Err("Invalid firewall setting.".into()),
        None => (dns, false),
    };
    if mode != "default" && !crate::dns::valid_mode(mode) { return Err("Invalid VPN DNS mode.".into()); }
    Ok(Options { region, protocol, mode, guard })
}

/// Why a connection ended after encrypted DNS failed, and what to try.
// The Android app uses it; the desktop words its own message.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn dns_advice(error: &str) -> &'static str {
    if error.contains("rcode 5") {
        "Mustela VPN disconnected so your DNS lookups stay private. The DNS provider refuses this exit's address: choose Automatic DNS or another provider, or another region."
    } else {
        "Mustela VPN disconnected so your DNS lookups stay private. Try again, or choose another region."
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn options_match_the_desktop_form() {
        let parsed = parse("auto/udp/quad9-h3-fallback/guard").unwrap();
        assert_eq!((parsed.region, parsed.protocol, parsed.mode, parsed.guard), ("auto", "udp", "quad9-h3-fallback", true));
        let parsed = parse("endpoint/masque/default").unwrap();
        assert_eq!((parsed.region, parsed.protocol, parsed.mode, parsed.guard), ("endpoint", "masque", "default", false));
        assert!(!parsed.custom_dns());
        assert!(parse("auto/udp/quad9-udp").is_err());
        assert!(parse("auto/udp/default/open").is_err());
    }
    #[test]
    fn advice_names_a_refusal() {
        assert!(dns_advice("DNS failed: rcode 5").contains("refuses"));
        assert!(dns_advice("timed out").contains("Try again"));
    }
}
